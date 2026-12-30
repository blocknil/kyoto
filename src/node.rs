use std::{sync::Arc, time::Duration};

use bitcoin::{
    block::Header,
    hashes::Hash,
    p2p::{
        message_blockdata::GetHeadersMessage,
        message_filter::{CFHeaders, CFilter},
        message_network::VersionMessage,
        ServiceFlags,
    },
    Block, BlockHash, Network, Wtxid,
};
use tokio::{
    select,
    sync::mpsc::{self},
};
use tokio::{
    sync::mpsc::{Receiver, UnboundedReceiver},
    time::{Instant, MissedTickBehavior},
};

use crate::{
    chain::{
        block_queue::{BlockQueue, ProcessBlockResponse},
        chain::Chain,
        error::{CFHeaderSyncError, CFilterSyncError},
        CFHeaderChanges, ChainState, Checkpoint, HeaderSyncEffect, IndexedHeader,
    },
    error::FetchBlockError,
    messages::ClientRequest,
    network::{
        peer_map::{ManagedPeer, PeerMap, Question, ASK_LAGGING_PEER_EVERY},
        LastBlockMonitor, MainThreadMessage, PeerId, PeerMessage, PeerThreadMessage,
    },
    Config, IndexedBlock, NodeState, Package, Snapshot,
};

use super::{
    client::{Client, EventReceiver},
    error::NodeError,
    messages::{ClientMessage, ConnectionFailure, Event, Info, Misbehavior, SyncUpdate, Warning},
    Dialog,
};

pub(crate) const WTXID_VERSION: u32 = 70016;
const LOOP_TIMEOUT: Duration = Duration::from_millis(10);
// A `headers` message with fewer is the last one
const MAX_HEADERS: usize = 2_000;

type PeerRequirement = usize;

/// A compact block filter node. Nodes download Bitcoin block headers, block filters, and blocks to send relevant events to a client.
#[derive(Debug)]
pub struct Node {
    state: NodeState,
    chain: Chain,
    peer_map: PeerMap,
    required_peers: PeerRequirement,
    dialog: Arc<Dialog>,
    block_queue: BlockQueue,
    client_rx: UnboundedReceiver<ClientMessage>,
    peer_thread_rx: Receiver<PeerThreadMessage>,
    headers_only_sync: bool,
    // The block that was asked for last, and whether a batch of filters was read since it had the line to itself
    block_asked: Option<(BlockHash, bool)>,
    // All filter headers were agreed on, and the filters are being downloaded since
    filters_begun: bool,
}

impl Node {
    pub(crate) fn new(network: Network, config: Config) -> (Self, Client) {
        let Config {
            required_peers,
            white_list,
            whitelist_only,
            chain_state,
            known_filter_headers,
            connection_type,
            peer_timeout_config,
            filter_type,
            block_type,
            headers_only_sync,
            max_event_queue_size,
        } = config;
        // Set up a communication channel between the node and client
        let (info_tx, info_rx) = mpsc::channel::<Info>(32);
        let (warn_tx, warn_rx) = mpsc::channel::<Warning>(512);
        let (event_tx, event_rx) = mpsc::unbounded_channel::<Event>();
        let (client_tx, client_rx) = mpsc::unbounded_channel::<ClientMessage>();
        // A structured way to talk to the client
        let dialog = Arc::new(Dialog::new(
            info_tx,
            warn_tx,
            event_tx,
            max_event_queue_size,
        ));
        let event_rx = EventReceiver::new(event_rx, Arc::clone(&dialog.pending_event_bytes));
        let client = Client::new(info_rx, warn_rx, event_rx, client_tx);
        // We always assume we are behind
        let state = NodeState::Behind;
        // Configure the peer manager
        let (peer_thread_tx, peer_thread_rx) = mpsc::channel::<PeerThreadMessage>(32);
        let peer_map = PeerMap::new(
            peer_thread_tx,
            network,
            block_type,
            white_list,
            whitelist_only,
            Arc::clone(&dialog),
            connection_type,
            peer_timeout_config,
        );
        // Build the chain
        let chain_state = chain_state.unwrap_or(ChainState::Snapshot(Snapshot::genesis(network)));
        let chain = Chain::new(
            network,
            chain_state,
            known_filter_headers,
            Arc::clone(&dialog),
            required_peers,
            filter_type,
        );
        (
            Self {
                state,
                chain,
                peer_map,
                required_peers: required_peers.into(),
                dialog,
                block_queue: BlockQueue::new(),
                client_rx,
                peer_thread_rx,
                headers_only_sync,
                block_asked: None,
                filters_begun: false,
            },
            client,
        )
    }

    /// Run the node continuously. Typically run on a separate thread than the underlying application.
    ///
    /// # Errors
    ///
    /// If the node has exhausted all options to find connections.
    pub async fn run(mut self) -> Result<(), NodeError> {
        crate::debug!("Starting node");
        crate::debug!(format!(
            "Configured connection requirement: {} peers",
            self.required_peers
        ));
        let mut last_block = LastBlockMonitor::new();
        last_block.reset();
        let mut interval = tokio::time::interval(LOOP_TIMEOUT);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            // Try to advance the state of the node
            self.advance_state(&mut last_block);
            self.replace_lagging_peer();
            self.ask_peers();
            // Connect to more peers if we need them and remove old connections
            self.dispatch().await?;
            // Either handle a message from a remote peer or from our client
            select! {
                peer = self.peer_thread_rx.recv() => {
                    match peer {
                        // Nothing from it counts anymore
                        Some(peer_thread) if self.peer_map.is_gone(peer_thread.nonce) => continue,
                        Some(peer_thread) => {
                            match peer_thread.message {
                                PeerMessage::Version(version) => {
                                    self.peer_map.set_services(peer_thread.nonce, version.services);
                                    if let Some(response) = self.handle_version(peer_thread.nonce, version).await? {
                                        self.peer_map.send_message(peer_thread.nonce, response);
                                    }
                                    crate::debug!(format!("[{}]: version", peer_thread.nonce));
                                }
                                PeerMessage::Headers(headers) => {
                                    let previous_tip = self.chain.header_chain.tip_hash();
                                    crate::debug!(format!("[{}]: headers", peer_thread.nonce));
                                    let response = self.handle_headers(peer_thread.nonce, headers).await;
                                    if self.chain.header_chain.tip_hash() != previous_tip {
                                        last_block.reset();
                                    }
                                    match response {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::FilterHeaders(cf_headers) => {
                                    crate::debug!(format!("[{}]: filter headers", peer_thread.nonce));
                                    if let Some(response) = self.handle_cf_headers(peer_thread.nonce, cf_headers).await {
                                        self.peer_map.broadcast(response);
                                    }
                                }
                                PeerMessage::Filter(filter) => {
                                    match self.handle_filter(peer_thread.nonce, filter).await {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::Block(block) => match self.handle_block(peer_thread.nonce, block).await {
                                    Some(response) => {
                                        self.peer_map.send_message(peer_thread.nonce, response);
                                    }
                                    None => continue,
                                },
                                PeerMessage::NewBlocks(blocks) => {
                                    crate::debug!(format!("[{}]: inv", peer_thread.nonce));
                                    self.handle_inventory_blocks(peer_thread.nonce, blocks);
                                }
                                PeerMessage::FeeFilter(feerate) => {
                                    self.peer_map.set_broadcast_min(peer_thread.nonce, feerate);
                                }
                            }
                        },
                        _ => continue,
                    }
                },
                message = self.client_rx.recv() => {
                    if let Some(message) = message {
                        match message {
                            ClientMessage::Shutdown => return Ok(()),
                            ClientMessage::Broadcast(transaction) => {
                                self.broadcast_transaction(transaction).await;
                            },
                            ClientMessage::Rescan(height_opt) => {
                                self.rescan(height_opt);
                            },
                            ClientMessage::GetBlock(request) => {
                                let (block_hash, _) = request.data();
                                let header_chain = &self.chain.header_chain;
                                let rejection = if header_chain.height_of_hash(block_hash).is_none() {
                                    Some(FetchBlockError::UnknownHash)
                                } else if header_chain.height_of_hash_canonical_only(block_hash).is_none() {
                                    Some(FetchBlockError::Reorged(block_hash))
                                } else {
                                    None
                                };
                                if let Some(err) = rejection {
                                    let (_, oneshot) = request.into_values();
                                    let err_response = oneshot.send(Err(err));
                                    if err_response.is_err() {
                                        self.dialog.send_warning(Warning::ChannelDropped);
                                    }
                                } else {
                                    crate::debug!(
                                        format!("Adding block {} to queue", block_hash)
                                    );
                                    self.block_queue.add(request);
                                }
                            },
                            ClientMessage::BestBlock(request) => {
                                let (_, oneshot) = request.into_values();
                                let block_tree = &self.chain.header_chain;
                                let hash = block_tree.tip_hash();
                                let height = block_tree.height();
                                let checkpoint = Checkpoint::new(height, hash);
                                let send_result = oneshot.send(checkpoint);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            },
                            ClientMessage::AddPeer(peer) => {
                                self.peer_map.add_trusted_peer(peer);
                            },
                            ClientMessage::GetBroadcastMinFeeRate(request) => {
                                let (_, oneshot) = request.into_values();
                                let fee_rate = self.peer_map.broadcast_min();
                                let send_result = oneshot.send(fee_rate);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetPeerInfo(request) => {
                                let (_, oneshot) = request.into_values();
                                let peers = self.peer_map.peer_info();
                                let send_result = oneshot.send(peers);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetHeader(request) => {
                                let (height, oneshot) = request.into_values();
                                let header = self
                                    .chain
                                    .header_chain
                                    .header_at_height(height)
                                    .map(|h| IndexedHeader::new(height, h));
                                if oneshot.send(header).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::HeightOfHash(request) => {
                                let (hash, oneshot) = request.into_values();
                                let height =
                                    self.chain.header_chain.height_of_hash_canonical_only(hash);
                                if oneshot.send(height).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::SubscribeGossip(request) => {
                                let (req, oneshot) = request.into_values();
                                let recv = self.peer_map.subscribe_to_gossip(req.scripts, req.txins, req.forward_all).await;
                                if oneshot.send(recv).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::UnsubscribeGossip => {
                                self.peer_map.unsubscribe_from_gossip();
                            }
                            ClientMessage::NoOp => (),
                        }
                    }
                }
                _ = interval.tick() => (),
            }
        }
    }

    // Connect to a new peer if we are not connected to enough
    async fn dispatch(&mut self) -> Result<(), NodeError> {
        self.peer_map.clean();
        let live = self.peer_map.live();
        let required = self.next_required_peers();
        // Find more peers when lower than the desired threshold.
        if live < required {
            self.dialog.send_warning(Warning::NeedConnections {
                connected: live,
                required,
            });
            let address = self
                .peer_map
                .next_peer()
                .await
                .ok_or(NodeError::NoReachablePeers)?;
            if self.peer_map.dispatch(address).await.is_err() {
                self.dialog.send_warning(Warning::ConnectionFailed(
                    ConnectionFailure::CouldNotConnect,
                ));
            }
        }
        if self.peer_map.needs_gossip_listener() {
            if let Some(peer) = self.peer_map.next_peer().await {
                if self.peer_map.dispatch_gossip(peer).await.is_err() {
                    self.dialog.send_warning(Warning::ConnectionFailed(
                        ConnectionFailure::CouldNotConnect,
                    ));
                }
            }
        }
        Ok(())
    }

    // The one place where anything is asked for. It only depends on the current state, so nothing and nobody can
    // be forgotten, whatever happened before. Everything else only writes down what has arrived.
    //
    // Each peer without an open question gets the first one that fits.
    fn ask_peers(&mut self) {
        let get_headers = MainThreadMessage::GetHeaders(self.headers_request());
        let (tip, height) = (
            self.chain.header_chain.tip_hash(),
            self.chain.header_chain.height(),
        );
        // `advance_state` has checked that some are missing
        let get_filter_headers = (self.state == NodeState::HeadersSynced)
            .then(|| self.chain.next_cf_header_message())
            .map(|request| {
                let stop_height = self.chain.header_chain.height_of_hash(request.stop_hash);
                (request, stop_height.unwrap_or(height))
            });
        let chain = &self.chain;
        let one_syncs = self.peer_map.greeted().any(|(_, p)| p.syncs_headers());
        let mut ask = Vec::new();
        for (id, peer) in self.peer_map.greeted() {
            if peer.question().is_some() {
                continue;
            }
            // Filter headers have to be compared, so all peers are asked. As BIP-157 requires, each must have
            // shown the last block of the request or one above it.
            let filter_headers = get_filter_headers.as_ref().filter(|(_, stop_height)| {
                shown_height(chain, peer) >= *stop_height && !chain.has_answered(id)
            });
            if let Some((request, _)) = filter_headers {
                let question = Question::FilterHeaders(request.start_height, request.stop_hash);
                let message = MainThreadMessage::GetFilterHeaders(request.clone());
                ask.push((id, question, message));
                continue;
            }
            let ask_again = |(at, newest): (Instant, BlockHash)| {
                let is_due = newest != tip || at.elapsed() >= ASK_LAGGING_PEER_EVERY;
                is_due && !has_newest(chain, peer)
            };
            if peer.has_more || !one_syncs && peer.headers_asked.is_none_or(ask_again) {
                peer.headers_asked = Some((Instant::now(), tip));
                ask.push((id, Question::Headers, get_headers.clone()));
            }
        }
        for (id, question, message) in ask {
            self.peer_map.ask(id, question, message);
        }
        self.ask_for_block();
        self.ask_for_filters();
    }

    // As BIP-157 recommends, blocks come from random peers.
    fn ask_for_block(&mut self) {
        // The line has failed then, and not the peer. Of a single one that can't be told.
        if self.required_peers > 1 && self.peer_map.greeted().next().is_none() {
            self.block_asked = None;
        }
        let Some((hash, block_type)) = self.block_queue.pop() else {
            return;
        };
        // A single peer can't send filters beside a block. If it has cost one already, they go first, unless the
        // client takes no more of them: it may be waiting for the block.
        if self.required_peers == 1
            && self.block_asked.is_some_and(|(asked, _)| asked == hash)
            && self.state != NodeState::FiltersSynced
            && self.dialog.can_fit_filter_batch()
        {
            return;
        }
        let chain = &self.chain;
        let height = chain.header_chain.height_of_hash_canonical_only(hash);
        if self
            .peer_map
            .is_asked(|open| matches!(open, Question::Block(asked, _) if asked == hash))
        {
            return;
        }
        let has_block = |_, peer: &ManagedPeer| Some(shown_height(chain, peer)) >= height;
        if let Some(id) = self.peer_map.random_free(has_block) {
            // It has the line to itself. If it has cost a peer then, the filters go on beside it, and it has the
            // line again once a batch was read: on a weak line a large block takes too long beside them.
            let may_pause = |(asked, filters_read)| asked != hash || filters_read;
            let alone = self.block_asked.is_none_or(may_pause);
            self.block_asked = Some((hash, false));
            let message = MainThreadMessage::GetBlock(hash, block_type);
            self.peer_map.ask(id, Question::Block(hash, alone), message);
        }
    }

    // Filters are checked against headers the required peers agreed on, so one copy is enough, from one of
    // them: these are known to have the blocks.
    fn ask_for_filters(&mut self) {
        let chain = &self.chain;
        let on_their_way = self
            .peer_map
            .is_asked(|open| matches!(open, Question::Block(_, true) | Question::Filters(_, true)));
        if !self.filters_begun
            || on_their_way
            || !chain.is_agreed_filter_missing()
            || !self.dialog.can_fit_filter_batch()
        {
            return;
        }
        let agreed = chain.agreed_peers();
        if let Some(id) = self.peer_map.random_free(|id, _| agreed.contains(&id)) {
            let request = self.chain.next_filter_message();
            let question = Question::Filters(request.stop_hash, true);
            let message = MainThreadMessage::GetFilters(request);
            self.peer_map.ask(id, question, message);
        } else if !self.peer_map.greeted().any(|(id, _)| agreed.contains(&id)) {
            // None of them is left, so the peers that took their place have to agree first
            self.chain.header_chain.forget_unchecked_commitments();
            self.filters_begun = false;
            self.state = self.state.min(NodeState::HeadersSynced);
        }
    }

    fn block_shown(&mut self, peer_id: PeerId, block: BlockHash) {
        let height = |hash| self.chain.header_chain.height_of_hash(hash);
        if let Some(peer) = self.peer_map.greeted_peer(peer_id) {
            if height(block).is_none() {
                // Once for each such block
                if peer.told.replace(block) != Some(block) {
                    peer.headers_asked = None;
                }
            } else if height(block) >= peer.shown.and_then(height) {
                peer.shown = Some(block);
            }
        }
    }

    // One on another branch of the same height can't agree on the newest block either.
    fn replace_lagging_peer(&mut self) {
        let chain = &self.chain;
        if let Some(id) = self.peer_map.lagging(|peer| has_newest(chain, peer)) {
            self.replace_peer(id, ConnectionFailure::Lagging);
        }
    }

    fn replace_peer(&mut self, id: PeerId, reason: ConnectionFailure) {
        self.dialog.send_warning(Warning::ConnectionFailed(reason));
        self.peer_map
            .send_message(id, MainThreadMessage::Disconnect);
    }

    fn headers_request(&self) -> GetHeadersMessage {
        GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        }
    }

    // Broadcast transactions according to the configured policy
    async fn broadcast_transaction(&self, broadcast: ClientRequest<Package, Wtxid>) {
        let mut queue = self.peer_map.tx_queue.lock().await;
        let (transaction, oneshot) = broadcast.into_values();
        queue.add_to_queue(transaction, oneshot);
        drop(queue);
        crate::debug!("Sending transaction to a random peer");
        self.peer_map
            .send_random(MainThreadMessage::BroadcastPending);
    }

    // Try to continue with the syncing process
    fn advance_state(&mut self, last_block: &mut LastBlockMonitor) {
        match self.state {
            NodeState::Behind => {
                let answered = self.peer_map.greeted().any(|(_, peer)| peer.answered);
                if answered && !self.peer_map.greeted().any(|(_, p)| p.syncs_headers()) {
                    self.state = NodeState::HeadersSynced;
                    self.peer_map.broadcast(MainThreadMessage::SendHeaders);
                    // Those that came later were checked when they greeted
                    let peers = self.peer_map.greeted();
                    let unfit = peers.filter(|(_, peer)| !peer.offers_filters());
                    for id in unfit.map(|(id, _)| id).collect::<Vec<_>>() {
                        self.replace_peer(id, ConnectionFailure::NoCompactFilters);
                    }
                }
            }
            NodeState::HeadersSynced => {
                if self.headers_only_sync {
                    self.state = NodeState::FiltersSynced;
                    self.headers_only_sync = false;
                    let tip = self.chain.header_chain.height();
                    self.chain.assume_checked_to(tip);
                    self.emit_sync_complete();
                } else if self.chain.is_cf_headers_synced() {
                    self.state = NodeState::FilterHeadersSynced;
                }
            }
            NodeState::FilterHeadersSynced => {
                if self.chain.is_filters_synced() {
                    self.state = NodeState::FiltersSynced;
                    self.filters_begun = false;
                    self.emit_sync_complete();
                } else {
                    self.filters_begun = true;
                }
            }
            NodeState::FiltersSynced => {
                if last_block.stale() {
                    self.dialog.send_warning(Warning::PotentialStaleTip);
                    crate::debug!("Disconnecting from remote nodes to find new connections");
                    self.peer_map.broadcast(MainThreadMessage::Disconnect);
                    last_block.reset();
                }
            }
        }
    }

    fn emit_sync_complete(&self) {
        let update = SyncUpdate::new(
            Checkpoint::new(
                self.chain.header_chain.height(),
                self.chain.header_chain.tip_hash(),
            ),
            self.chain.last_ten(),
        );
        self.dialog.send_event(Event::FiltersSynced(update));
    }

    // When syncing headers we are only interested in one peer to start
    fn next_required_peers(&self) -> PeerRequirement {
        match self.state {
            NodeState::Behind => 1,
            _ => self.required_peers,
        }
    }

    // We accepted a handshake with a peer but we may disconnect if they do not support CBF
    async fn handle_version(
        &mut self,
        nonce: PeerId,
        version_message: VersionMessage,
    ) -> Result<Option<MainThreadMessage>, NodeError> {
        if version_message.version < WTXID_VERSION {
            self.dialog.send_warning(Warning::ConnectionFailed(
                ConnectionFailure::UnsupportedVersion,
            ));
            self.peer_map.ban(nonce).await;
            return Ok(Some(MainThreadMessage::Disconnect));
        }
        match self.state {
            NodeState::Behind => (),
            _ => {
                if !version_message.services.has(ServiceFlags::COMPACT_FILTERS)
                    || !version_message.services.has(ServiceFlags::NETWORK)
                {
                    self.dialog.send_warning(Warning::ConnectionFailed(
                        ConnectionFailure::NoCompactFilters,
                    ));
                    self.peer_map.ban(nonce).await;
                    return Ok(Some(MainThreadMessage::Disconnect));
                }
            }
        }
        self.peer_map.tried(nonce).await;
        // First we signal for ADDRV2 support
        self.peer_map
            .send_message(nonce, MainThreadMessage::SendAddrV2);
        // Then for BIP 339 witness transaction broadcast
        self.peer_map
            .send_message(nonce, MainThreadMessage::WtxidRelay);
        self.peer_map.send_message(nonce, MainThreadMessage::Verack);
        if self.state != NodeState::Behind {
            self.peer_map
                .send_message(nonce, MainThreadMessage::SendHeaders);
        }
        // Request peer addresses unless restricted to the whitelist only.
        if !self.peer_map.whitelist_only {
            crate::debug!("Requesting new addresses");
            self.peer_map
                .send_message(nonce, MainThreadMessage::GetAddr);
        }
        // Inform the user we are connected to all required peers
        if self.peer_map.live().eq(&self.required_peers) {
            self.dialog.send_info(Info::ConnectionsMet);
        }
        Ok(None)
    }

    // Block headers may answer a request or announce a block, which can't be told apart.
    async fn handle_headers(
        &mut self,
        peer_id: PeerId,
        headers: Vec<Header>,
    ) -> Option<MainThreadMessage> {
        let last = headers.last().map(Header::block_hash);
        let is_full = headers.len() >= MAX_HEADERS;
        let newest = self.chain.header_chain.tip_hash();
        let has_new = match self.chain.sync_chain(headers) {
            Ok(HeaderSyncEffect::Empty) => false,
            Ok(effect) => {
                // Otherwise it is on another branch
                if self.chain.header_chain.tip_hash() != newest {
                    self.peer_map.wait_for_new_block();
                }
                self.state = self.state.min(NodeState::HeadersSynced);
                self.dialog
                    .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                if let HeaderSyncEffect::Reorg(reorgs) = effect {
                    self.block_queue.remove(&reorgs);
                }
                true
            }
            Err(_) => {
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(Misbehavior::InvalidHeaders));
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        };
        if let Some(peer) = self.peer_map.greeted_peer(peer_id) {
            peer.answered(|question| *question == Question::Headers);
            peer.answered = true;
            peer.has_more = is_full && has_new;
            if peer.has_more {
                self.state = NodeState::Behind;
            }
        }
        if let Some(last) = last {
            self.block_shown(peer_id, last);
        }
        None
    }

    // Compact filter headers may result in a number of outcomes, including the need to audit filters.
    async fn handle_cf_headers(
        &mut self,
        peer_id: PeerId,
        cf_headers: CFHeaders,
    ) -> Option<MainThreadMessage> {
        let stop_hash = cf_headers.stop_hash;
        let peer = self.peer_map.greeted_peer(peer_id);
        let question = peer.and_then(|peer| {
            peer.answered(|q| matches!(q, Question::FilterHeaders(_, stop) if *stop == stop_hash))
        });
        // Nobody asked for it, or something else is needed by now
        if !matches!(question, Some(Question::FilterHeaders(start, stop)) if self.chain.is_cf_header_request((start, stop)))
        {
            return None;
        }
        // All that agree have to be connected at the same time, or a few peers that come and go could outvote the
        // honest ones
        let connected: Vec<_> = self.peer_map.greeted().map(|(id, _)| id).collect();
        self.chain.forget_votes_of_others(&connected);
        match self.chain.sync_cf_headers(peer_id, cf_headers) {
            Ok(CFHeaderChanges::Conflict) => {
                self.dialog.send_warning(Warning::PeerMisbehaved(
                    Misbehavior::ConflictingFilterHeaders,
                ));
                Some(MainThreadMessage::Disconnect)
            }
            Ok(_) => None,
            Err(e) => {
                let misbehavior = match e {
                    CFHeaderSyncError::UnrequestedStophash => Misbehavior::UnsolicitedMessage,
                    CFHeaderSyncError::KnownHeaderMismatch(height) => {
                        Misbehavior::KnownFilterHeaderMismatch { height }
                    }
                    _ => Misbehavior::InvalidFilterHeaders,
                };
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(misbehavior));
                self.peer_map.ban(peer_id).await;
                self.peer_map
                    .send_message(peer_id, MainThreadMessage::Disconnect);
                None
            }
        }
    }

    // Handle a new compact block filter
    async fn handle_filter(
        &mut self,
        peer_id: PeerId,
        filter: CFilter,
    ) -> Option<MainThreadMessage> {
        let (mut question, mut ended) = (None, None);
        if let Some(peer) = self.peer_map.greeted_peer(peer_id) {
            question = peer.question();
            // The last one ends the batch, needed or not
            ended = peer.answered(
                |q| matches!(q, Question::Filters(stop, _) if *stop == filter.block_hash),
            );
        }
        let outdated = matches!(question, Some(Question::Filters(_, false)));
        match self.chain.sync_filter(filter) {
            Ok(_) => {
                let alone = |open| matches!(open, Question::Block(_, true));
                if let Some((_, filters_read)) = &mut self.block_asked {
                    *filters_read |= ended.is_some() && !self.peer_map.is_asked(alone);
                }
                None
            }
            // The rest of a batch from before the client looked back, unless it is false
            Err(e) if outdated && !matches!(e, CFilterSyncError::MisalignedFilterHash) => None,
            Err(e) => {
                let misbehavior = match e {
                    CFilterSyncError::UnrequestedStophash => Misbehavior::UnsolicitedMessage,
                    _ => Misbehavior::InvalidFilter,
                };
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(misbehavior));
                self.peer_map.ban(peer_id).await;
                Some(MainThreadMessage::Disconnect)
            }
        }
    }

    // Scan a block for transactions.
    async fn handle_block(&mut self, peer_id: PeerId, block: Block) -> Option<MainThreadMessage> {
        let block_hash = block.block_hash();
        if let Some(peer) = self.peer_map.greeted_peer(peer_id) {
            peer.answered(|q| matches!(q, Question::Block(hash, _) if *hash == block_hash));
        }
        let height = match self.chain.header_chain.height_of_hash(block_hash) {
            Some(height) => height,
            None => {
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(Misbehavior::UnknownBlock));
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        };
        if !block.check_merkle_root() {
            self.dialog
                .send_warning(Warning::PeerMisbehaved(Misbehavior::InvalidMerkleRoot));
            self.peer_map.ban(peer_id).await;
            return Some(MainThreadMessage::Disconnect);
        }
        let process_block_response = self.block_queue.process_block(&block_hash);
        match process_block_response {
            ProcessBlockResponse::Accepted { block_recipient } => {
                self.dialog
                    .send_info(Info::BlockReceived(block.block_hash()));
                let send_err = block_recipient
                    .send(Ok(IndexedBlock::new(height, block)))
                    .is_err();
                if send_err {
                    self.dialog.send_warning(Warning::ChannelDropped);
                };
            }
            ProcessBlockResponse::LateResponse => {
                crate::debug!(format!(
                    "Peer {} responded late to a request for hash {}",
                    peer_id, block_hash
                ));
            }
            ProcessBlockResponse::UnknownHash => {
                crate::debug!(format!(
                    "Peer {} responded with an irrelevant block",
                    peer_id
                ));
            }
        }
        None
    }

    // A peer announced new blocks with an `inv` instead of `headers`. Bitcoin Core
    // falls back to inv-of-tip, even after BIP-130 `sendheaders`, when more than
    // eight blocks connect in a single announcement round or when a block queued
    // for announcement was reorganized away. The announcing peer is asked for the
    // headers, and its answer drives any state changes. Deliberately no `NodeState`
    // mutation, no tip assumption, and no `LastBlockMonitor` reset on the inv itself.
    fn handle_inventory_blocks(&mut self, peer_id: PeerId, blocks: Vec<BlockHash>) {
        for block in blocks {
            self.block_shown(peer_id, block);
        }
    }

    // Clear the filter hash cache and redownload the filters.
    fn rescan(&mut self, height_opt: Option<u32>) {
        match self.state {
            NodeState::Behind | NodeState::HeadersSynced => (),
            _ => {
                self.headers_only_sync = false;
                self.filters_begun = false;
                self.chain.clear_filters();
                self.peer_map.outdate_filters();
                if let Some(height) = height_opt {
                    self.chain.assume_checked_to(height);
                }
                self.state = NodeState::HeadersSynced;
            }
        }
    }
}

// The height of the highest block of our chain that the peer is known to have. Every peer has the genesis block.
fn shown_height(chain: &Chain, peer: &ManagedPeer) -> u32 {
    let blocks = [peer.shown, peer.told].into_iter().flatten();
    let heights = blocks.filter_map(|hash| chain.header_chain.height_of_hash_canonical_only(hash));
    heights.max().unwrap_or(0)
}

// A peer can't show the block of a checkpoint.
fn has_newest(chain: &Chain, peer: &ManagedPeer) -> bool {
    let chain_is_known = chain
        .header_chain
        .header_at_hash(chain.header_chain.tip_hash())
        .is_some();
    !chain_is_known || shown_height(chain, peer) >= chain.header_chain.height()
}

#[cfg(test)]
mod simulation;
