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
    time::MissedTickBehavior,
};

use crate::{
    chain::{
        block_queue::{BlockQueue, ProcessBlockResponse},
        chain::Chain,
        error::{CFHeaderSyncError, CFilterSyncError},
        CFHeaderChanges, ChainState, Checkpoint, FilterCheck, HeaderSyncEffect, IndexedHeader,
    },
    error::FetchBlockError,
    messages::ClientRequest,
    network::{
        peer_map::{ManagedPeer, PeerMap},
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
    // The peer that was asked for filters, until the last one of the batch arrives
    filter_peer: Option<PeerId>,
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
                block_queue: BlockQueue::new(peer_timeout_config.response_timeout),
                client_rx,
                peer_thread_rx,
                headers_only_sync,
                filter_peer: None,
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
            self.ask_lagging_peers();
            // Connect to more peers if we need them and remove old connections
            self.dispatch().await?;
            // If there are blocks we need in the queue, we should request them of a random peer
            self.get_blocks();
            // Either handle a message from a remote peer or from our client
            select! {
                peer = self.peer_thread_rx.recv() => {
                    match peer {
                        // Nothing from it counts anymore
                        Some(peer_thread) if self.peer_map.is_dropped(peer_thread.nonce) => continue,
                        Some(peer_thread) => {
                            match peer_thread.message {
                                PeerMessage::Version(version) => {
                                    self.peer_map.set_services(peer_thread.nonce, version.services);
                                    let response = self.handle_version(peer_thread.nonce, version).await?;
                                    self.peer_map.send_message(peer_thread.nonce, response);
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
                                    match self.handle_inventory_blocks(peer_thread.nonce, blocks) {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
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

    // Request the next filters, unless they are on their way. Filters are checked against headers the required
    // peers agreed on, so one copy is enough. A peer may only be asked for blocks it has, which is known of
    // those that agreed. If none of them is left, the peers that took their place have to agree first.
    fn request_filters(&mut self) {
        let on_their_way = self
            .filter_peer
            .is_some_and(|peer| self.peer_map.is_connected(peer));
        if on_their_way
            || !self.chain.is_agreed_filter_missing()
            || !self.dialog.can_fit_filter_batch()
        {
            return;
        }
        let request = MainThreadMessage::GetFilters(self.chain.next_filter_message());
        self.filter_peer = self
            .peer_map
            .send_random_of(self.chain.agreed_peers(), request);
        // In any other state they are about to agree on a new block already
        if self.filter_peer.is_none() && self.state == NodeState::FilterHeadersSynced {
            self.chain.header_chain.forget_unchecked_commitments();
            self.state = NodeState::HeadersSynced;
            self.request_filter_headers();
        }
    }

    // Filter headers have to be compared, so all peers are asked that are known to have the blocks.
    fn request_filter_headers(&mut self) {
        let peers: Vec<_> = self.peer_map.greeted().map(|(id, _)| id).collect();
        for id in peers {
            if let Some(request) = self.filter_headers_request(id) {
                self.peer_map.send_message(id, request);
            }
        }
    }

    // As BIP-157 requires, the peer must have shown the last block of the request or one above it. It isn't
    // asked while another answer or a batch of filters is on its way: peers answer in order, so a slow one
    // would be dropped before its turn comes.
    fn filter_headers_request(&mut self, peer_id: PeerId) -> Option<MainThreadMessage> {
        if self.state == NodeState::Behind
            || self.headers_only_sync
            || self.filter_peer == Some(peer_id)
            || self.chain.is_cf_headers_synced()
        {
            return None;
        }
        let request = self.chain.next_cf_header_message();
        let chain = &self.chain.header_chain;
        let stop_height = chain.height_of_hash_canonical_only(request.stop_hash)?;
        let peer = self.peer_map.greeted_peer(peer_id)?;
        let shown_height = peer
            .shown
            .and_then(|hash| chain.height_of_hash_canonical_only(hash));
        // Every peer has the genesis block, and none sends it
        if shown_height.unwrap_or(0) < stop_height || peer.filter_headers_due.is_some() {
            return None;
        }
        peer.filter_headers_due = Some((request.start_height, request.stop_hash));
        Some(MainThreadMessage::GetFilterHeaders(request))
    }

    fn block_shown(&mut self, peer_id: PeerId, block: BlockHash) {
        let height = |hash| self.chain.header_chain.height_of_hash(hash);
        if let Some(peer) = self.peer_map.greeted_peer(peer_id) {
            if height(block).is_some_and(|new| Some(new) >= peer.shown.and_then(height)) {
                peer.shown = Some(block);
            }
        }
    }

    // Ask for block headers until a peer has shown the newest block. One on another branch of the same height
    // can't agree on it either.
    fn ask_lagging_peers(&mut self) {
        let chain = &self.chain.header_chain;
        // A peer can't show the block of a checkpoint
        if chain.header_at_hash(chain.tip_hash()).is_none() {
            return;
        }
        let has_newest = |peer: &ManagedPeer| {
            let shown = peer.shown;
            let shown = shown.and_then(|hash| chain.height_of_hash_canonical_only(hash));
            shown.unwrap_or(0) >= chain.height()
        };
        // While the block headers sync, a newer one may arrive any moment
        let ask_at_once = self.state != NodeState::Behind;
        let (ask, replace) = self
            .peer_map
            .lagging(has_newest, self.filter_peer, ask_at_once);
        for id in ask {
            let request = MainThreadMessage::GetHeaders(self.headers_request());
            self.peer_map.send_message(id, request);
        }
        if let Some(id) = replace {
            self.dialog
                .send_warning(Warning::ConnectionFailed(ConnectionFailure::Lagging));
            self.peer_map
                .send_message(id, MainThreadMessage::Disconnect);
        }
    }

    fn headers_request(&self) -> GetHeadersMessage {
        GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        }
    }

    // If there are blocks in the queue, we should request them of a random peer
    fn get_blocks(&mut self) {
        if let Some(block_request) = self.pop_block_queue() {
            crate::debug!("Sending block request to random peer");
            self.peer_map.send_random(block_request);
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
            // This state is updated upon receiving new block headers
            NodeState::Behind => (),
            NodeState::HeadersSynced => {
                if self.headers_only_sync {
                    self.state = NodeState::FiltersSynced;
                    self.headers_only_sync = false;
                    let tip = self.chain.header_chain.height();
                    self.chain.assume_checked_to(tip);
                    self.emit_sync_complete();
                } else if self.chain.is_cf_headers_synced() {
                    self.state = NodeState::FilterHeadersSynced;
                } else if self.filters_begun {
                    // Only a new block is not agreed on yet
                    self.request_filters();
                }
            }
            NodeState::FilterHeadersSynced => {
                if self.chain.is_filters_synced() {
                    self.state = NodeState::FiltersSynced;
                    self.filters_begun = false;
                    self.emit_sync_complete();
                } else {
                    self.filters_begun = true;
                    self.request_filters();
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

    // After we receiving some chain-syncing message, we decide what chain of data needs to be
    // requested next.
    fn next_stateful_message(&mut self, peer_id: PeerId) -> Option<MainThreadMessage> {
        if self.state == NodeState::Behind {
            return Some(MainThreadMessage::GetHeaders(self.headers_request()));
        }
        self.filter_headers_request(peer_id)
    }

    // We accepted a handshake with a peer but we may disconnect if they do not support CBF
    async fn handle_version(
        &mut self,
        nonce: PeerId,
        version_message: VersionMessage,
    ) -> Result<MainThreadMessage, NodeError> {
        if version_message.version < WTXID_VERSION {
            self.dialog.send_warning(Warning::ConnectionFailed(
                ConnectionFailure::UnsupportedVersion,
            ));
            self.peer_map.ban(nonce).await;
            return Ok(MainThreadMessage::Disconnect);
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
                    return Ok(MainThreadMessage::Disconnect);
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
        // Even if we start the node as caught up in terms of height, we need to check for reorgs. So we can send this unconditionally.
        Ok(MainThreadMessage::GetHeaders(self.headers_request()))
    }

    // We always send headers to our peers, so our next message depends on our state
    async fn handle_headers(
        &mut self,
        peer_id: PeerId,
        headers: Vec<Header>,
    ) -> Option<MainThreadMessage> {
        let last = headers.last().map(Header::block_hash);
        match self.chain.sync_chain(headers) {
            Ok(effect) => match effect {
                HeaderSyncEffect::Added => {
                    self.peer_map.wait_anew(true);
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                }
                HeaderSyncEffect::Empty => {
                    if self.state == NodeState::Behind {
                        self.state = NodeState::HeadersSynced;
                        // The others are asked for the new blocks now
                        self.peer_map.wait_anew(false);
                        self.peer_map
                            .send_message(peer_id, MainThreadMessage::SendHeaders);
                    }
                }
                HeaderSyncEffect::Reorg(reorgs) => {
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                    self.block_queue.remove(&reorgs);
                    // The filters of the common blocks may come twice now, as the peer doesn't stop
                    self.filter_peer = None;
                    self.peer_map.wait_anew(true);
                }
            },
            Err(_) => {
                self.dialog
                    .send_warning(Warning::PeerMisbehaved(Misbehavior::InvalidHeaders));
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        }
        if let Some(peer) = self.peer_map.greeted_peer(peer_id) {
            peer.answered = true;
        }
        if let Some(last) = last {
            self.block_shown(peer_id, last);
        }
        self.next_stateful_message(peer_id)
    }

    // Compact filter headers may result in a number of outcomes, including the need to audit filters.
    async fn handle_cf_headers(
        &mut self,
        peer_id: PeerId,
        cf_headers: CFHeaders,
    ) -> Option<MainThreadMessage> {
        if let Some(peer) = self.peer_map.greeted_peer(peer_id) {
            let answers = |due: &mut (u32, BlockHash)| due.1 == cf_headers.stop_hash;
            if let Some(asked) = peer.filter_headers_due.take_if(answers) {
                // Something else is needed by now
                if !self.chain.is_cf_header_request(asked) {
                    if let Some(request) = self.filter_headers_request(peer_id) {
                        self.peer_map.send_message(peer_id, request);
                    }
                    return None;
                }
            }
        }
        match self.chain.sync_cf_headers(peer_id, cf_headers) {
            Ok(potential_message) => match potential_message {
                CFHeaderChanges::AddedToQueue => None,
                CFHeaderChanges::Extended => {
                    self.request_filter_headers();
                    None
                }
                CFHeaderChanges::Conflict => {
                    self.dialog.send_warning(Warning::PeerMisbehaved(
                        Misbehavior::ConflictingFilterHeaders,
                    ));
                    Some(MainThreadMessage::Disconnect)
                }
            },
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
        match self.chain.sync_filter(filter) {
            Ok(potential_message) => {
                let FilterCheck { was_last_in_batch } = potential_message;
                if was_last_in_batch {
                    self.filter_peer = None;
                    // Before it may be busy again
                    if let Some(request) = self.filter_headers_request(peer_id) {
                        self.peer_map.send_message(peer_id, request);
                    }
                    self.request_filters();
                }
                None
            }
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

    // The block queue holds all the block hashes we may be interested in
    fn pop_block_queue(&mut self) -> Option<MainThreadMessage> {
        if matches!(
            self.state,
            NodeState::FilterHeadersSynced | NodeState::FiltersSynced
        ) {
            let next_block = self.block_queue.pop();
            return next_block
                .map(|(hash, block_type)| MainThreadMessage::GetBlock(hash, block_type));
        }
        None
    }

    // A peer announced new blocks with an `inv` instead of `headers`. Bitcoin Core
    // falls back to inv-of-tip, even after BIP-130 `sendheaders`, when more than
    // eight blocks connect in a single announcement round or when a block queued
    // for announcement was reorganized away. Probe the announcing peer with
    // `getheaders` and let the response drive any state changes through the usual
    // `handle_headers` path. Deliberately no `NodeState` mutation, no filter queue
    // changes, no tip assumption, and no `LastBlockMonitor` reset on the inv itself.
    fn handle_inventory_blocks(
        &mut self,
        peer_id: PeerId,
        blocks: Vec<BlockHash>,
    ) -> Option<MainThreadMessage> {
        for block in &blocks {
            self.block_shown(peer_id, *block);
        }
        // A header sync is already in progress.
        if self.state == NodeState::Behind {
            return None;
        }
        if blocks
            .into_iter()
            .all(|block| self.chain.header_chain.contains(block))
        {
            return self.filter_headers_request(peer_id);
        }
        Some(MainThreadMessage::GetHeaders(self.headers_request()))
    }

    // Clear the filter hash cache and redownload the filters.
    fn rescan(&mut self, height_opt: Option<u32>) {
        match self.state {
            NodeState::Behind | NodeState::HeadersSynced => (),
            _ => {
                self.headers_only_sync = false;
                self.filters_begun = false;
                self.chain.clear_filters();
                self.filter_peer = None;
                if let Some(height) = height_opt {
                    self.chain.assume_checked_to(height);
                }
                self.state = NodeState::HeadersSynced;
                self.request_filter_headers();
            }
        }
    }
}
