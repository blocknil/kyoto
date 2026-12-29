use std::{collections::HashSet, fmt::Debug, net::IpAddr, sync::Arc, time::Duration};

use crate::network::addrman::Record;
use bitcoin::{
    key::rand,
    p2p::{address::AddrV2, ServiceFlags},
    BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction,
};
use rand::{
    rngs::StdRng,
    seq::{IteratorRandom, SliceRandom},
    SeedableRng,
};
use tokio::{
    sync::{
        mpsc::{self, error::TrySendError, Receiver, Sender},
        Mutex,
    },
    task::JoinHandle,
    time::Instant,
};

use crate::{
    broadcaster::BroadcastQueue,
    default_port_from_network,
    network::{
        dns::{bootstrap_dns, resolve_hostname_socks5},
        error::PeerError,
        gossip::GossipMonitor,
        peer::Peer,
        PeerId, PeerTimeoutConfig, RelayPolicy,
    },
    BlockType, Dialog, TrustedPeer, TrustedPeerInner,
};

use super::{AddressBook, ConnectionType, MainThreadMessage, PeerThreadMessage};

// How many addresses are drawn from the address book before giving up on finding a new peer.
const NEW_PEER_SELECT_ATTEMPTS: usize = 20;

// The required peers have to agree on each new block, so one that doesn't show it stops the sync. These are
// rules of our own, as BIP-157 only asks to disconnect peers with significantly less work.
pub(crate) const ASK_LAGGING_PEER_EVERY: Duration = Duration::from_secs(10);
// For a block that arrives while the peer is connected. An honest peer normally has it within seconds, and a
// client that hears nothing may give up after a minute.
const PATIENCE_FOR_NEW_BLOCK: Duration = Duration::from_secs(30);
// For a peer that lags behind when it connects. It missed the block before, and the client may be waiting for
// its first sync.
const PATIENCE_AT_GREETING: Duration = Duration::from_secs(10);

fn deliver(
    main_thread_tx: &Sender<MainThreadMessage>,
    handle: &JoinHandle<Result<(), PeerError>>,
    message: MainThreadMessage,
) -> bool {
    match main_thread_tx.try_send(message) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            handle.abort();
            false
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

#[cfg(not(test))]
fn random() -> StdRng {
    StdRng::from_entropy()
}

// So that a simulation can be repeated
#[cfg(test)]
thread_local! {
    static SEED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn seed_random(seed: u64) {
    SEED.set(seed);
}

#[cfg(test)]
fn random() -> StdRng {
    SEED.set(SEED.get().wrapping_add(1 << 32));
    StdRng::seed_from_u64(SEED.get())
}

#[cfg(not(test))]
type Peers = std::collections::HashMap<PeerId, ManagedPeer>;
#[cfg(test)]
type Peers = std::collections::BTreeMap<PeerId, ManagedPeer>;

// Preferred peers to connect to based on the user configuration
type Whitelist = Vec<TrustedPeer>;

// What a peer can be asked for
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Question {
    Headers,
    // The first height and the last block
    FilterHeaders(u32, BlockHash),
    Block(BlockHash),
    // The last block, and whether the filters are still needed since the client looked back
    Filters(BlockHash, bool),
}

// A peer that is or was connected to the node
#[derive(Debug)]
pub(crate) struct ManagedPeer {
    record: Record,
    broadcast_min: FeeRate,
    main_thread_tx: Sender<MainThreadMessage>,
    handle: JoinHandle<Result<(), PeerError>>,
    // When its version message arrived
    greeted: Option<Instant>,
    // What it was asked for and has not answered yet, and since when. It gets nothing else until then: peers
    // answer in order, so another request would only wait there while its time runs out.
    question: Option<(Question, Instant)>,
    // The highest block we know that it has sent in a `headers` or `inv` message
    pub(crate) shown: Option<BlockHash>,
    // The last block it told of that we didn't know, and whether to ask for it
    pub(crate) told: Option<BlockHash>,
    pub(crate) ask_for_told: bool,
    // When it was last asked for block headers, and which was our newest block then
    pub(crate) headers_asked: Option<(Instant, BlockHash)>,
    // Whether it has sent block headers, if only an empty message
    pub(crate) answered: bool,
    // Whether its last answer was full, so that there may be more
    pub(crate) has_more: bool,
    // Since when it is known to lack the newest block, without the time it was busy
    pub(crate) lags: Option<Instant>,
    // Whether a new block has arrived since it is connected
    new_block: bool,
}

impl ManagedPeer {
    // Time in which it was busy doesn't count as lagging.
    pub(crate) fn answered(&mut self, answers: impl Fn(&Question) -> bool) -> Option<Question> {
        let (question, asked) = self.question.take_if(|(question, _)| answers(question))?;
        if let Some(lags) = self.lags.as_mut().filter(|_| question != Question::Headers) {
            *lags += asked.elapsed();
        }
        Some(question)
    }

    pub(crate) fn question(&self) -> Option<Question> {
        self.question.map(|(question, _)| question)
    }

    // Until it has sent all its block headers, no other peer is asked for them.
    pub(crate) fn syncs_headers(&self) -> bool {
        self.has_more && matches!(self.question(), None | Some(Question::Headers))
    }
}

/// A peer that is used solely for watching incoming transaction gossip.
#[derive(Debug)]
struct GossipPeer {
    id: PeerId,
    record: Record,
    main_thread_tx: Sender<MainThreadMessage>,
    handle: JoinHandle<Result<(), PeerError>>,
}

#[derive(Debug, Default)]
enum GossipSubscriptionStatus {
    Subscribed {
        monitor: Arc<Mutex<GossipMonitor>>,
        active_peer: Option<GossipPeer>,
    },
    #[default]
    Unsubscribed,
}

// The `PeerMap` manages connections with peers, adds and bans peers, and manages the peer database
#[derive(Debug)]
pub(crate) struct PeerMap {
    pub(crate) tx_queue: Arc<Mutex<BroadcastQueue>>,
    pub(crate) whitelist_only: bool,
    current_id: PeerId,
    network: Network,
    block_type: BlockType,
    peer_thread_tx: Sender<PeerThreadMessage>,
    map: Peers,
    // Told to disconnect, but some of their messages may still be waiting
    dropped: HashSet<PeerId>,
    gossip: GossipSubscriptionStatus,
    db: Arc<Mutex<AddressBook>>,
    connector: ConnectionType,
    whitelist: Whitelist,
    dialog: Arc<Dialog>,
    timeout_config: PeerTimeoutConfig,
}

impl PeerMap {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer_thread_tx: Sender<PeerThreadMessage>,
        network: Network,
        block_type: BlockType,
        whitelist: Whitelist,
        whitelist_only: bool,
        dialog: Arc<Dialog>,
        connection_type: ConnectionType,
        timeout_config: PeerTimeoutConfig,
    ) -> Self {
        Self {
            tx_queue: Arc::new(Mutex::new(BroadcastQueue::new())),
            whitelist_only,
            current_id: PeerId(0),
            network,
            block_type,
            peer_thread_tx,
            map: Peers::new(),
            dropped: HashSet::new(),
            gossip: GossipSubscriptionStatus::Unsubscribed,
            db: Arc::new(Mutex::new(AddressBook::new())),
            connector: connection_type,
            whitelist,
            dialog,
            timeout_config,
        }
    }

    // Remove any finished connections
    pub fn clean(&mut self) {
        self.map.retain(|_, peer| !peer.handle.is_finished());
    }

    // The number of peers with live connections
    pub fn live(&self) -> usize {
        self.map
            .values()
            .filter(|peer| !peer.handle.is_finished())
            .count()
    }

    // Add a new trusted peer to the whitelist
    pub fn add_trusted_peer(&mut self, peer: TrustedPeer) {
        self.whitelist.push(peer);
    }

    pub async fn dispatch(&mut self, loaded_peer: Record) -> Result<(), PeerError> {
        let (id, peer) = self
            .spawn_peer(loaded_peer, RelayPolicy::BlocksOnly)
            .await?;
        self.map.insert(id, peer);
        Ok(())
    }

    pub async fn dispatch_gossip(&mut self, loaded_peer: Record) -> Result<(), PeerError> {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Subscribed {
                monitor,
                active_peer: _,
            } => {
                let relay_policy = RelayPolicy::Transactions(Arc::clone(&monitor));
                // Assign first in case the connection fails. The user still wants to be subscribed.
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor: Arc::clone(&monitor),
                    active_peer: None,
                };
                let (
                    id,
                    ManagedPeer {
                        record,
                        main_thread_tx,
                        handle,
                        ..
                    },
                ) = self.spawn_peer(loaded_peer, relay_policy).await?;
                // The connection loop is live. If it fails, it will be overridden by this function
                // again.
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor,
                    active_peer: Some(GossipPeer {
                        id,
                        record,
                        main_thread_tx,
                        handle,
                    }),
                };
                Ok(())
            }
            GossipSubscriptionStatus::Unsubscribed => Ok(()),
        }
    }

    // Send out a TCP connection to a new peer and begin tracking the task
    async fn spawn_peer(
        &mut self,
        loaded_peer: Record,
        relay_policy: RelayPolicy,
    ) -> Result<(PeerId, ManagedPeer), PeerError> {
        let (main_thread_tx, main_thread_rx) = mpsc::channel::<MainThreadMessage>(32);
        let (addr, port) = loaded_peer.network_addr();
        if !self.connector.can_connect(&addr) {
            let mut db_lock = self.db.lock().await;
            db_lock.failed(&loaded_peer);
            return Err(PeerError::UnreachableSocketAddr);
        }
        crate::debug!(format!("Connecting to {:?}:{}", addr, port));
        self.current_id.increment();
        let mut peer = Peer::new(
            self.current_id,
            loaded_peer.clone(),
            self.network,
            self.block_type,
            relay_policy,
            self.peer_thread_tx.clone(),
            main_thread_rx,
            Arc::clone(&self.dialog),
            Arc::clone(&self.db),
            self.timeout_config,
            Arc::clone(&self.tx_queue),
        );
        let connection = self
            .connector
            .connect(addr, port, self.timeout_config.handshake_timeout)
            .await;
        let connection = match connection {
            Ok(conn) => conn,
            Err(e) => {
                let mut db_lock = self.db.lock().await;
                db_lock.failed(&loaded_peer);
                return Err(e);
            }
        };
        let is_proxy = self.connector.is_proxy();
        let handle = tokio::spawn(async move { peer.run(connection, is_proxy).await });
        Ok((
            self.current_id,
            ManagedPeer {
                record: loaded_peer,
                broadcast_min: FeeRate::BROADCAST_MIN,
                main_thread_tx,
                handle,
                greeted: None,
                question: None,
                shown: None,
                told: None,
                ask_for_told: false,
                headers_asked: None,
                answered: false,
                has_more: false,
                lags: None,
                new_block: false,
            },
        ))
    }

    // Set the minimum fee rate this peer will accept
    pub fn set_broadcast_min(&mut self, nonce: PeerId, fee_rate: FeeRate) {
        if let Some(peer) = self.map.get_mut(&nonce) {
            peer.broadcast_min = fee_rate;
        }
    }

    // Set the services of a peer
    pub fn set_services(&mut self, nonce: PeerId, flags: ServiceFlags) {
        if let Some(peer) = self.map.get_mut(&nonce) {
            peer.record.update_service_flags(flags);
            peer.greeted = Some(Instant::now());
        }
    }

    // The connected peers that have sent their version, without those that were told to go
    pub fn greeted(&mut self) -> impl Iterator<Item = (PeerId, &mut ManagedPeer)> {
        let dropped = &self.dropped;
        let peers = self.map.iter_mut().map(|(id, peer)| (*id, peer));
        peers.filter(|(id, peer)| {
            peer.greeted.is_some() && !peer.handle.is_finished() && !dropped.contains(id)
        })
    }

    pub fn greeted_peer(&mut self, id: PeerId) -> Option<&mut ManagedPeer> {
        self.greeted().find(|(peer, _)| *peer == id).map(|(_, p)| p)
    }

    pub fn without_filters(&mut self) -> Vec<PeerId> {
        let offers = |peer: &ManagedPeer| peer.record.service_flags();
        let peers = self.greeted();
        let peers = peers.filter(|(_, p)| !offers(p).has(ServiceFlags::COMPACT_FILTERS));
        peers.map(|(id, _)| id).collect()
    }

    pub fn is_asked(&mut self, open: impl Fn(Question) -> bool) -> bool {
        self.greeted()
            .any(|(_, peer)| peer.question().is_some_and(&open))
    }

    // The client needs other filters now. Those on their way still come, but others may be asked for.
    pub fn outdate_filters(&mut self) {
        for (_, peer) in self.greeted() {
            if let Some((Question::Filters(_, needed), _)) = &mut peer.question {
                *needed = false;
            }
        }
    }

    // Ask a peer that has no open question.
    pub fn ask(&mut self, id: PeerId, question: Question, message: MainThreadMessage) {
        if let Some(peer) = self.greeted_peer(id) {
            peer.question = Some((question, Instant::now()));
            self.send_message(id, message);
        }
    }

    // A random peer without an open question, if possible one that has the newest block
    pub fn random_free(
        &mut self,
        fits: impl Fn(PeerId, &ManagedPeer) -> bool,
        has_newest: impl Fn(&ManagedPeer) -> bool,
    ) -> Option<PeerId> {
        let free = self.greeted().filter(|(_, peer)| peer.question.is_none());
        let free = free.filter(|(id, peer)| fits(*id, peer));
        let mut free: Vec<_> = free.map(|(id, peer)| (id, has_newest(peer))).collect();
        if free.iter().any(|(_, newest)| *newest) {
            free.retain(|(_, newest)| *newest);
        }
        free.choose(&mut random()).map(|(id, _)| *id)
    }

    // Start to wait anew for the peers that have not shown the newest block
    pub fn wait_for_new_block(&mut self) {
        for (_, peer) in self.greeted() {
            peer.lags = None;
            // Right after the connection it is only new to us
            let connected = peer
                .greeted
                .is_some_and(|at| at.elapsed() > PATIENCE_AT_GREETING);
            peer.new_block |= connected;
        }
    }

    // A peer to replace, as it has not shown the newest block for too long
    pub fn lagging(&mut self, has_newest: impl Fn(&ManagedPeer) -> bool) -> Option<PeerId> {
        // A block that only one peer knows may be kept back from the others on purpose
        let widely_known = self.greeted().filter(|(_, p)| has_newest(p)).count() > 1;
        let mut replace = None;
        for (id, peer) in self.greeted() {
            if has_newest(peer) {
                peer.lags = None;
            } else if peer.answered && peer.question.is_none() {
                // It is asked for the block now
                peer.lags.get_or_insert(Instant::now());
            }
            let patience = if widely_known && !peer.new_block {
                PATIENCE_AT_GREETING
            } else {
                PATIENCE_FOR_NEW_BLOCK
            };
            let busy = !matches!(peer.question(), None | Some(Question::Headers));
            if !busy && peer.lags.is_some_and(|since| since.elapsed() >= patience) {
                replace = Some(id);
            }
        }
        if replace.is_some() {
            // One at a time: the others get their time anew
            for (_, peer) in self.greeted() {
                peer.lags = peer.lags.map(|_| Instant::now());
            }
        }
        replace
    }

    // The minimum fee rate to successfully broadcast a transaction to all peers
    pub fn broadcast_min(&self) -> FeeRate {
        self.map
            .values()
            .map(|peer| peer.broadcast_min)
            .max()
            .unwrap_or(FeeRate::BROADCAST_MIN)
    }

    pub fn peer_info(&self) -> Vec<(AddrV2, ServiceFlags)> {
        self.map
            .values()
            .map(|peer| (peer.record.network_addr().0, peer.record.service_flags()))
            .collect()
    }

    // Send a message to the specified peer
    pub fn send_message(&mut self, nonce: PeerId, message: MainThreadMessage) {
        if matches!(message, MainThreadMessage::Disconnect) {
            self.dropped.insert(nonce);
        }
        if let Some(peer) = self.map.get(&nonce) {
            deliver(&peer.main_thread_tx, &peer.handle, message);
            return;
        }
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => {
                if let Some(peer) = active_peer {
                    if peer.id == nonce {
                        deliver(&peer.main_thread_tx, &peer.handle, message);
                    }
                }
            }
            GossipSubscriptionStatus::Unsubscribed => (),
        }
    }

    // Broadcast to all connected peers, returning if at least one peer received the message.
    pub fn broadcast(&mut self, message: MainThreadMessage) -> bool {
        if matches!(message, MainThreadMessage::Disconnect) {
            self.dropped.extend(self.map.keys());
        }
        let active = self.map.values().filter(|peer| !peer.handle.is_finished());
        let mut sends = Vec::new();
        for peer in active {
            sends.push(deliver(&peer.main_thread_tx, &peer.handle, message.clone()));
        }
        sends.into_iter().any(|res| res)
    }

    // Send to a random peer, returning true if the message was sent.
    pub fn send_random(&self, message: MainThreadMessage) -> bool {
        let mut rng = random();
        if let Some((_, peer)) = self.map.iter().choose(&mut rng) {
            return deliver(&peer.main_thread_tx, &peer.handle, message);
        }
        false
    }

    pub fn is_dropped(&self, id: PeerId) -> bool {
        self.dropped.contains(&id)
    }

    // Pull a peer from the configuration if we have one. If not, select a random peer from the database,
    // as long as it is not from the same netgroup. If there are no peers in the database, try DNS.
    // When `whitelist_only` is set, only whitelist peers are used.
    pub async fn next_peer(&mut self) -> Option<Record> {
        while let Some(peer) = self.whitelist.pop() {
            let port = peer
                .port
                .unwrap_or(default_port_from_network(&self.network));
            let addr = match peer.address {
                TrustedPeerInner::Addr(addr) => addr,
                TrustedPeerInner::Hostname(host) => {
                    crate::debug!(format!("Resolving hostname {host}:{port}"));
                    let lookup = match &self.connector {
                        ConnectionType::ClearNet => tokio::net::lookup_host((host.as_str(), port))
                            .await
                            .ok()
                            .map(|iter| iter.map(|sa| sa.ip()).collect::<Vec<IpAddr>>()),
                        ConnectionType::Socks5Proxy(proxy) => {
                            resolve_hostname_socks5(proxy.0, &host)
                                .await
                                .map(|ip| vec![ip])
                        }
                    };
                    match lookup {
                        Some(ips) => {
                            let resolved: Vec<AddrV2> = ips
                                .into_iter()
                                .map(|ip| match ip {
                                    IpAddr::V4(ip) => AddrV2::Ipv4(ip),
                                    IpAddr::V6(ip) => AddrV2::Ipv6(ip),
                                })
                                .collect();
                            if resolved.is_empty() {
                                crate::debug!(format!(
                                    "Hostname {host} resolved to no addresses, skipping"
                                ));
                                continue;
                            }
                            crate::debug!(format!(
                                "Resolved {host} to {} address(es)",
                                resolved.len()
                            ));
                            // Push every resolved address onto the whitelist so each is tried on
                            // a subsequent call. Reversed so the resolver's preferred order is
                            // preserved under LIFO pop.
                            for resolved_addr in resolved.into_iter().rev() {
                                self.whitelist.push(TrustedPeer {
                                    address: TrustedPeerInner::Addr(resolved_addr),
                                    port: Some(port),
                                    known_services: peer.known_services,
                                });
                            }
                            continue;
                        }
                        None => {
                            crate::debug!(format!("Failed to resolve hostname {host}"));
                            continue;
                        }
                    }
                }
            };
            crate::debug!("Using a configured peer");
            return Some(Record::new_configured(addr, port, peer.known_services));
        }
        if self.whitelist_only {
            return None;
        }
        let connected: Vec<(AddrV2, u16)> = self
            .map
            .values()
            .filter(|peer| !peer.handle.is_finished())
            .map(|peer| peer.record.network_addr())
            .collect();
        let mut db_lock = self.db.lock().await;
        if db_lock.is_empty() {
            crate::debug!("Bootstrapping peers with DNS");
            let new_peers = bootstrap_dns(self.network, &self.connector)
                .await
                .into_iter()
                .map(|ip| match ip {
                    IpAddr::V4(ip) => AddrV2::Ipv4(ip),
                    IpAddr::V6(ip) => AddrV2::Ipv6(ip),
                })
                .collect::<Vec<AddrV2>>();
            crate::debug!(format!("Adding {} sourced from DNS", new_peers.len()));
            db_lock.add_from_dns(
                new_peers.into_iter(),
                default_port_from_network(&self.network),
            );
        }
        // Select a peer to which we're not yet connected
        for _ in 0..NEW_PEER_SELECT_ATTEMPTS {
            if let Some(record) = db_lock.select() {
                if !connected.contains(&record.network_addr()) {
                    return Some(record);
                }
            }
        }
        None
    }

    // We tried this peer and successfully connected.
    fn record(&self, nonce: PeerId) -> Option<&Record> {
        if let Some(peer) = self.map.get(&nonce) {
            return Some(&peer.record);
        }
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer: Some(peer),
            } if peer.id == nonce => Some(&peer.record),
            _ => None,
        }
    }

    pub async fn tried(&mut self, nonce: PeerId) {
        if let Some(record) = self.record(nonce) {
            let mut db = self.db.lock().await;
            db.tried(record);
        }
    }

    // This peer misbehaved in some way.
    pub async fn ban(&mut self, nonce: PeerId) {
        if let Some(record) = self.record(nonce) {
            let mut db = self.db.lock().await;
            db.ban(record);
        }
    }

    pub async fn subscribe_to_gossip(
        &mut self,
        scripts: HashSet<ScriptBuf>,
        txins: HashSet<OutPoint>,
        forward_all: bool,
    ) -> Option<Receiver<Transaction>> {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Unsubscribed => {
                let (tx, rx) = mpsc::channel(64);
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor: Arc::new(Mutex::new(GossipMonitor::new(
                        scripts,
                        txins,
                        forward_all,
                        tx,
                    ))),
                    active_peer: None,
                };
                Some(rx)
            }
            GossipSubscriptionStatus::Subscribed {
                monitor,
                active_peer,
            } => {
                monitor.lock().await.extend(scripts, txins, forward_all);
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor,
                    active_peer,
                };
                None
            }
        }
    }

    pub fn unsubscribe_from_gossip(&mut self) {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => {
                if let Some(peer) = active_peer {
                    deliver(
                        &peer.main_thread_tx,
                        &peer.handle,
                        MainThreadMessage::Disconnect,
                    );
                }
                self.gossip = GossipSubscriptionStatus::Unsubscribed;
            }
            GossipSubscriptionStatus::Unsubscribed => (),
        }
    }

    // Should a new connection be established to monitor transaction gossip.
    pub fn needs_gossip_listener(&self) -> bool {
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => active_peer
                .as_ref()
                .is_none_or(|peer| peer.handle.is_finished()),
            GossipSubscriptionStatus::Unsubscribed => false,
        }
    }
}

// For the simulation in `node`, which stands in for the network.
#[cfg(test)]
impl PeerMap {
    // A connection without a network: what the peer is told, and how to end it
    pub(crate) fn connect_simulated(
        &mut self,
        services: ServiceFlags,
    ) -> (
        PeerId,
        Receiver<MainThreadMessage>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        self.current_id.increment();
        let (main_thread_tx, main_thread_rx) = mpsc::channel(32);
        let (hang_up, hung_up) = tokio::sync::oneshot::channel::<()>();
        let address = AddrV2::Ipv4(std::net::Ipv4Addr::LOCALHOST);
        let peer = ManagedPeer {
            record: Record::new_configured(address, 18444, services),
            broadcast_min: FeeRate::BROADCAST_MIN,
            main_thread_tx,
            handle: tokio::spawn(async move {
                let _ = hung_up.await;
                Ok(())
            }),
            greeted: None,
            question: None,
            shown: None,
            told: None,
            ask_for_told: false,
            headers_asked: None,
            answered: false,
            has_more: false,
            lags: None,
            new_block: false,
        };
        self.map.insert(self.current_id, peer);
        (self.current_id, main_thread_rx, hang_up)
    }

    // Is there a peer that is replaced if it goes on like this
    pub(crate) fn waits_for_lagging_peer(&mut self) -> bool {
        self.greeted().any(|(_, peer)| peer.lags.is_some())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bitcoin::hashes::Hash;

    use super::*;

    fn peer_map() -> PeerMap {
        let (info_tx, _) = mpsc::channel(1);
        let (warn_tx, _) = mpsc::channel(1);
        let (event_tx, _) = mpsc::unbounded_channel();
        PeerMap::new(
            mpsc::channel(1).0,
            Network::Regtest,
            BlockType::default(),
            Vec::new(),
            true,
            Arc::new(Dialog::new(info_tx, warn_tx, event_tx, usize::MAX)),
            ConnectionType::default(),
            PeerTimeoutConfig::default(),
        )
    }

    // A connected peer that has just greeted, and has shown the newest block or nothing
    fn greets(peers: &mut PeerMap, id: u32, has_newest: bool) {
        let address = AddrV2::Ipv4(Ipv4Addr::LOCALHOST);
        let peer = ManagedPeer {
            record: Record::new_configured(address, 18444, ServiceFlags::NONE),
            broadcast_min: FeeRate::BROADCAST_MIN,
            main_thread_tx: mpsc::channel(1).0,
            handle: tokio::spawn(std::future::pending()),
            greeted: None,
            question: None,
            shown: has_newest.then(BlockHash::all_zeros),
            told: None,
            ask_for_told: false,
            headers_asked: None,
            answered: true,
            has_more: false,
            lags: None,
            new_block: false,
        };
        peers.map.insert(PeerId(id), peer);
        peers.set_services(PeerId(id), ServiceFlags::NONE);
    }

    // The peers that are replaced in the next `seconds`, and after how many. Ends early after `most` of them.
    async fn replaced(peers: &mut PeerMap, most: usize, seconds: u64) -> Vec<(u32, u64)> {
        let started = Instant::now();
        let mut replaced = Vec::new();
        while started.elapsed() < Duration::from_secs(seconds) && replaced.len() < most {
            if let Some(id) = peers.lagging(|peer| peer.shown.is_some()) {
                replaced.push((id.0, started.elapsed().as_secs()));
                peers.map.remove(&id);
                if replaced.len() == most {
                    break;
                }
            }
            tokio::time::advance(Duration::from_millis(500)).await;
        }
        replaced
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_lags_when_it_greets_is_replaced_soon() {
        let mut peers = peer_map();
        greets(&mut peers, 1, true);
        greets(&mut peers, 2, true);
        greets(&mut peers, 3, false);
        // Another peer brings the block headers that the client has missed
        tokio::time::advance(Duration::from_secs(2)).await;
        peers.wait_for_new_block();
        assert_eq!(replaced(&mut peers, 9, 300).await, [(3, 10)]);
    }

    // It answers after its filters, or hasn't answered for the first time yet.
    #[tokio::test(start_paused = true)]
    async fn a_busy_peer_is_not_lagging() {
        let mut peers = peer_map();
        greets(&mut peers, 1, true);
        greets(&mut peers, 2, true);
        greets(&mut peers, 3, false);
        greets(&mut peers, 4, false);
        assert_eq!(replaced(&mut peers, 9, 5).await, []);
        let batch = Question::Filters(BlockHash::all_zeros(), true);
        peers.ask(PeerId(3), batch, MainThreadMessage::Verack);
        peers.map.get_mut(&PeerId(4)).unwrap().answered = false;
        peers.map.get_mut(&PeerId(4)).unwrap().lags = None;
        assert_eq!(replaced(&mut peers, 9, 100).await, []);
        // The five seconds before still count
        let ended = peers.greeted_peer(PeerId(3)).unwrap().answered(|_| true);
        assert_eq!(ended, Some(batch));
        assert_eq!(replaced(&mut peers, 9, 300).await, [(3, 5)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_has_30_seconds_for_a_new_block() {
        let mut peers = peer_map();
        greets(&mut peers, 1, true);
        greets(&mut peers, 2, true);
        greets(&mut peers, 3, false);
        greets(&mut peers, 4, false);
        tokio::time::advance(Duration::from_secs(11)).await;
        peers.wait_for_new_block();
        // One at a time
        let replaced = replaced(&mut peers, 9, 300).await;
        assert_eq!(replaced.iter().map(|r| r.1).collect::<Vec<_>>(), [30, 60]);
    }

    // Each free peer that fits may be asked, not always the same one.
    #[tokio::test(start_paused = true)]
    async fn a_free_peer_is_chosen_at_random() {
        let mut peers = peer_map();
        (1..=5).for_each(|id| greets(&mut peers, id, true));
        peers.ask(PeerId(4), Question::Headers, MainThreadMessage::Verack);
        let mut chosen = HashSet::new();
        for _ in 0..200 {
            chosen.extend(peers.random_free(|id, _| id != PeerId(5), |_| true));
        }
        assert_eq!(chosen, HashSet::from([1, 2, 3].map(PeerId)));
    }

    // The first peer has found a block and tells nobody else, so all honest peers lag, also each new one.
    #[tokio::test(start_paused = true)]
    async fn a_block_that_is_kept_back_costs_two_peers_a_minute() {
        let mut peers = peer_map();
        for id in 1..=3 {
            greets(&mut peers, id, false);
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        peers.map.get_mut(&PeerId(1)).unwrap().shown = Some(BlockHash::all_zeros());
        peers.wait_for_new_block();
        for id in 4..14 {
            let (_, seconds) = replaced(&mut peers, 1, 100).await[0];
            assert!(seconds >= 30, "{seconds}");
            assert!(peers.map.contains_key(&PeerId(1)));
            greets(&mut peers, id, false);
        }
    }
}
