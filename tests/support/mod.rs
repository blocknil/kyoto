//! Scripted remote nodes, for what a real node can't be made to do: lie, lag, hang up or go silent.
#![allow(dead_code)]

use std::{
    io::{BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use bip157::{chain::IndexedHeader, Builder, Event, ServiceFlags, Snapshot, TrustedPeer, Warning};
use bitcoin::{
    block::Header,
    consensus::{encode::serialize, Decodable},
    constants::genesis_block,
    hashes::Hash,
    p2p::{
        message::{NetworkMessage, RawNetworkMessage},
        message_blockdata::Inventory,
        message_filter::{CFHeaders, CFilter, GetCFHeaders, GetCFilters},
        message_network::VersionMessage,
        Address, Magic,
    },
    BlockHash, FilterHash, FilterHeader, Network,
};

/// Block headers from genesis on, with a made up filter for each block.
#[derive(Debug, Clone)]
pub struct FakeChain {
    pub headers: Vec<Header>,
    pub filters: Vec<Vec<u8>>,
}

impl FakeChain {
    pub fn new(height: u32) -> Self {
        let mut chain = Self {
            headers: vec![genesis_block(Network::Regtest).header],
            filters: vec![vec![0; 40]],
        };
        chain.mine(height, 0);
        chain
    }

    /// Adds blocks. Two chains that differ in `branch` get different blocks.
    pub fn mine(&mut self, blocks: u32, branch: u8) {
        for _ in 0..blocks {
            let previous = self.headers.last().unwrap();
            let mut header = Header {
                prev_blockhash: previous.block_hash(),
                merkle_root: bitcoin::TxMerkleNode::from_byte_array([branch; 32]),
                time: previous.time + 600,
                nonce: 0,
                ..*previous
            };
            while header.validate_pow(header.target()).is_err() {
                header.nonce += 1;
            }
            self.filters
                .push([&[branch; 8][..], header.block_hash().as_byte_array()].concat());
            self.headers.push(header);
        }
    }

    /// The blocks up to `height`.
    pub fn up_to(&self, height: u32) -> Self {
        Self {
            headers: self.headers[..=height as usize].to_vec(),
            filters: self.filters[..=height as usize].to_vec(),
        }
    }

    /// Replaces the blocks above `height` with one more than there were.
    pub fn reorganize(&mut self, height: u32, branch: u8) {
        let replaced = self.height() - height;
        self.headers.truncate(height as usize + 1);
        self.filters.truncate(height as usize + 1);
        self.mine(replaced + 1, branch);
    }

    pub fn height(&self) -> u32 {
        self.headers.len() as u32 - 1
    }

    pub fn height_of(&self, hash: BlockHash) -> Option<u32> {
        let found = self.headers.iter().rposition(|h| h.block_hash() == hash);
        found.map(|height| height as u32)
    }

    pub fn filter_hash(&self, height: u32) -> FilterHash {
        FilterHash::hash(&self.filters[height as usize])
    }

    /// The filter headers of all blocks.
    pub fn filter_headers(&self) -> Vec<FilterHeader> {
        let mut previous = FilterHeader::all_zeros();
        (0..=self.height())
            .map(|height| {
                previous = self.filter_hash(height).filter_header(&previous);
                previous
            })
            .collect()
    }

    pub fn snapshot(&self, up_to: u32) -> Snapshot {
        let headers = self.headers.iter().zip(0..=up_to);
        Snapshot::new(headers.map(|(header, height)| IndexedHeader {
            height,
            header: *header,
        }))
        .unwrap()
    }
}

/// How a node misbehaves. By default it doesn't. Of the nodes that share a clone of this, only the first
/// one that is asked for filters sends them badly.
#[derive(Debug, Clone, Default)]
pub struct Behavior {
    pub failed: Arc<AtomicBool>,
    /// Hangs up after so many filters.
    pub hang_up_after: Option<usize>,
    /// Stays connected but says nothing after so many filters.
    pub silent_after: Option<usize>,
    /// Sends another filter than its own for the block at this height.
    pub wrong_filter: Option<u32>,
    /// Answers a request for filter headers from this chain, and a moment later once more from its own, unasked.
    pub truth_first: Option<Arc<FakeChain>>,
    /// Hangs up this long after that.
    pub leaves_after: Option<Duration>,
    /// Sends all its filter headers unasked, after each answer to a request for block headers.
    pub votes_unasked: bool,
    /// Hangs up once it has sent its filter headers.
    pub hang_up_after_filter_headers: bool,
    /// Sends the filter of the block at this height unasked, after each answer to a request for filter headers
    /// that doesn't start at the first block.
    pub unasked_filter: Option<u32>,
    pub version_delay: Duration,
    /// Answers requests for block headers, but with nothing.
    pub no_headers: bool,
    pub headers_delay: Duration,
    /// Before each filter.
    pub filter_delay: Duration,
    pub filter_headers_delay: Duration,
    /// Sends each answer with filter headers so many times more.
    pub filter_headers_again: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Connection,
    FilterHeadersWanted {
        start: u32,
        stop: Option<u32>,
    },
    /// It was asked about a block that it hasn't sent a header or an `inv` of.
    AskedTooEarly,
    FiltersWanted {
        start: u32,
        stop: Option<u32>,
    },
    FilterSent(u32),
}

#[derive(Debug, Clone)]
pub struct FakeNode {
    pub address: SocketAddr,
    chain: Arc<Mutex<Arc<FakeChain>>>,
    /// The chains it had before. Bitcoin Core also serves blocks that were replaced within the last 30 days.
    replaced: Arc<Mutex<Vec<Arc<FakeChain>>>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<Mutex<Vec<TcpStream>>>,
    stopped: Arc<AtomicBool>,
    /// The highest block it has shown.
    shown: Arc<Mutex<u32>>,
}

impl FakeNode {
    pub fn start(chain: &FakeChain, behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let node = Self {
            address: listener.local_addr().unwrap(),
            chain: Arc::new(Mutex::new(Arc::new(chain.clone()))),
            replaced: Arc::default(),
            seen: Arc::default(),
            connections: Arc::default(),
            stopped: Arc::default(),
            shown: Arc::default(),
        };
        let this = node.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if this.stopped.load(Ordering::Relaxed) {
                    return;
                }
                let (this, behavior) = (this.clone(), behavior.clone());
                this.saw(Seen::Connection);
                thread::spawn(move || this.serve(stream.unwrap(), behavior));
            }
        });
        node
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The heights of the filters it was asked for, one entry for each request.
    pub fn filters_wanted(&self) -> Vec<(u32, Option<u32>)> {
        let seen = self.seen().into_iter();
        seen.filter_map(|seen| match seen {
            Seen::FiltersWanted { start, stop } => Some((start, stop)),
            _ => None,
        })
        .collect()
    }

    pub fn filters_sent(&self) -> Vec<u32> {
        let seen = self.seen().into_iter();
        seen.filter_map(|seen| match seen {
            Seen::FilterSent(height) => Some(height),
            _ => None,
        })
        .collect()
    }

    pub fn was_asked_for_filter_headers(&self) -> bool {
        let seen = self.seen();
        seen.iter()
            .any(|seen| matches!(seen, Seen::FilterHeadersWanted { .. }))
    }

    /// Takes on this chain without a word.
    pub fn take_on(&self, chain: &FakeChain) {
        let mut current = self.chain.lock().unwrap();
        let before = std::mem::replace(&mut *current, Arc::new(chain.clone()));
        self.replaced.lock().unwrap().push(before);
    }

    // The chain with this block, the current one if possible
    fn chain_with(&self, block: BlockHash) -> Arc<FakeChain> {
        let current = self.chain.lock().unwrap().clone();
        let replaced = self.replaced.lock().unwrap();
        let mut chains = std::iter::once(&current).chain(replaced.iter().rev());
        let found = chains.find(|chain| chain.height_of(block).is_some());
        found.unwrap_or(&current).clone()
    }

    /// Takes on this chain and announces the blocks that are new in it.
    pub fn announce(&self, chain: &FakeChain) {
        let before = self.chain.lock().unwrap().headers.clone();
        self.take_on(chain);
        let known = before.iter().zip(&chain.headers);
        let known = known.take_while(|(before, now)| before == now).count();
        self.shows(chain, chain.headers.last());
        for connection in self.connections.lock().unwrap().iter() {
            send(
                connection,
                NetworkMessage::Headers(chain.headers[known..].to_vec()),
            );
        }
    }

    /// Sends so many messages with no block header in them.
    pub fn send_empty_headers(&self, messages: usize) {
        let message = RawNetworkMessage::new(Magic::REGTEST, NetworkMessage::Headers(vec![]));
        let bytes = serialize(&message).repeat(messages);
        for mut connection in self.connections.lock().unwrap().iter() {
            let _ = connection.write_all(&bytes);
        }
    }

    pub fn hang_up(&self) {
        for connection in self.connections.lock().unwrap().drain(..) {
            let _ = connection.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Closes its port as well, for a test with more nodes than a process may have open files.
    pub fn stop(&self) {
        self.hang_up();
        self.stopped.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.address);
    }

    /// Takes on this chain and tells of its last block without the header.
    pub fn announce_by_inv(&self, chain: &FakeChain) {
        self.take_on(chain);
        let last = chain.headers.last().unwrap();
        self.shows(chain, Some(last));
        for connection in self.connections.lock().unwrap().iter() {
            let block = Inventory::Block(last.block_hash());
            send(connection, NetworkMessage::Inv(vec![block]));
        }
    }

    pub fn asked_too_early(&self) -> bool {
        self.seen().contains(&Seen::AskedTooEarly)
    }

    fn shows(&self, chain: &FakeChain, last: Option<&Header>) {
        if let Some(height) = last.and_then(|last| chain.height_of(last.block_hash())) {
            let mut shown = self.shown.lock().unwrap();
            *shown = height.max(*shown);
        }
    }

    fn saw(&self, seen: Seen) {
        self.seen.lock().unwrap().push(seen);
    }

    fn serve(&self, stream: TcpStream, behavior: Behavior) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        while let Ok(message) = RawNetworkMessage::consensus_decode(&mut reader) {
            let chain = self.chain.lock().unwrap().clone();
            let go_on = match message.into_payload() {
                NetworkMessage::Version(_) => {
                    thread::sleep(behavior.version_delay);
                    send(&stream, NetworkMessage::Version(version(chain.height())));
                    send(&stream, NetworkMessage::Verack);
                    let connection = stream.try_clone().unwrap();
                    self.connections.lock().unwrap().push(connection);
                    true
                }
                NetworkMessage::Ping(nonce) => {
                    send(&stream, NetworkMessage::Pong(nonce));
                    true
                }
                NetworkMessage::GetHeaders(request) => {
                    let mut locators = request.locator_hashes.iter();
                    let known = locators.find_map(|hash| chain.height_of(*hash));
                    let next = chain.headers.iter().skip(known.unwrap_or(0) as usize + 1);
                    thread::sleep(behavior.headers_delay);
                    let mut headers: Vec<_> = next.take(2_000).copied().collect();
                    if behavior.no_headers {
                        headers.clear();
                    }
                    self.shows(&chain, headers.last());
                    send(&stream, NetworkMessage::Headers(headers));
                    if behavior.votes_unasked {
                        send(&stream, filter_headers(&chain, 0, chain.height()));
                    }
                    true
                }
                NetworkMessage::GetCFHeaders(request) => {
                    self.send_filter_headers(&stream, &behavior, request)
                }
                NetworkMessage::GetCFilters(request) => {
                    self.send_filters(&stream, &behavior, request)
                }
                _ => true,
            };
            if !go_on {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return;
            }
        }
    }

    // Like Bitcoin Core, it hangs up when asked for a block it doesn't have.
    fn send_filter_headers(
        &self,
        stream: &TcpStream,
        behavior: &Behavior,
        request: GetCFHeaders,
    ) -> bool {
        let chain = &self.chain_with(request.stop_hash);
        let start = request.start_height;
        let stop = chain.height_of(request.stop_hash);
        self.saw(Seen::FilterHeadersWanted { start, stop });
        if stop.is_none_or(|stop| stop > *self.shown.lock().unwrap()) {
            self.saw(Seen::AskedTooEarly);
        }
        let Some(stop) = stop else { return false };
        thread::sleep(behavior.filter_headers_delay);
        if let Some(truth) = &behavior.truth_first {
            send(stream, filter_headers(truth, start, stop));
            let (stream, own) = (stream.try_clone().unwrap(), chain.clone());
            let leaves_after = behavior.leaves_after;
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(400));
                send(&stream, filter_headers(&own, start, stop));
                if let Some(after) = leaves_after {
                    thread::sleep(after);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            });
            return true;
        }
        let answer = filter_headers(chain, start, stop);
        for _ in 0..=behavior.filter_headers_again {
            send(stream, answer.clone());
        }
        if let Some(height) = behavior.unasked_filter.filter(|_| start > 0) {
            send_filter(stream, chain, height);
        }
        if behavior.hang_up_after_filter_headers {
            // What came right before the end of a connection may be lost
            thread::sleep(Duration::from_millis(500));
        }
        !behavior.hang_up_after_filter_headers
    }

    fn send_filters(&self, stream: &TcpStream, behavior: &Behavior, request: GetCFilters) -> bool {
        let chain = &self.chain_with(request.stop_hash);
        let start = request.start_height;
        let stop = chain.height_of(request.stop_hash);
        self.saw(Seen::FiltersWanted { start, stop });
        let Some(stop) = stop else { return false };
        let fails = !behavior.failed.swap(true, Ordering::Relaxed);
        for height in start..=stop {
            let sent = self.filters_sent().len();
            if fails && behavior.hang_up_after == Some(sent) {
                return false;
            }
            if fails && behavior.silent_after == Some(sent) {
                return true;
            }
            let mut filter = chain.filters[height as usize].clone();
            if fails && behavior.wrong_filter == Some(height) {
                filter[0] ^= 1;
            }
            thread::sleep(behavior.filter_delay);
            self.saw(Seen::FilterSent(height));
            send(
                stream,
                NetworkMessage::CFilter(CFilter {
                    filter_type: 0,
                    block_hash: chain.headers[height as usize].block_hash(),
                    filter,
                }),
            );
        }
        true
    }
}

fn send_filter(stream: &TcpStream, chain: &FakeChain, height: u32) {
    let filter = CFilter {
        filter_type: 0,
        block_hash: chain.headers[height as usize].block_hash(),
        filter: chain.filters[height as usize].clone(),
    };
    send(stream, NetworkMessage::CFilter(filter));
}

// The other side may be gone already.
fn send(mut stream: &TcpStream, message: NetworkMessage) {
    let message = RawNetworkMessage::new(Magic::REGTEST, message);
    let _ = stream.write_all(&serialize(&message));
}

fn version(height: u32) -> VersionMessage {
    let services = ServiceFlags::NETWORK | ServiceFlags::WITNESS | ServiceFlags::COMPACT_FILTERS;
    let nowhere = Address::new(&([0, 0, 0, 0], 0).into(), services);
    VersionMessage {
        version: 70016,
        services,
        timestamp: 0,
        receiver: nowhere.clone(),
        sender: nowhere,
        nonce: 1,
        user_agent: "/fake:1/".into(),
        start_height: height as i32,
        relay: false,
    }
}

fn filter_headers(chain: &FakeChain, start: u32, stop: u32) -> NetworkMessage {
    let previous = start
        .checked_sub(1)
        .map(|before| chain.filter_headers()[before as usize]);
    NetworkMessage::CFHeaders(CFHeaders {
        filter_type: 0,
        stop_hash: chain.headers[stop as usize].block_hash(),
        previous_filter_header: previous.unwrap_or(FilterHeader::all_zeros()),
        filter_hashes: (start..=stop).map(|h| chain.filter_hash(h)).collect(),
    })
}

/// A builder for these nodes, all of which must agree but for the `spare` ones. They are dialed in order.
pub fn builder(nodes: &[&FakeNode], spare: u8) -> Builder {
    let peers = nodes.iter().rev();
    Builder::new(Network::Regtest)
        .add_peers(peers.map(|node| TrustedPeer::from_socket_addr(node.address)))
        .whitelist_only()
        .required_peers(nodes.len() as u8 - spare)
}

/// What the client says until it has all filters up to `tip`.
#[derive(Debug, Default)]
pub struct Synced {
    /// The heights of the filters, as they came.
    pub filters: Vec<u32>,
    pub warnings: Vec<Warning>,
}

pub async fn synced(client: &mut bip157::Client, tip: BlockHash) -> Synced {
    let mut synced = Synced::default();
    let until_synced = async {
        loop {
            tokio::select! {
                event = client.event_rx.recv() => match event.expect("the node ended") {
                    Event::IndexedFilter(filter) => synced.filters.push(filter.height()),
                    Event::FiltersSynced(update) if update.tip().block_hash() == tip => break,
                    _ => (),
                },
                Some(warning) = client.warn_rx.recv() => synced.warnings.push(warning),
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(60), until_synced)
        .await
        .is_err()
    {
        panic!("not synced after a minute: {synced:?}");
    }
    synced
}

/// Stands between the client and a node, and keeps every byte that goes either way.
#[derive(Debug)]
pub struct Recorder {
    pub address: SocketAddr,
    connections: Arc<Mutex<usize>>,
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl Recorder {
    pub fn start(node: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let recorder = Self {
            address: listener.local_addr().unwrap(),
            connections: Arc::default(),
            bytes: Arc::default(),
        };
        let connections = recorder.connections.clone();
        let bytes = recorder.bytes.clone();
        thread::spawn(move || {
            for client in listener.incoming() {
                *connections.lock().unwrap() += 1;
                let client = client.unwrap();
                let node = TcpStream::connect(node).unwrap();
                pass_on(&client, &node, &bytes);
                pass_on(&node, &client, &bytes);
            }
        });
        recorder
    }

    pub fn connections(&self) -> usize {
        *self.connections.lock().unwrap()
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.bytes.lock().unwrap().clone()
    }
}

fn pass_on(from: &TcpStream, to: &TcpStream, bytes: &Arc<Mutex<Vec<u8>>>) {
    let (mut from, mut to) = (from.try_clone().unwrap(), to.try_clone().unwrap());
    let bytes = bytes.clone();
    thread::spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok(read @ 1..) = from.read(&mut buffer) {
            bytes.lock().unwrap().extend_from_slice(&buffer[..read]);
            if to.write_all(&buffer[..read]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(std::net::Shutdown::Both);
    });
}
