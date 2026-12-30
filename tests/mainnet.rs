//! What a sync costs on mainnet, with public nodes. Never part of a normal test run, as it depends on
//! strangers and takes their bandwidth. By command only, one test at a time:
//!
//! `cargo test --release --test mainnet -- --ignored --nocapture --test-threads 1 a_day`
//!
//! A proxy on this machine stands between the client and each node. It decrypts, sorts the messages by kind,
//! encrypts them again, and counts the bytes on the socket to the node. TCP and IP headers are not in it.
//! It also notes what became of each connection. The client reaches the proxy at once, so it gives a node that
//! can't be reached the 4 seconds of an encrypted handshake and not the 5 of a connection.

use std::{
    collections::{BTreeMap, HashSet},
    io::{self, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use bip157::{
    chain::{ChainState, IndexedHeader},
    Builder, Client, Event, Info, Network, Requester, ServiceFlags, Snapshot, TrustedPeer,
};
use bip324::{
    io::{Payload, Protocol, ProtocolReader, ProtocolWriter},
    serde, PacketType, Role,
};
use bitcoin::{
    block::Header,
    consensus::encode::deserialize_hex,
    hashes::Hash,
    key::rand::{seq::SliceRandom, thread_rng},
    p2p::{
        message::NetworkMessage,
        message_blockdata::GetHeadersMessage,
        message_filter::{CFHeaders, GetCFHeaders},
        message_network::VersionMessage,
        Address,
    },
    BlockHash, FilterHash, FilterHeader, ScriptBuf, WPubkeyHash,
};

const NAME_SERVERS: [&str; 9] = [
    "seed.bitcoin.sipa.be",
    "dnsseed.bluematt.me",
    "seed.bitcoin.jonasschnelli.ch",
    "seed.btc.petertodd.net",
    "seed.bitcoin.sprovoost.nl",
    "dnsseed.emzy.de",
    "seed.bitcoin.wiz.biz",
    "seed.mainnet.achownodes.org",
    "seed.rustaceanrob.com",
];
/// The first block of a difficulty period.
const START: (u32, &str) = (975_744, "00800820d8d0cab226457cc80a9c4fdc0aa45c33090948b566d001000000000000000000bf9072bf5d103441e0e44e084403b61cebd2303fbfa75b681273e699076b00a47aebf76a7316021700d87f1c");
const REQUIRED: usize = 3;
/// How many filter headers are handed in.
const KNOWN: usize = 100;
const DAY: usize = 144;

/// What the name servers have for `x849`: the whole chain, witnesses, compact filters and encryption.
fn wanted() -> ServiceFlags {
    ServiceFlags::NETWORK
        | ServiceFlags::WITNESS
        | ServiceFlags::COMPACT_FILTERS
        | ServiceFlags::P2P_V2
}

async fn ask(name_server: &str) -> Vec<SocketAddr> {
    let name = format!("x{:x}.{name_server}", wanted().to_u64());
    let found = bip157::tokio::net::lookup_host((name, 8333)).await;
    let found = found.map(|found| found.filter(SocketAddr::is_ipv4).collect());
    found.unwrap_or_default()
}

/// So many nodes of each name server, no two of them in one network.
async fn nodes(of_each: usize) -> Vec<SocketAddr> {
    let mut nodes = Vec::new();
    for name_server in NAME_SERVERS {
        let mut some = ask(name_server).await;
        some.shuffle(&mut thread_rng());
        nodes.extend(some.into_iter().take(of_each));
    }
    nodes.shuffle(&mut thread_rng());
    let mut networks = HashSet::new();
    nodes.retain(|node| match node.ip() {
        IpAddr::V4(ip) => networks.insert([ip.octets()[0], ip.octets()[1]]),
        IpAddr::V6(_) => false,
    });
    nodes
}

/// A connection of the test's own, to learn from nodes what the client should find.
struct Direct {
    protocol: Protocol<BufReader<TcpStream>, TcpStream>,
    services: ServiceFlags,
    height: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Failure {
    Connection,
    Encryption,
    Answer,
}

impl Direct {
    fn connect(node: SocketAddr) -> Result<Self, Failure> {
        let stream = TcpStream::connect_timeout(&node, Duration::from_secs(5))
            .map_err(|_| Failure::Connection)?;
        let timeout = Some(Duration::from_secs(20));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        let reader = BufReader::new(stream.try_clone().unwrap());
        let (network, role) = (Network::Bitcoin, Role::Initiator);
        let protocol = Protocol::new(network, role, None, None, reader, stream)
            .map_err(|_| Failure::Encryption)?;
        let services = ServiceFlags::NONE;
        let mut direct = Self {
            protocol,
            services,
            height: 0,
        };
        let nowhere = Address::new(&([0, 0, 0, 0], 0).into(), services);
        direct.send(NetworkMessage::Version(VersionMessage {
            version: 70016,
            services,
            timestamp: 0,
            receiver: nowhere.clone(),
            sender: nowhere,
            nonce: 1,
            user_agent: "/bip157-test/".into(),
            start_height: 0,
            relay: false,
        }))?;
        (direct.services, direct.height) = direct.receive(|message| match message {
            NetworkMessage::Version(version) => Some((version.services, version.start_height)),
            _ => None,
        })?;
        direct.send(NetworkMessage::Verack)?;
        direct.receive(|message| matches!(message, NetworkMessage::Verack).then_some(()))?;
        Ok(direct)
    }

    fn send(&mut self, message: NetworkMessage) -> Result<(), Failure> {
        let payload = Payload::genuine(serde::serialize(message));
        let sent = self.protocol.write(&payload);
        sent.map_err(|_| Failure::Answer)
    }

    fn receive<T>(&mut self, wanted: impl Fn(NetworkMessage) -> Option<T>) -> Result<T, Failure> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(30) {
            let payload = self.protocol.read().map_err(|_| Failure::Answer)?;
            if payload.packet_type() == PacketType::Decoy {
                continue;
            }
            match serde::deserialize(payload.contents()) {
                Ok(NetworkMessage::Ping(nonce)) => self.send(NetworkMessage::Pong(nonce))?,
                Ok(message) => {
                    if let Some(found) = wanted(message) {
                        return Ok(found);
                    }
                }
                Err(_) => (),
            }
        }
        Err(Failure::Answer)
    }

    /// All headers from [`START`] on.
    fn headers(&mut self) -> Result<Vec<Header>, Failure> {
        let mut headers: Vec<Header> = vec![deserialize_hex(START.1).unwrap()];
        loop {
            self.send(NetworkMessage::GetHeaders(GetHeadersMessage {
                version: 70016,
                locator_hashes: vec![headers.last().unwrap().block_hash()],
                stop_hash: BlockHash::all_zeros(),
            }))?;
            let more = self.receive(|message| match message {
                NetworkMessage::Headers(headers) => Some(headers),
                _ => None,
            })?;
            // A node on another chain starts from its first block, and has a million of them
            let previous = headers.last().unwrap().block_hash();
            if more
                .first()
                .is_some_and(|first| first.prev_blockhash != previous)
            {
                return Err(Failure::Answer);
            }
            let last = more.len() < 2_000;
            headers.extend(more);
            if last {
                return Ok(headers);
            }
        }
    }

    /// What it answers to the block hashes that the client starts with: how many headers, and whether they go
    /// on from one of these blocks.
    fn answer_to_locators(&mut self, headers: &[Header]) -> Result<(usize, bool), Failure> {
        let back = [0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1_024];
        let hashes = back.map(|back| headers[headers.len() - 1 - back].block_hash());
        self.send(NetworkMessage::GetHeaders(GetHeadersMessage {
            version: 70016,
            locator_hashes: hashes.to_vec(),
            stop_hash: BlockHash::all_zeros(),
        }))?;
        let answer = self.receive(|message| match message {
            NetworkMessage::Headers(headers) => Some(headers),
            _ => None,
        })?;
        let goes_on = answer
            .first()
            .is_none_or(|first| hashes.contains(&first.prev_blockhash));
        Ok((answer.len(), goes_on))
    }

    /// Hash and filter header of the filters of these blocks, `first` being an index in `headers`.
    fn filters(
        &mut self,
        headers: &[Header],
        mut first: usize,
    ) -> Result<Vec<(FilterHash, FilterHeader)>, Failure> {
        let mut filters = Vec::new();
        while first < headers.len() {
            let stop = (first + 1_999).min(headers.len() - 1);
            let stop_hash = headers[stop].block_hash();
            self.send(NetworkMessage::GetCFHeaders(GetCFHeaders {
                filter_type: 0,
                start_height: START.0 + first as u32,
                stop_hash,
            }))?;
            let answer = self.receive(|message| match message {
                NetworkMessage::CFHeaders(answer) if answer.stop_hash == stop_hash => Some(answer),
                _ => None,
            })?;
            if answer.filter_hashes.len() != stop + 1 - first {
                return Err(Failure::Answer);
            }
            filters.extend(chain_of(&answer));
            first = stop + 1;
        }
        Ok(filters)
    }
}

fn chain_of(answer: &CFHeaders) -> Vec<(FilterHash, FilterHeader)> {
    let mut previous = answer.previous_filter_header;
    let hashes = answer.filter_hashes.iter();
    hashes
        .map(|hash| {
            previous = hash.filter_header(&previous);
            (*hash, previous)
        })
        .collect()
}

/// The chain, and what three nodes agree on for its last `blocks` filters.
struct Agreed {
    headers: Vec<Header>,
    filters: Vec<(FilterHash, FilterHeader)>,
}

impl Agreed {
    fn from(nodes: &[SocketAddr], blocks: usize) -> Self {
        let mut answers: Vec<Self> = Vec::new();
        for node in nodes {
            let answer = Direct::connect(*node).and_then(|mut direct| {
                let headers = match answers.first() {
                    Some(first) => first.headers.clone(),
                    None => direct.headers()?,
                };
                let filters = direct.filters(&headers, headers.len() - blocks)?;
                Ok(Self { headers, filters })
            });
            answers.extend(answer);
            if answers.len() == REQUIRED {
                break;
            }
        }
        assert_eq!(answers.len(), REQUIRED, "not enough nodes to compare with");
        let first = answers.remove(0);
        assert!(answers.iter().all(|other| other.filters == first.filters));
        first
    }

    /// The first `blocks` blocks from [`START`] on.
    fn snapshot(&self, blocks: usize) -> Snapshot {
        let headers = self.headers[..blocks].iter().zip(START.0..);
        Snapshot::new(headers.map(|(header, height)| IndexedHeader {
            height,
            header: *header,
        }))
        .unwrap()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Filters,
    FilterHeaders,
    BlockHeaders,
    Blocks,
    #[default]
    Rest,
}

impl Kind {
    fn of(message: &NetworkMessage) -> Self {
        match message.cmd() {
            "cfilter" | "getcfilters" => Self::Filters,
            "cfheaders" | "getcfheaders" => Self::FilterHeaders,
            "headers" | "getheaders" | "sendheaders" => Self::BlockHeaders,
            "block" | "getdata" => Self::Blocks,
            _ => Self::Rest,
        }
    }
}

#[derive(Debug, Default)]
struct Counts {
    line: Line,
    /// When the line is free again, for the next bytes or after it dropped out.
    free_at: Mutex<Option<Instant>>,
    open: Mutex<Vec<TcpStream>>,
    /// On the sockets to all nodes: received, sent.
    socket: [AtomicU64; 2],
    kinds: Mutex<BTreeMap<Kind, [u64; 2]>>,
    /// Hashes of the blocks whose filters came, one entry for each time.
    filters: Mutex<Vec<BlockHash>>,
    connections: Mutex<Vec<Connection>>,
}

/// What became of a connection, by when it happened.
#[derive(Debug, Clone)]
struct Connection {
    started: Instant,
    encrypted: Option<Instant>,
    /// The height the node says it has.
    height: Option<i32>,
    /// Block headers that go on from none the client can know: the first one's height isn't known either.
    stray_headers: usize,
    /// Bytes of filters, and when the first one came.
    filters: (u64, Option<Instant>),
    last_heard: Instant,
    /// The names of the last messages, sent (>) or received (<), and whether the node hung up or the client.
    last_messages: Vec<String>,
    hung_up_by_node: Option<bool>,
    ended: Option<Instant>,
}

/// The connection of the client's side, which all nodes share.
#[derive(Debug, Clone, Copy, Default)]
struct Line {
    /// Bytes per second, or as fast as it goes.
    speed: Option<u64>,
    /// So often, in seconds, all connections are lost, and nothing gets through for a moment.
    drops_out_every: Option<u64>,
    /// A whole block is wanted while the filters come, as for a payment.
    payment: bool,
}

const DROPPED_OUT_FOR: Duration = Duration::from_secs(5);
/// 3 Mbit/s.
const FAIR: Line = Line {
    speed: Some(375_000),
    drops_out_every: None,
    payment: false,
};
/// 1 Mbit/s.
const SLOW: Line = Line {
    speed: Some(125_000),
    ..FAIR
};
const PAID: Line = Line {
    speed: None,
    payment: true,
    ..FAIR
};
const FAIR_AND_PAID: Line = Line {
    payment: true,
    ..FAIR
};
const SLOW_AND_PAID: Line = Line {
    payment: true,
    ..SLOW
};
/// 0.5 Mbit/s, and lost once a minute.
const WEAK: Line = Line {
    speed: Some(62_500),
    drops_out_every: Some(60),
    ..FAIR
};
const WEAK_AND_PAID: Line = Line {
    payment: true,
    ..WEAK
};

impl Counts {
    /// Takes the time that `bytes` need on the line.
    fn wait(&self, bytes: usize) {
        let until = {
            let mut free_at = self.free_at.lock().unwrap();
            let start = free_at.map_or(Instant::now(), |free_at| free_at.max(Instant::now()));
            let speed = self.line.speed.unwrap_or(u64::MAX);
            let until = start + Duration::from_secs_f64(bytes as f64 / speed as f64);
            *free_at = Some(until);
            until
        };
        thread::sleep(until.saturating_duration_since(Instant::now()));
    }

    fn drop_out(self: &Arc<Self>, every: u64) {
        let counts = Arc::downgrade(self);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(every));
            let Some(counts) = counts.upgrade() else {
                return;
            };
            *counts.free_at.lock().unwrap() = Some(Instant::now() + DROPPED_OUT_FOR);
            for stream in counts.open.lock().unwrap().drain(..) {
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
    }

    fn note(&self, connection: usize, change: impl FnOnce(&mut Connection)) {
        change(&mut self.connections.lock().unwrap()[connection]);
    }
}

/// Counts what is read and written.
struct Counted {
    stream: TcpStream,
    counts: Arc<Counts>,
}

impl Read for Counted {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.stream.read(buffer)?;
        self.counts.socket[0].fetch_add(read as u64, Relaxed);
        Ok(read)
    }
}

impl Write for Counted {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.stream.write(buffer)?;
        self.counts.socket[1].fetch_add(written as u64, Relaxed);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The slow line, on the side of the client: a large message has to arrive bit by bit, and it can only be passed
/// on when it is there as a whole.
struct Paced {
    stream: TcpStream,
    counts: Arc<Counts>,
}

impl Write for Paced {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        // As much as fits into a packet
        let bytes = buffer.len().min(1_400);
        self.counts.wait(bytes);
        self.stream.write(&buffer[..bytes])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Listens in place of `node`, which is dialed when the client comes.
fn proxy(node: SocketAddr, counts: &Arc<Counts>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let counts = counts.clone();
    thread::spawn(move || {
        for client in listener.incoming() {
            let (client, counts) = (client.unwrap(), counts.clone());
            thread::spawn(move || {
                let _ = between(&client, node, &counts);
                let _ = client.shutdown(Shutdown::Both);
            });
        }
    });
    address
}

fn between(client: &TcpStream, node: SocketAddr, counts: &Arc<Counts>) -> Option<()> {
    let now = Instant::now();
    let connection = {
        let mut connections = counts.connections.lock().unwrap();
        connections.push(Connection {
            started: now,
            encrypted: None,
            height: None,
            stray_headers: 0,
            filters: (0, None),
            last_heard: now,
            last_messages: Vec::new(),
            hung_up_by_node: None,
            ended: None,
        });
        connections.len() - 1
    };
    let result = carry(client, node, counts, connection);
    counts.note(connection, |c| c.ended = Some(Instant::now()));
    result
}

fn carry(
    client: &TcpStream,
    node: SocketAddr,
    counts: &Arc<Counts>,
    connection: usize,
) -> Option<()> {
    counts.wait(0);
    let stream = TcpStream::connect_timeout(&node, Duration::from_secs(5)).ok()?;
    let both = [client, &stream].map(|stream| stream.try_clone().unwrap());
    counts.open.lock().unwrap().extend(both);
    let counted = || Counted {
        stream: stream.try_clone().unwrap(),
        counts: counts.clone(),
    };
    let (role, network) = (Role::Initiator, Network::Bitcoin);
    let from_node = BufReader::new(counted());
    // Bounded by the client, which hangs up if it takes too long
    let to_node = Protocol::new(network, role, None, None, from_node, counted()).ok()?;
    let from_client = BufReader::new(client.try_clone().unwrap());
    let role = Role::Responder;
    let writer = Paced {
        stream: client.try_clone().unwrap(),
        counts: counts.clone(),
    };
    let to_client = Protocol::new(network, role, None, None, from_client, writer).ok()?;
    counts.note(connection, |c| c.encrypted = Some(Instant::now()));
    let (from_node, to_node) = to_node.into_split();
    let (from_client, to_client) = to_client.into_split();
    let (client, sent) = (client.try_clone().unwrap(), counts.clone());
    let node = stream.try_clone().unwrap();
    thread::spawn(move || {
        pass_on(from_client, to_node, &sent, connection, 1);
        sent.note(connection, |c| {
            c.hung_up_by_node = c.hung_up_by_node.or(Some(false))
        });
        let _ = node.shutdown(Shutdown::Both);
    });
    pass_on(from_node, to_client, counts, connection, 0);
    counts.note(connection, |c| {
        c.hung_up_by_node = c.hung_up_by_node.or(Some(true))
    });
    let _ = client.shutdown(Shutdown::Both);
    Some(())
}

fn pass_on<R: Read, W: Write>(
    mut from: ProtocolReader<R>,
    mut to: ProtocolWriter<W>,
    counts: &Counts,
    connection: usize,
    direction: usize,
) {
    while let Ok(payload) = from.read() {
        let message = serde::deserialize(payload.contents());
        let genuine = payload.packet_type() == PacketType::Genuine;
        let kind = match &message {
            Ok(message) if genuine => Kind::of(message),
            _ => Kind::Rest,
        };
        if let (Ok(NetworkMessage::CFilter(filter)), true) = (&message, genuine) {
            counts.filters.lock().unwrap().push(filter.block_hash);
        }
        if let Ok(message) = &message {
            counts.note(connection, |c| {
                let name = format!("{}{}", ["<", ">"][direction], message.cmd());
                if name != "<cfilter" || c.last_messages.last() != Some(&name) {
                    c.last_messages.push(name);
                }
                let old = c.last_messages.len().saturating_sub(6);
                c.last_messages.drain(..old);
            });
        }
        if direction == 0 {
            counts.note(connection, |c| {
                c.last_heard = Instant::now();
                match &message {
                    Ok(NetworkMessage::Version(version)) => c.height = Some(version.start_height),
                    // The lowest block the client may start from is the one of `START`
                    Ok(NetworkMessage::Headers(headers)) if starts_too_low(headers) => {
                        c.stray_headers = headers.len()
                    }
                    Ok(NetworkMessage::CFilter(filter)) => {
                        c.filters.0 += filter.filter.len() as u64;
                        c.filters.1 = c.filters.1.or(Some(c.last_heard));
                    }
                    _ => (),
                }
            });
        }
        // Around the contents: 3 bytes for the length, 1 for the kind of packet, 16 for the authentication
        let size = payload.contents().len() as u64 + 20;
        counts.kinds.lock().unwrap().entry(kind).or_default()[direction] += size;
        if to.write(&payload).is_err() {
            return;
        }
    }
}

fn starts_too_low(headers: &[Header]) -> bool {
    let start: Header = deserialize_hex(START.1).unwrap();
    headers.first().is_some_and(|first| first.time < start.time)
}

fn speed(connection: &Connection) -> f32 {
    let (bytes, first) = connection.filters;
    let took = first.map(|first| connection.last_heard.duration_since(first).as_secs_f32());
    took.map_or(0.0, |took| bytes as f32 / 1_000.0 / took.max(0.001))
}

/// Seconds in which at least one connection was open that ended before the client was done.
fn waited(connections: &[Connection]) -> f32 {
    let mut failed: Vec<_> = connections
        .iter()
        .filter_map(|c| Some((c.started, c.ended?)))
        .collect();
    failed.sort_unstable();
    let mut waited = Duration::ZERO;
    let mut until = None;
    for (start, end) in failed {
        let start = until.map_or(start, |until| start.max(until));
        waited += end.saturating_duration_since(start);
        until = Some(end.max(start));
    }
    waited.as_secs_f32()
}

/// Made up, but as many as a wallet looks for.
fn scripts() -> Vec<ScriptBuf> {
    let hashes = (0..200u32).map(|n| WPubkeyHash::hash(&n.to_be_bytes()));
    hashes.map(|hash| ScriptBuf::new_p2wpkh(&hash)).collect()
}

struct Cost {
    received: u64,
    sent: u64,
}

/// Whether it came, after how many seconds, and its size.
async fn whole_block(requester: Requester, block: BlockHash) -> (bool, f32, String) {
    let asked = Instant::now();
    let block = requester.get_block(block);
    let block = tokio::time::timeout(Duration::from_secs(300), block).await;
    let size = block.map(|block| block.map(|block| block.block.total_size()));
    let came = matches!(size, Ok(Ok(_)));
    (came, asked.elapsed().as_secs_f32(), format!("{size:?}"))
}

/// Catches up from the block `behind` blocks before the last one of `agreed`, and checks each filter.
async fn catch_up(what: &str, agreed: &Agreed, behind: usize, line: Line) -> Cost {
    let counts = Arc::new(Counts {
        line,
        ..Default::default()
    });
    if let Some(every) = line.drops_out_every {
        counts.drop_out(every);
    }
    let blocks = agreed.headers.len() - behind;
    let filters = agreed.filters.len() - behind;
    let started = Instant::now();
    let mut agreed_after = None;
    let (mut read, mut matches) = (Vec::new(), 0);
    let mut warnings = Vec::new();
    let (mut clients, mut without_progress) = (0, 0);
    let mut largest = (0, None);
    // There is none if everything was read before
    let (mut payment, mut paid) = (None, !line.payment || behind == 0);
    // The block of the payment, one that didn't come, and those that did
    let (mut pays, mut missing, mut there) = (None, None, HashSet::new());
    // A client ends when its nodes are used up. The next one goes on from there with others, as long as there
    // is some progress.
    let tip = loop {
        clients += 1;
        let before = read.len() + there.len();
        // Filters of blocks that are newer than the agreed ones are read once more
        read.truncate(behind);
        let (blocks, filters) = (blocks + read.len(), filters + read.len());
        let peers = nodes(2).await;
        let peers = peers.iter().map(|node| {
            let mut peer = TrustedPeer::from_socket_addr(proxy(*node, &counts));
            peer.set_services(wanted());
            peer
        });
        let known = agreed.filters[filters - KNOWN..filters].iter();
        let (node, client) = Builder::new(Network::Bitcoin)
            .add_peers(peers)
            .whitelist_only()
            .required_peers(REQUIRED as u8)
            .handshake_timeout(Duration::from_secs(5))
            .response_timeout(Duration::from_secs(20))
            .chain_state(ChainState::Snapshot(agreed.snapshot(blocks)))
            .known_filter_headers(
                START.0 + (blocks - KNOWN) as u32,
                known.map(|(_, header)| *header),
            )
            .fetch_witness_data()
            .headers_only_sync()
            .build();
        let base = read.len() as u32;
        let before_first = START.0 + blocks as u32 - 1;
        tokio::spawn(node.run());
        let Client {
            requester,
            mut event_rx,
            mut warn_rx,
            mut info_rx,
        } = client;
        let (mut compared, mut first_came) = (false, false);
        let end = loop {
            let event = tokio::select! {
                event = event_rx.recv() => match event {
                    Some(event) => event,
                    None => break Err("no more nodes to go to"),
                },
                Some(warning) = warn_rx.recv() => {
                    warnings.push(warning.to_string());
                    continue;
                }
                Some(info) = info_rx.recv() => {
                    if matches!(info, Info::CFHeadersAdded(_)) {
                        compared = true;
                        agreed_after = agreed_after.or(Some(started.elapsed()));
                    }
                    continue;
                }
                _ = tokio::time::sleep(Duration::from_secs(120)) => break Err("nothing came for a while"),
            };
            match event {
                Event::IndexedFilter(filter) => {
                    let (height, block) = (filter.height(), filter.block_hash());
                    // The one of a new block may come before the client looks back, and comes again then
                    first_came |= height == before_first + 1;
                    if !first_came {
                        continue;
                    }
                    if filter.contains_any(&scripts()) && !there.contains(&block) {
                        if requester.get_block(block).await.is_err() {
                            missing = Some(block);
                            break Err("a block didn't come");
                        }
                        matches += 1;
                        there.insert(block);
                    }
                    let contents = filter.into_contents();
                    largest = largest.max((contents.len(), Some(block)));
                    read.push((height, block, FilterHash::hash(&contents)));
                    // The largest filter is one of a large block
                    if !paid && payment.is_none() && read.len() >= 40 {
                        let block = *pays.get_or_insert(largest.1.unwrap());
                        payment = Some(tokio::spawn(whole_block(requester.clone(), block)));
                    }
                }
                // It comes after the block headers for the first time
                Event::FiltersSynced(update) => {
                    let last = before_first + read.len() as u32 - base;
                    if compared && last >= update.tip().height() {
                        break Ok(update.tip());
                    }
                    if !all_ready(&requester).await {
                        break Err("no more nodes to go to");
                    }
                    // A block that didn't come before is asked for first, so that it has the line to itself
                    if let Some(block) = missing.take() {
                        let (came, seconds, size) = whole_block(requester.clone(), block).await;
                        println!(
                            "RESULT   Block again, client {clients}: {seconds:.1} seconds, {size}"
                        );
                        if !came {
                            missing = Some(block);
                            break Err("a block didn't come again");
                        }
                        there.insert(block);
                        paid |= pays == Some(block);
                    }
                    if requester.rescan_from(last).is_err() {
                        break Err("no more nodes to go to");
                    }
                }
                Event::ChainUpdate(_) => (),
            }
        };
        if let Some(payment) = payment.take() {
            let (came, seconds, size) = payment.await.unwrap();
            println!("RESULT   Whole block, client {clients}: {seconds:.1} seconds, {size}");
            paid = came;
            missing = missing.or(pays.filter(|_| !came));
        }
        let _ = requester.shutdown();
        without_progress = if read.len() + there.len() > before {
            0
        } else {
            without_progress + 1
        };
        if end.is_ok() && paid || without_progress == 3 {
            break end;
        }
    };
    let took = started.elapsed();
    let connections = counts.connections.lock().unwrap().clone();
    let finished = Instant::now();
    tokio::time::sleep(Duration::from_secs(1)).await;

    let kinds = counts.kinds.lock().unwrap().clone();
    let on_wire = counts.filters.lock().unwrap().clone();
    let [received, sent] = [0, 1].map(|direction| counts.socket[direction].load(Relaxed));
    println!(
        "RESULT {what}: {} blocks in {} s, {received} bytes received, {sent} sent",
        read.len(),
        took.as_secs()
    );
    for (kind, [received, sent]) in &kinds {
        println!("RESULT   {kind:?}: {received} received, {sent} sent");
    }
    let sum = |direction: usize| kinds.values().map(|kind| kind[direction]).sum::<u64>();
    println!(
        "RESULT   Handshakes: {} received, {} sent",
        received - sum(0),
        sent - sum(1)
    );
    println!(
        "RESULT   {} filters on the wire, {} connections, {matches} blocks fetched, {clients} clients, warnings: {warnings:?}",
        on_wire.len(),
        connections.len(),
    );
    println!(
        "RESULT   Seconds: {:.1} until {REQUIRED} nodes agreed, {:.1} until everything was read, {:.1} of these \
         spent on nodes that failed",
        agreed_after.unwrap_or_default().as_secs_f32(),
        took.as_secs_f32(),
        waited(&connections),
    );
    for c in &connections {
        let at = |time: Instant| time.saturating_duration_since(started).as_secs_f32();
        println!(
            "RESULT   Node: {:.0} kB of filters per second ({} bytes), dialed at {:.1}, encrypted at {:.1?}, last heard {:.1}, ended {:.1?} of {:.1}, height {:?}, {} stray headers, by the node: {:?}, last messages {}",
            speed(c),
            c.filters.0,
            at(c.started),
            c.encrypted.map(at),
            at(c.last_heard),
            c.ended.map(at),
            at(finished),
            c.height,
            c.stray_headers,
            c.hung_up_by_node,
            c.last_messages.join(" "),
        );
    }

    println!(
        "RESULT   {} different filters",
        on_wire.iter().collect::<HashSet<_>>().len()
    );
    let tip = tip.unwrap_or_else(|why| panic!("not finished: {why}"));
    assert!(paid, "the block of the payment didn't come");
    // Each filter once and in order, from the first one missing to the last block
    let first = START.0 + blocks as u32;
    let heights: Vec<u32> = read.iter().map(|(height, ..)| *height).collect();
    assert_eq!(heights, (first..=tip.height()).collect::<Vec<_>>());
    for ((_, block, filter), n) in read.iter().zip(0..behind) {
        assert_eq!(*block, agreed.headers[blocks + n].block_hash());
        assert_eq!(*filter, agreed.filters[filters + n].0);
    }
    // The one that was on its way when the line dropped out has to come again
    if line.drops_out_every.is_none() {
        let once: HashSet<_> = on_wire.iter().collect();
        assert_eq!(once.len(), on_wire.len(), "filters came more than once");
    }
    Cost { received, sent }
}

/// Waits until it has all peers, each of them said that it has filters, and sent its block headers. No peer may
/// be asked for filters before that. Returns false if the client ends.
async fn all_ready(requester: &Requester) -> bool {
    let started = Instant::now();
    while let Ok(peers) = requester.peer_info().await {
        if started.elapsed() > Duration::from_secs(180) {
            return false;
        }
        let ready = |(_, services): &(_, ServiceFlags)| services.has(ServiceFlags::COMPACT_FILTERS);
        if peers.len() >= REQUIRED && peers.iter().all(ready) {
            tokio::time::sleep(Duration::from_secs(1)).await;
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Catches up over so many blocks, and is opened again at once.
async fn measure(what: &str, blocks: usize, line: Line) -> [Cost; 2] {
    let nodes = nodes(4).await;
    let agreed = Agreed::from(&nodes, blocks + KNOWN);
    println!("RESULT {what}: the test itself is ready");
    [
        catch_up(what, &agreed, blocks, line).await,
        catch_up("opened again", &agreed, 0, line).await,
    ]
}

fn limit(cost: &Cost, bytes: u64) {
    let all = cost.received + cost.sent;
    assert!(all <= bytes, "{all} bytes, more than {bytes}");
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn a_day() {
    let [day, again] = measure("a day", DAY, Line::default()).await;
    limit(&day, 3_500_000);
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn two_days() {
    let [_, again] = measure("two days", 2 * DAY, Line::default()).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn four_days() {
    let [_, again] = measure("four days", 4 * DAY, Line::default()).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn a_week() {
    let [_, again] = measure("a week", 7 * DAY, Line::default()).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn a_month() {
    let [_, again] = measure("a month", 30 * DAY, Line::default()).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn slow_two_days() {
    let [_, again] = measure("slow two days", 2 * DAY, SLOW).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn slow_four_days() {
    let [_, again] = measure("slow four days", 4 * DAY, SLOW).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn slow_a_week() {
    let [_, again] = measure("slow a week", 7 * DAY, SLOW).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn slow_a_month() {
    let [_, again] = measure("slow a month", 30 * DAY, SLOW).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn weak_two_days() {
    let [_, again] = measure("weak two days", 2 * DAY, WEAK).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn weak_four_days() {
    let [_, again] = measure("weak four days", 4 * DAY, WEAK).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn weak_a_week() {
    let [_, again] = measure("weak a week", 7 * DAY, WEAK).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn weak_a_month() {
    let [_, again] = measure("weak a month", 30 * DAY, WEAK).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn fair_two_days() {
    let [_, again] = measure("fair two days", 2 * DAY, FAIR).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn fair_a_week() {
    let [_, again] = measure("fair a week", 7 * DAY, FAIR).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn fair_a_month() {
    let [_, again] = measure("fair a month", 30 * DAY, FAIR).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn slow_two_days_and_a_payment() {
    let [_, again] = measure("slow two days and a payment", 2 * DAY, SLOW_AND_PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn slow_a_week_and_a_payment() {
    let [_, again] = measure("slow a week and a payment", 7 * DAY, SLOW_AND_PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn slow_a_month_and_a_payment() {
    let [_, again] = measure("slow a month and a payment", 30 * DAY, SLOW_AND_PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn weak_two_days_and_a_payment() {
    let [_, again] = measure("weak two days and a payment", 2 * DAY, WEAK_AND_PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn weak_a_week_and_a_payment() {
    let [_, again] = measure("weak a week and a payment", 7 * DAY, WEAK_AND_PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn weak_a_month_and_a_payment() {
    let [_, again] = measure("weak a month and a payment", 30 * DAY, WEAK_AND_PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn two_days_and_a_payment() {
    let [_, again] = measure("two days and a payment", 2 * DAY, PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn a_week_and_a_payment() {
    let [_, again] = measure("a week and a payment", 7 * DAY, PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn a_month_and_a_payment() {
    let [_, again] = measure("a month and a payment", 30 * DAY, PAID).await;
    limit(&again, 200_000);
}

#[tokio::test]
#[ignore = "talks to public nodes"]
async fn fair_a_week_and_a_payment() {
    let [_, again] = measure("fair a week and a payment", 7 * DAY, FAIR_AND_PAID).await;
    limit(&again, 200_000);
}

/// How many of the nodes that each name server gives really encrypt and have filters, three at a time.
#[tokio::test]
#[ignore = "talks to public nodes"]
async fn what_the_name_servers_give() {
    let reference = nodes(4).await;
    let headers = reference.iter().find_map(|node| {
        let mut direct = Direct::connect(*node).ok()?;
        direct.headers().ok()
    });
    let headers = Arc::new(headers.expect("no node gives headers"));
    for name_server in NAME_SERVERS {
        let given = ask(name_server).await;
        let left = Arc::new(Mutex::new(given.clone()));
        let results = Arc::new(Mutex::new(Vec::new()));
        let workers = [(); 3].map(|_| {
            let (left, results, headers) = (left.clone(), results.clone(), headers.clone());
            thread::spawn(move || loop {
                let Some(node) = left.lock().unwrap().pop() else {
                    return;
                };
                let result = Direct::connect(node).map(|mut direct| {
                    let says_so = direct.services.has(wanted());
                    // Not the newest blocks: a node may lag behind
                    let headers = &headers[..headers.len() - 10];
                    let gives = direct.filters(headers, headers.len() - 1).is_ok();
                    let answer = direct.answer_to_locators(headers);
                    if !matches!(answer, Ok((_, true))) {
                        println!(
                            "RESULT   a node at height {} answers {answer:?}",
                            direct.height
                        );
                    }
                    (says_so, gives)
                });
                results.lock().unwrap().push(result);
            })
        });
        for worker in workers {
            worker.join().unwrap();
        }
        let results = results.lock().unwrap();
        let failed = |failure| results.iter().filter(|r| **r == Err(failure)).count();
        let answered = given.len() - failed(Failure::Connection);
        let good = results.iter().flatten();
        println!(
            "RESULT {name_server}: {} given, {answered} answered, {} encrypted, {} say they have all, {} gave a filter header",
            given.len(),
            answered - failed(Failure::Encryption),
            good.clone().filter(|(says_so, _)| *says_so).count(),
            good.filter(|(_, gives)| *gives).count(),
        );
    }
}
