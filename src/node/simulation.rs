//! The node against simulated peers, with events in a random order and with simulated time.
//!
//! After every step, if anything is missing, somebody must have been asked for it, or a clock must be running
//! that ends in replacing a peer. All peers share one line of a set speed, and each answers in order.
//!
//! `SEEDS=5000 cargo test simulation -- --nocapture` tries more, `SEED=<seed>` repeats one and prints its events.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    sync::atomic::Ordering,
};

use bitcoin::{
    absolute::LockTime,
    constants::genesis_block,
    hashes::Hash,
    key::rand::{rngs::StdRng, Rng, SeedableRng},
    p2p::{
        address::Address,
        message_filter::{CFHeaders, GetCFHeaders},
    },
    transaction::Version,
    FilterHash, FilterHeader, Transaction,
};
use tokio::{sync::oneshot, time::Instant};

use super::*;
use crate::{
    chain::BlockHeaderChanges,
    network::{peer_map::seed_random, PeerTimeoutConfig},
};

const PEERS: usize = 3;
const ANSWER_TIME: Duration = Duration::from_secs(20);
const BATCH_TIME: Duration = Duration::from_secs(60);
/// A peer that lacks our newest block and is free is gone by then, if none was replaced before it
const LAGGING_TIME: Duration = Duration::from_secs(40);
const BLOCK_TIME: Duration = Duration::from_secs(120);
const TICK: Duration = Duration::from_millis(250);

struct FakeBlock {
    block: Block,
    parent: Option<BlockHash>,
    height: u32,
    filter: Vec<u8>,
    filter_header: FilterHeader,
}

/// All blocks that were ever mined.
#[derive(Default)]
struct World {
    blocks: HashMap<BlockHash, FakeBlock>,
    best: Option<BlockHash>,
    /// The first chain. No reorganization goes deeper than a few blocks below its end.
    trunk: Vec<BlockHash>,
}

impl World {
    fn new(height: u32) -> Self {
        let genesis = genesis_block(Network::Regtest);
        let mut world = Self::default();
        world.best = Some(world.add(genesis, None, 0));
        world.trunk = vec![world.best()];
        for _ in 0..height {
            world.best = Some(world.mine(world.best()));
            world.trunk.push(world.best());
        }
        world
    }

    fn best(&self) -> BlockHash {
        self.best.unwrap()
    }

    fn add(&mut self, block: Block, parent: Option<BlockHash>, height: u32) -> BlockHash {
        let hash = block.block_hash();
        let filter = hash.to_byte_array()[..8].to_vec();
        let before = parent.map_or(FilterHeader::all_zeros(), |parent| {
            self.blocks[&parent].filter_header
        });
        let block = FakeBlock {
            filter_header: FilterHash::hash(&filter).filter_header(&before),
            block,
            parent,
            height,
            filter,
        };
        self.blocks.insert(hash, block);
        hash
    }

    fn mine(&mut self, parent: BlockHash) -> BlockHash {
        let before = self.blocks[&parent].block.header;
        let transaction = Transaction {
            version: Version::ONE,
            lock_time: LockTime::from_consensus(self.blocks.len() as u32),
            input: Vec::new(),
            output: Vec::new(),
        };
        let mut header = Header {
            prev_blockhash: parent,
            merkle_root: transaction.compute_txid().to_raw_hash().into(),
            time: before.time + 600,
            nonce: 0,
            ..before
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        let height = self.height(parent) + 1;
        let block = Block {
            header,
            txdata: vec![transaction],
        };
        self.add(block, Some(parent), height)
    }

    fn height(&self, hash: BlockHash) -> u32 {
        self.blocks[&hash].height
    }

    fn header(&self, hash: BlockHash) -> Header {
        self.blocks[&hash].block.header
    }

    /// The block at this height of the chain that ends with `tip`.
    fn at(&self, mut tip: BlockHash, height: u32) -> BlockHash {
        if (height as usize) + 10 < self.trunk.len()
            && self.height(tip) as usize + 10 > self.trunk.len()
        {
            return self.trunk[height as usize];
        }
        while self.height(tip) > height {
            tip = self.blocks[&tip].parent.unwrap();
        }
        tip
    }

    /// What liars say that the filter of this block is
    fn lie(&self, hash: BlockHash) -> Vec<u8> {
        let mut filter = self.blocks[&hash].filter.clone();
        filter[0] ^= 1;
        filter
    }

    /// False for the last block only
    fn false_filter_headers(&self, request: &GetCFHeaders) -> CFHeaders {
        let mut answer = self.filter_headers(request);
        *answer.filter_hashes.last_mut().unwrap() = FilterHash::hash(&self.lie(request.stop_hash));
        answer
    }

    fn filter_headers(&self, request: &GetCFHeaders) -> CFHeaders {
        let blocks = self.range(request.start_height, request.stop_hash);
        let before = self.blocks[&blocks[0]].parent;
        let before = before.map(|hash| self.blocks[&hash].filter_header);
        let filters = blocks.iter().map(|hash| &self.blocks[hash].filter);
        CFHeaders {
            filter_type: 0,
            stop_hash: request.stop_hash,
            previous_filter_header: before.unwrap_or(FilterHeader::all_zeros()),
            filter_hashes: filters.map(|filter| FilterHash::hash(filter)).collect(),
        }
    }

    /// The hashes from `first` to the block `last`.
    fn range(&self, first: u32, last: BlockHash) -> Vec<BlockHash> {
        let mut hash = last;
        let mut range = Vec::new();
        while self.height(hash) >= first {
            range.push(hash);
            match self.blocks[&hash].parent {
                Some(parent) => hash = parent,
                None => break,
            }
        }
        range.reverse();
        range
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Version,
    Headers,
    FilterHeaders(BlockHash),
    Filters,
    Block(BlockHash),
    Ping,
}

struct Batch {
    stop: BlockHash,
    /// Asked before a look back or the end of a peer: its filters may come twice
    outdated: bool,
}

/// How long the peer may take, as the task of each connection measures it.
struct Clocks {
    answers: Vec<(Kind, Instant)>,
    /// All batches that were asked for, the oldest first
    batches: VecDeque<Batch>,
    /// The latest one, whose time is measured: the last block, when it was asked, when a filter came
    measured: Option<(BlockHash, Instant, Instant)>,
    last_message: Instant,
    last_bytes: Instant,
    /// The block that shared the line with its batch or, if this peer sends the block, with that of another
    beside: Option<BlockHash>,
}

impl Clocks {
    fn asked(&mut self, kind: Kind) {
        self.answers.retain(|(other, _)| *other != kind);
        self.answers.push((kind, Instant::now()));
    }

    fn answered(&mut self, kind: Kind) {
        self.answers.retain(|(other, _)| *other != kind);
    }

    /// The question that took too long
    fn ran_out(&self) -> Option<&'static str> {
        let late = self.answers.iter().find(|(kind, at)| match kind {
            Kind::Block(_) | Kind::Ping => {
                (*at).max(self.last_bytes).elapsed() > ANSWER_TIME || at.elapsed() > BLOCK_TIME
            }
            _ => at.elapsed() > ANSWER_TIME,
        });
        if let Some((kind, _)) = late {
            return Some(match kind {
                Kind::Version => "the version",
                Kind::Headers => "block headers",
                Kind::FilterHeaders(_) => "filter headers",
                Kind::Filters => "the first filter",
                Kind::Block(_) => "a block",
                Kind::Ping => "a pong",
            });
        }
        let late = self.measured.is_some_and(|(_, asked, last_filter)| {
            last_filter.elapsed() > ANSWER_TIME || asked.elapsed() > BATCH_TIME
        });
        late.then_some("a batch")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nature {
    Honest,
    /// Sends each filter just before its time runs out, and a block byte by byte without an end
    Trickles,
    LastFilterFirst,
    /// Tells of blocks that don't exist
    InventsBlocks,
    RepeatsAnswers,
    /// Sends one header at a time, just before its time runs out
    OneHeader,
    FalseFilterHeaders,
    /// Sends one filter that differs from the agreed header
    FalseFilter,
    /// Answers everything, but never tells of a new block
    KeepsQuiet,
    /// Doesn't offer filters
    NoFilters,
    /// Agrees with others of its kind on a false filter, also unasked, and may leave right after
    Liar,
}

struct Sent {
    ready: Instant,
    bytes_left: f64,
    /// Nothing for a pong
    message: Option<PeerMessage>,
}

struct SimulatedPeer {
    id: PeerId,
    asked: Receiver<MainThreadMessage>,
    hang_up: Option<oneshot::Sender<()>>,
    clocks: Clocks,
    nature: Nature,
    /// Its newest block
    tip: BlockHash,
    /// A newer one that reaches it at this time
    next_tip: Option<(Instant, BlockHash)>,
    /// What it still sends, one after the other
    line: VecDeque<Sent>,
    /// The last blocks of its messages, once these have arrived
    shown: Vec<BlockHash>,
    /// The filter headers it has sent since they were last forgotten
    voted: HashSet<(u32, BlockHash)>,
    answer_delay: Duration,
    announces: bool,
    silent: bool,
    /// Its last answer had 2,000 new headers
    has_more: bool,
    answered: bool,
    leaves: Option<Instant>,
    trickles_block: bool,
    /// For how long it has been free and without our newest block, and since when it is now
    lagged: Duration,
}

impl SimulatedPeer {
    fn send(&mut self, after: Duration, message: PeerMessage) {
        if self.silent {
            return;
        }
        let before = self.line.back().map_or(Instant::now(), |sent| sent.ready);
        let trickles = self.nature == Nature::Trickles && matches!(message, PeerMessage::Filter(_));
        let ready = if trickles { before } else { Instant::now() } + after;
        self.line.push_back(Sent {
            ready,
            bytes_left: size(&message),
            message: Some(message),
        });
    }

    // After two minutes without a message
    fn ping(&mut self) {
        let waiting = self
            .clocks
            .answers
            .iter()
            .any(|(kind, _)| *kind == Kind::Ping);
        if !waiting && self.clocks.last_message.elapsed() > Duration::from_secs(120) {
            self.clocks.asked(Kind::Ping);
            if !self.silent {
                let (ready, bytes_left) = (Instant::now() + self.answer_delay, 32.0);
                self.line.push_back(Sent {
                    ready,
                    bytes_left,
                    message: None,
                });
            }
        }
    }

    fn answer(&mut self, message: PeerMessage) {
        let again = (self.nature == Nature::RepeatsAnswers).then(|| copy(&message));
        self.send(self.answer_delay, message);
        if let Some(message) = again.flatten() {
            self.send(Duration::ZERO, message);
        }
    }
}

fn copy(message: &PeerMessage) -> Option<PeerMessage> {
    match message {
        PeerMessage::Headers(headers) => Some(PeerMessage::Headers(headers.clone())),
        PeerMessage::FilterHeaders(answer) => Some(PeerMessage::FilterHeaders(answer.clone())),
        _ => None,
    }
}

/// As on mainnet, where a filter has about 18 kB and most blocks have 1.5 to 2 MB. The largest have 4 MB.
fn size(message: &PeerMessage) -> f64 {
    match message {
        PeerMessage::Headers(headers) => 25.0 + 81.0 * headers.len() as f64,
        PeerMessage::FilterHeaders(answer) => 90.0 + 32.0 * answer.filter_hashes.len() as f64,
        PeerMessage::Filter(_) => 18_000.0,
        PeerMessage::Block(block) => match block.header.nonce % 10 {
            0 => 4_000_000.0,
            nonce => 1_000_000.0 + 125_000.0 * f64::from(nonce),
        },
        _ => 100.0,
    }
}

fn version_message(height: u32) -> VersionMessage {
    let services = ServiceFlags::NETWORK | ServiceFlags::WITNESS | ServiceFlags::COMPACT_FILTERS;
    let nowhere = Address::new(&([0, 0, 0, 0], 0).into(), services);
    VersionMessage {
        version: WTXID_VERSION,
        services,
        timestamp: 0,
        receiver: nowhere.clone(),
        sender: nowhere,
        nonce: 1,
        user_agent: String::new(),
        start_height: height as i32,
        relay: false,
    }
}

struct Simulation {
    random: StdRng,
    world: World,
    node: Node,
    client: Client,
    last_block: LastBlockMonitor,
    peers: Vec<SimulatedPeer>,
    /// Bytes per second, for all peers together
    speed: f64,
    wanted_block: Option<(
        BlockHash,
        oneshot::Receiver<Result<IndexedBlock, FetchBlockError>>,
    )>,
    /// Blocks that have cost a peer on a weak line, as they were sent beside a batch
    excused: HashSet<BlockHash>,
    /// For how long the filters have waited for a block, since that came, a batch was read, or all peers were gone
    paused: Duration,
    /// What the client has: the filter of which block, for each height
    filters: BTreeMap<u32, BlockHash>,
    /// All that it has got since the start or the last look back, or doesn't want. If a block comes back after a
    /// reorganization, its filter doesn't.
    had: HashSet<BlockHash>,
    /// Where the filters start
    start: u32,
    synced_to: Option<BlockHash>,
    /// Until when the client takes no events
    queue_full_until: Option<Instant>,
    /// Filters sent since the last event after which one may come again
    sent: HashSet<BlockHash>,
    /// When anything that was missing arrived, and when the client heard anything
    progress: Instant,
    heard: Instant,
    still_since: Option<Instant>,
    calm: bool,
    warnings: Vec<Warning>,
    misbehaved: usize,
    dropped: usize,
    /// All filter headers were agreed on since the start or the last look back
    all_agreed: bool,
    /// The last block when they were, which tells whether they are forgotten
    agreed_to: Option<BlockHash>,
    /// Messages of peers that are gone, as these may still be waiting then
    late: VecDeque<(PeerId, bool, PeerMessage)>,
    newest: BlockHash,
    /// Whether most peers are liars, the latest request for filter headers, and the blocks they have lied about
    liars: bool,
    latest_request: Option<GetCFHeaders>,
    lied: HashSet<BlockHash>,
    /// Three liars were connected at the same time, against which there is no protection
    fooled: bool,
    /// Broken rules after which it goes on
    broken: BTreeSet<String>,
    log: Vec<String>,
    started: Instant,
}

impl Simulation {
    fn new(seed: u64) -> Self {
        seed_random(seed);
        let mut random = StdRng::seed_from_u64(seed);
        let height = match random.gen_range(0..10) {
            0 => random.gen_range(1_000..2_300),
            1..=4 => random.gen_range(100..600),
            _ => random.gen_range(5..60),
        };
        // 0.5, 1, 3 and 20 Mbit/s
        let speed = [62_500.0, 125_000.0, 375_000.0, 2_500_000.0][random.gen_range(0..4)];
        let (node, client) = Node::new(
            Network::Regtest,
            Config {
                required_peers: PEERS as u8,
                whitelist_only: true,
                peer_timeout_config: PeerTimeoutConfig {
                    response_timeout: ANSWER_TIME,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let mut last_block = LastBlockMonitor::new();
        last_block.reset();
        let now = Instant::now();
        Self {
            random,
            world: World::new(height),
            node,
            client,
            last_block,
            peers: Vec::new(),
            speed,
            wanted_block: None,
            excused: HashSet::new(),
            paused: Duration::ZERO,
            filters: BTreeMap::new(),
            had: HashSet::new(),
            start: 0,
            synced_to: None,
            queue_full_until: None,
            sent: HashSet::new(),
            progress: now,
            heard: now,
            still_since: None,
            calm: false,
            warnings: Vec::new(),
            misbehaved: 0,
            dropped: 0,
            log: vec![format!(
                "seed {seed}, {height} blocks, {speed} bytes per second"
            )],
            all_agreed: false,
            agreed_to: None,
            late: VecDeque::new(),
            newest: genesis_block(Network::Regtest).block_hash(),
            liars: seed % 10 == 5,
            latest_request: None,
            lied: HashSet::new(),
            fooled: false,
            broken: BTreeSet::new(),
            started: now,
        }
    }

    fn note(&mut self, what: String) {
        let at = self.started.elapsed().as_secs_f64();
        self.log.push(format!("{at:9.3} {what}"));
    }

    fn breaks(&mut self, rule: String) {
        if self.broken.insert(rule.clone()) {
            self.note(format!("BROKEN: {rule}"));
        }
    }

    // From here on filters may come again: those of open batches, and once more all others.
    fn may_repeat(&mut self) {
        self.sent.clear();
        for peer in &mut self.peers {
            peer.voted.clear();
            peer.clocks
                .batches
                .iter_mut()
                .for_each(|batch| batch.outdated = true);
        }
    }

    // In place of `dispatch`
    async fn dial(&mut self) {
        tokio::task::yield_now().await;
        self.node.peer_map.clean();
        while self.node.peer_map.live() < self.node.next_required_peers() {
            let (id, asked, hang_up) = self.node.peer_map.connect_simulated(ServiceFlags::NONE);
            let behind = u32::from(!self.calm && self.random.gen_bool(0.15));
            let tip = self.world.best();
            let mut tip = self.world.at(tip, self.world.height(tip) - behind);
            // On a branch of its own that has less work, or at most as much
            let branch = !self.calm && self.random.gen_bool(0.1);
            if branch {
                let replaced = self.random.gen_range(1..=3);
                tip = self.world.at(tip, self.world.height(tip) - replaced);
                for _ in 0..self.random.gen_range(1..=replaced) {
                    tip = self.world.mine(tip);
                }
            }
            let nature = match self.random.gen_range(0..60) {
                0 => Nature::Trickles,
                1 => Nature::LastFilterFirst,
                2 => Nature::InventsBlocks,
                3 => Nature::RepeatsAnswers,
                4 => Nature::OneHeader,
                5 => Nature::FalseFilterHeaders,
                6 => Nature::FalseFilter,
                7 | 8 => Nature::KeepsQuiet,
                9 => Nature::NoFilters,
                _ => Nature::Honest,
            };
            let nature = if self.calm { Nature::Honest } else { nature };
            let lies = self.liars && !self.calm && self.random.gen_bool(0.6);
            let nature = if lies { Nature::Liar } else { nature };
            let slow = !self.calm && self.random.gen_bool(0.3);
            let answer_delay = Duration::from_millis(if slow {
                self.random.gen_range(1_000..8_000)
            } else {
                self.random.gen_range(5..400)
            });
            let mut peer = SimulatedPeer {
                id,
                asked,
                hang_up: Some(hang_up),
                clocks: Clocks {
                    answers: Vec::new(),
                    batches: VecDeque::new(),
                    measured: None,
                    last_message: Instant::now(),
                    last_bytes: Instant::now(),
                    beside: None,
                },
                nature,
                tip,
                next_tip: None,
                line: VecDeque::new(),
                shown: Vec::new(),
                voted: HashSet::new(),
                answer_delay,
                announces: self.calm || self.random.gen_bool(0.9),
                silent: false,
                has_more: false,
                answered: false,
                leaves: None,
                trickles_block: false,
                lagged: Duration::ZERO,
            };
            peer.clocks.asked(Kind::Version);
            let mut version = version_message(self.world.height(tip));
            if nature == Nature::NoFilters {
                version.services = ServiceFlags::NETWORK | ServiceFlags::WITNESS;
            }
            peer.send(answer_delay, PeerMessage::Version(version));
            self.note(format!(
                "{id} connects, {nature:?}, {answer_delay:?}, {behind} behind, another branch: {branch}"
            ));
            self.peers.push(peer);
        }
    }

    fn hang_up(&mut self, index: usize, why: &str) {
        let mut peer = self.peers.remove(index);
        let _ = peer.hang_up.take().unwrap().send(());
        if why == "hangs up" {
            let last = self.random.gen_range(0..4).min(peer.line.len());
            let honest = peer.nature == Nature::Honest;
            let last = peer.line.drain(..last).filter_map(|sent| sent.message);
            self.late
                .extend(last.map(|message| (peer.id, honest, message)));
        }
        self.note(format!("{} ends: {why}", peer.id));
        self.may_repeat();
    }

    // The requests that the node has sent
    fn receive(&mut self, block_is_alone: bool) -> Result<(), String> {
        self.read_warnings();
        // Without those that were just told to go
        let peers = self.peers.iter();
        let peers: Vec<_> = peers
            .filter(|p| !self.node.peer_map.is_gone(p.id))
            .collect();
        let syncs = peers
            .iter()
            .find(|p| p.has_more && p.clocks.batches.is_empty());
        let syncs = syncs.map(|peer| peer.id);
        let answers = peers.iter().flat_map(|peer| &peer.clocks.answers);
        let open: Vec<_> = answers.map(|(kind, _)| *kind).collect();
        let mut batches = peers.iter().flat_map(|peer| &peer.clocks.batches);
        let batch_is_open = batches.any(|batch| !batch.outdated);
        let mut index = 0;
        'peers: while index < self.peers.len() {
            while let Ok(request) = self.peers[index].asked.try_recv() {
                let peer = &mut self.peers[index];
                let (id, world, tip) = (peer.id, &self.world, peer.tip);
                let has = |hash: BlockHash| {
                    let known = world.blocks.get(&hash).map(|block| block.height);
                    known.is_some_and(|height| {
                        height <= world.height(tip) && world.at(tip, height) == hash
                    })
                };
                let shown = |hash: BlockHash| {
                    let height = world.height(hash);
                    height == 0
                        || peer.shown.iter().any(|shown| {
                            world.height(*shown) >= height && world.at(*shown, height) == hash
                        })
                };
                let mut broken = None;
                let has_question = peer
                    .clocks
                    .answers
                    .iter()
                    .any(|(kind, _)| *kind != Kind::Ping);
                let busy = has_question || !peer.clocks.batches.is_empty();
                let what = match request {
                    MainThreadMessage::GetHeaders(request) => {
                        if syncs.is_some_and(|syncs| syncs != id) {
                            broken = Some("block headers while another peer still sends them");
                        }
                        let mut locators = request.locator_hashes.iter();
                        let known = locators.find(|hash| has(**hash));
                        let next = known.map_or(1, |known| world.height(*known) + 1);
                        let one = peer.nature == Nature::OneHeader;
                        let headers = world.range(next, tip).into_iter();
                        let headers = headers.take(if one { 2 } else { 2_000 });
                        let headers: Vec<_> = headers.map(|hash| world.header(hash)).collect();
                        peer.clocks.asked(Kind::Headers);
                        if one && !headers.is_empty() {
                            peer.send(ANSWER_TIME * 9 / 10, PeerMessage::Headers(headers));
                        } else {
                            peer.answer(PeerMessage::Headers(headers));
                        }
                        if let (Nature::Liar, Some(latest)) = (peer.nature, &self.latest_request) {
                            peer.answer(PeerMessage::FilterHeaders(
                                world.false_filter_headers(latest),
                            ));
                            self.lied.insert(latest.stop_hash);
                        }
                        if peer.nature == Nature::InventsBlocks {
                            let invented = BlockHash::from_byte_array(self.random.gen());
                            peer.answer(PeerMessage::NewBlocks(vec![invented]));
                        }
                        "headers".to_string()
                    }
                    MainThreadMessage::GetFilterHeaders(request) => {
                        let question = (request.start_height, request.stop_hash);
                        if !shown(request.stop_hash) {
                            broken = Some("filter headers of a block it has not shown");
                        }
                        if peer.nature == Nature::NoFilters {
                            broken = Some("filter headers, which it doesn't offer");
                        } else if !peer.voted.insert(question) {
                            broken = Some("the same filter headers from a peer again");
                        }
                        peer.clocks.asked(Kind::FilterHeaders(request.stop_hash));
                        let mut answer = world.filter_headers(&request);
                        if peer.nature == Nature::FalseFilterHeaders {
                            *answer.filter_hashes.last_mut().unwrap() = FilterHash::all_zeros();
                        }
                        if peer.nature == Nature::Liar {
                            answer = world.false_filter_headers(&request);
                            self.lied.insert(request.stop_hash);
                            let after = Duration::from_millis(self.random.gen_range(1..20_000));
                            peer.leaves = Some(Instant::now() + after);
                        }
                        peer.answer(PeerMessage::FilterHeaders(answer));
                        self.latest_request = Some(request.clone());
                        let stop = world.height(request.stop_hash);
                        format!("filter headers {} to {stop}", request.start_height)
                    }
                    MainThreadMessage::GetFilters(request) => {
                        if !shown(request.stop_hash) {
                            broken = Some("filters of a block it has not shown");
                        }
                        if batch_is_open {
                            broken = Some("filters while others are on their way");
                        } else if !self.all_agreed {
                            broken = Some("filters before all filter headers are agreed on");
                        } else if block_is_alone {
                            broken = Some("filters while a block has the line to itself");
                        }
                        peer.clocks.asked(Kind::Filters);
                        let now = Instant::now();
                        let stop = request.stop_hash;
                        if peer.clocks.measured.is_none_or(|batch| batch.0 != stop) {
                            peer.clocks.measured = Some((stop, now, now));
                            peer.clocks.beside = None;
                        }
                        peer.clocks.batches.push_back(Batch {
                            stop,
                            outdated: false,
                        });
                        let mut range = world.range(request.start_height, request.stop_hash);
                        if peer.nature == Nature::LastFilterFirst {
                            range.reverse();
                        }
                        let false_one = range.len() / 2;
                        for (n, hash) in range.into_iter().enumerate() {
                            let mut filter = world.blocks[&hash].filter.clone();
                            if peer.nature == Nature::Liar && self.lied.contains(&hash) {
                                filter = world.lie(hash);
                            }
                            if peer.nature == Nature::FalseFilter && n == false_one {
                                filter[0] ^= 1;
                            }
                            let filter = PeerMessage::Filter(CFilter {
                                filter_type: 0,
                                block_hash: hash,
                                filter,
                            });
                            if peer.nature == Nature::Trickles {
                                peer.send(ANSWER_TIME * 9 / 10, filter);
                            } else {
                                peer.answer(filter);
                            }
                        }
                        let stop = world.height(request.stop_hash);
                        format!("filters {} to {stop}", request.start_height)
                    }
                    MainThreadMessage::GetBlock(hash, _) => {
                        if open.contains(&Kind::Block(hash)) {
                            broken = Some("a block that another peer was asked for");
                        }
                        peer.clocks.beside = None;
                        peer.clocks.asked(Kind::Block(hash));
                        // Also a block that it has shown and that is not on its chain anymore
                        if peer.nature == Nature::Trickles {
                            peer.trickles_block = true;
                        } else if has(hash) || shown(hash) {
                            peer.answer(PeerMessage::Block(world.blocks[&hash].block.clone()));
                        } else {
                            broken = Some("a block it doesn't have");
                        }
                        "a block".to_string()
                    }
                    MainThreadMessage::Disconnect => {
                        let honest = self.peers[index].nature == Nature::Honest;
                        let allowed = |warning: &Warning| {
                            matches!(
                                warning,
                                Warning::ConnectionFailed(ConnectionFailure::Lagging)
                                    | Warning::PotentialStaleTip
                                    | Warning::PeerMisbehaved(
                                        Misbehavior::ConflictingFilterHeaders
                                    )
                            )
                        };
                        if honest && !self.warnings.iter().any(allowed) {
                            self.breaks(format!("an honest peer was dropped: {:?}", self.warnings));
                        }
                        self.dropped += 1;
                        self.peers
                            .iter_mut()
                            .for_each(|peer| peer.lagged = Duration::ZERO);
                        if self.peers[index].asked.try_recv().is_ok() {
                            self.breaks("a peer that was told to go is asked".into());
                        }
                        self.hang_up(index, "told to");
                        continue 'peers;
                    }
                    _ => continue,
                };
                self.note(format!("{id} is asked for {what}"));
                if busy {
                    self.breaks("asked while another question is open".into());
                }
                if let Some(broken) = broken {
                    self.breaks(format!("asked for {broken}"));
                }
            }
            index += 1;
        }
        self.warnings.clear();
        Ok(())
    }

    fn read_warnings(&mut self) {
        while let Ok(warning) = self.client.warn_rx.try_recv() {
            self.heard = Instant::now();
            self.misbehaved += usize::from(matches!(warning, Warning::PeerMisbehaved(_)));
            self.note(format!("{warning:?}"));
            self.warnings.push(warning);
        }
        while self.client.info_rx.try_recv().is_ok() {
            self.heard = Instant::now();
        }
    }

    // A message has arrived, and is handled as in `run`.
    async fn deliver(&mut self, index: usize) -> Result<(), String> {
        let peer = &mut self.peers[index];
        let id = peer.id;
        let honest = peer.nature == Nature::Honest;
        let mut batch_read = false;
        peer.clocks.last_message = Instant::now();
        let Some(message) = peer.line.pop_front().unwrap().message else {
            peer.clocks.answered(Kind::Ping);
            return Ok(());
        };
        let mut what = None;
        match &message {
            PeerMessage::Version(_) => peer.clocks.answered(Kind::Version),
            PeerMessage::Headers(headers) => {
                peer.clocks.answered(Kind::Headers);
                peer.shown.extend(headers.last().map(Header::block_hash));
                let last = headers.last().map(Header::block_hash);
                let is_new = |hash| !self.node.chain.header_chain.contains(hash);
                peer.has_more = headers.len() == 2_000 && last.is_some_and(is_new);
                peer.answered = true;
                what = Some(format!("{} headers", headers.len()));
            }
            PeerMessage::NewBlocks(blocks) => {
                let known = |hash: &&BlockHash| self.world.blocks.contains_key(*hash);
                peer.shown.extend(blocks.iter().filter(known));
                what = Some("inv".into());
            }
            PeerMessage::FilterHeaders(answer) => {
                peer.clocks.answered(Kind::FilterHeaders(answer.stop_hash));
                what = Some("filter headers".into());
            }
            PeerMessage::Filter(filter) => {
                peer.clocks.answered(Kind::Filters);
                let mut outdated = true;
                if let Some(batch) = peer.clocks.batches.front() {
                    outdated = batch.outdated;
                    if batch.stop == filter.block_hash {
                        peer.clocks.batches.pop_front();
                        what = Some("the last filter".into());
                        batch_read = !outdated;
                    }
                }
                peer.clocks.measured = peer.clocks.measured.and_then(|(stop, asked, _)| {
                    (stop != filter.block_hash).then(|| (stop, asked, Instant::now()))
                });
                let height = self.world.height(filter.block_hash);
                let chain = &self.node.chain.header_chain;
                let on_chain = chain
                    .height_of_hash_canonical_only(filter.block_hash)
                    .is_some();
                if !outdated && on_chain && !self.sent.insert(filter.block_hash) {
                    self.note(format!("filter {height} from {id} again"));
                    self.breaks("a filter was sent twice for nothing".into());
                }
            }
            PeerMessage::Block(block) => {
                peer.clocks.answered(Kind::Block(block.block_hash()));
                what = Some("the block".into());
                self.paused = Duration::ZERO;
            }
            PeerMessage::FeeFilter(_) => (),
        }
        if let Some(what) = what {
            self.note(format!("{id} sent {what}"));
        }
        if batch_read && !self.block_is_alone() {
            self.paused = Duration::ZERO;
        }
        self.handle(id, honest, message).await;
        Ok(())
    }

    async fn handle(&mut self, id: PeerId, honest: bool, message: PeerMessage) {
        self.read_warnings();
        let node = &mut self.node;
        if node.peer_map.is_gone(id) {
            return;
        }
        let false_filter = match &message {
            PeerMessage::Filter(filter) => {
                let chain = &node.chain.header_chain;
                filter.filter != self.world.blocks[&filter.block_hash].filter
                    && chain.filter_commitment(filter.block_hash).is_some()
                    && !chain.is_filter_checked(&filter.block_hash)
            }
            _ => false,
        };
        let response = match message {
            PeerMessage::Version(version) => {
                node.peer_map.set_services(id, version.services);
                node.handle_version(id, version).await.unwrap()
            }
            PeerMessage::Headers(headers) => {
                let before = node.chain.header_chain.tip_hash();
                let response = node.handle_headers(id, headers).await;
                if node.chain.header_chain.tip_hash() != before {
                    self.last_block.reset();
                    self.progress = Instant::now();
                }
                response
            }
            PeerMessage::FilterHeaders(answer) => {
                if let Some(response) = node.handle_cf_headers(id, answer).await {
                    node.peer_map.broadcast(response);
                }
                None
            }
            PeerMessage::Filter(filter) => node.handle_filter(id, filter).await,
            PeerMessage::Block(block) => node.handle_block(id, block).await,
            PeerMessage::NewBlocks(blocks) => {
                node.handle_inventory_blocks(id, blocks);
                None
            }
            PeerMessage::FeeFilter(_) => None,
        };
        if let Some(response) = response {
            self.node.peer_map.send_message(id, response);
        }
        self.check_agreement();
        let before = self.warnings.len();
        self.read_warnings();
        let accuses = |warning: &&Warning| {
            matches!(warning, Warning::PeerMisbehaved(misbehavior)
                if *misbehavior != Misbehavior::ConflictingFilterHeaders)
        };
        let accused = self.warnings[before..].iter().find(accuses).cloned();
        if let Some(accused) = accused.as_ref().filter(|_| honest) {
            self.breaks(format!("an honest peer is accused: {accused:?}"));
        }
        if false_filter && accused.is_none() {
            self.breaks("a false filter is tolerated".into());
        }
    }

    // The client gets each filter once and in order.
    fn read_events(&mut self) -> Result<(), String> {
        while let Ok(event) = self.client.event_rx.try_recv() {
            self.heard = Instant::now();
            match event {
                Event::IndexedFilter(filter) => {
                    self.progress = Instant::now();
                    let (height, hash) = (filter.height(), filter.block_hash());
                    let last = self.filters.last_key_value();
                    let next = last.map_or(self.start, |last| last.0 + 1);
                    if height != next {
                        self.note(format!("filter {height} instead of {next}"));
                        return Err("filters out of order, or twice".into());
                    }
                    if filter.into_contents() != self.world.blocks[&hash].filter {
                        return Err("a false filter was taken".into());
                    }
                    self.filters.insert(height, hash);
                    self.had.insert(hash);
                }
                Event::ChainUpdate(BlockHeaderChanges::Reorganized {
                    reorganized,
                    accepted,
                }) => {
                    let first = reorganized
                        .iter()
                        .map(|header| header.height)
                        .min()
                        .unwrap();
                    self.filters.split_off(&first);
                    self.start = self.start.min(first);
                    for block in accepted {
                        let last = self.filters.last_key_value();
                        let next = last.map_or(self.start, |last| last.0 + 1);
                        if block.height == next && self.had.contains(&block.block_hash()) {
                            self.filters.insert(next, block.block_hash());
                        }
                    }
                    self.note(format!(
                        "the client knows of the reorganization from {first}"
                    ));
                    // The batch that is under way goes on, so nothing comes twice
                    let chain = &self.node.chain.header_chain;
                    self.sent
                        .retain(|hash| chain.height_of_hash_canonical_only(*hash).is_some());
                    self.peers.iter_mut().for_each(|peer| peer.voted.clear());
                }
                Event::FiltersSynced(update) => {
                    let tip = update.tip();
                    let read = self.filters.last_key_value().map(|last| *last.1);
                    if tip.height() >= self.start && read != Some(tip.block_hash()) {
                        return Err("synced, but not all filters came".into());
                    }
                    self.note(format!("synced to {}", tip.height()));
                    self.synced_to = Some(tip.block_hash());
                }
                Event::ChainUpdate(_) => (),
            }
        }
        if let Some((hash, mut wanted)) = self.wanted_block.take() {
            match wanted.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => {
                    self.wanted_block = Some((hash, wanted))
                }
                _ => self.progress = Instant::now(),
            }
        }
        Ok(())
    }

    fn random_event(&mut self) {
        let best = self.world.best();
        let peers = self.peers.len();
        match self.random.gen_range(0..100) {
            0..=29 => {
                let block = self.world.mine(best);
                self.spread(block);
            }
            30..=44 => {
                let replaced = self.random.gen_range(1..=3);
                let mut tip = self.world.at(best, self.world.height(best) - replaced);
                for _ in 0..=replaced {
                    tip = self.world.mine(tip);
                }
                self.note(format!("{replaced} blocks are replaced"));
                self.spread(tip);
            }
            // Another block of the same height, that one peer has
            45..=49 if peers > 0 => {
                let parent = self.world.at(best, self.world.height(best) - 1);
                let block = self.world.mine(parent);
                let index = self.random.gen_range(0..peers);
                self.peers[index].next_tip = Some((Instant::now(), block));
                let id = self.peers[index].id;
                self.note(format!("{id} is on another branch"));
            }
            50..=59 => {
                let height = self.random.gen_range(0..=self.world.height(best));
                let synced = matches!(
                    self.node.state,
                    NodeState::FilterHeadersSynced | NodeState::FiltersSynced
                );
                // Otherwise it is ignored
                if synced && height <= self.node.chain.header_chain.height() {
                    self.note(format!("the client looks back to {height}"));
                    self.filters.clear();
                    let tip = self.node.chain.header_chain.tip_hash();
                    let waived = self.world.range(0, self.world.at(tip, height));
                    self.had = waived.into_iter().collect();
                    self.start = height + 1;
                    self.may_repeat();
                    self.synced_to = None;
                    self.node.rescan(Some(height));
                    self.all_agreed = false;
                }
            }
            60..=61 if peers > 0 => {
                self.note("all hang up".into());
                while !self.peers.is_empty() {
                    self.hang_up(0, "hangs up");
                }
            }
            62..=67 if peers > 0 => {
                let index = self.random.gen_range(0..peers);
                self.hang_up(index, "hangs up");
            }
            68..=73 if peers > 0 => {
                let index = self.random.gen_range(0..peers);
                self.peers[index].silent = true;
                self.peers[index].line.clear();
                let id = self.peers[index].id;
                self.note(format!("{id} goes silent"));
            }
            74..=81 => {
                let time = Duration::from_secs(self.random.gen_range(1..20));
                self.queue_is_full(Some(Instant::now() + time));
            }
            82..=90 if self.wanted_block.is_none() => {
                let chain = &self.node.chain.header_chain;
                let height = self.random.gen_range(0..=chain.height());
                if let Some(hash) = chain.block_hash_at_height(height).filter(|_| height > 0) {
                    let (sender, receiver) = oneshot::channel();
                    let request = ClientRequest::new((hash, None), sender);
                    self.node.block_queue.add(request);
                    self.wanted_block = Some((hash, receiver));
                    self.note(format!("the client wants block {height}"));
                }
            }
            _ => (),
        }
    }

    // The peers get a new block at different times.
    fn spread(&mut self, block: BlockHash) {
        self.world.best = Some(block);
        self.note(format!("new block {}", self.world.height(block)));
        for peer in &mut self.peers {
            if peer.nature == Nature::KeepsQuiet {
                continue;
            }
            let after = Duration::from_millis(self.random.gen_range(0..6_000));
            peer.next_tip = Some((Instant::now() + after, block));
        }
    }

    fn take_on_blocks(&mut self) {
        for peer in &mut self.peers {
            let Some((_, block)) = peer.next_tip.take_if(|(at, _)| *at <= Instant::now()) else {
                continue;
            };
            let before = std::mem::replace(&mut peer.tip, block);
            if !peer.announces || peer.silent {
                continue;
            }
            let height = self.world.height(before);
            let first = height.min(self.world.height(block)).saturating_sub(10);
            let mut new = self.world.range(first, block);
            new.retain(|hash| {
                let new = self.world.height(*hash);
                new > height || self.world.at(before, new) != *hash
            });
            let Some(first) = new.first() else { continue };
            // Without the header if the client may lack the block before, as Bitcoin Core does
            let parent = self.world.blocks[first].parent.unwrap();
            let connects = self.node.chain.header_chain.contains(parent);
            let message = if connects && self.random.gen_bool(0.6) {
                PeerMessage::Headers(new.iter().map(|hash| self.world.header(*hash)).collect())
            } else {
                PeerMessage::NewBlocks(vec![block])
            };
            // Bitcoin Core announces blocks also between the filters of a batch
            if self.random.gen_bool(0.7) && !peer.line.is_empty() {
                let sent = Sent {
                    ready: Instant::now(),
                    bytes_left: size(&message),
                    message: Some(message),
                };
                peer.line.insert(1, sent);
            } else {
                peer.send(Duration::ZERO, message);
            }
        }
    }

    fn queue_is_full(&mut self, until: Option<Instant>) {
        const FULL: usize = 1 << 40;
        let bytes = &self.node.dialog.pending_event_bytes;
        match (self.queue_full_until.is_some(), until.is_some()) {
            (false, true) => bytes.fetch_add(FULL, Ordering::Relaxed),
            (true, false) => bytes.fetch_sub(FULL, Ordering::Relaxed),
            _ => 0,
        };
        self.queue_full_until = until;
        self.note(format!("the queue is full: {}", until.is_some()));
    }

    fn block_is_alone(&mut self) -> bool {
        let peers = &mut self.node.peer_map;
        peers.is_asked(|open| matches!(open, Question::Block(_, true)))
    }

    // However many blocks never come, the filters wait two minutes at most before a batch is read.
    fn check_pause(&mut self, step: Duration) {
        if self.block_is_alone() && self.node.chain.is_agreed_filter_missing() {
            self.paused += step;
        }
        if self.paused > BLOCK_TIME + Duration::from_secs(1) {
            self.breaks("the filters wait too long for a block".into());
        }
    }

    // Liars can only agree if there is no other peer: all that agree have to be connected at the same time.
    fn check_agreement(&mut self) {
        let chain = &self.node.chain.header_chain;
        let mut lied = self.lied.iter();
        let agreed = |hash: &BlockHash| {
            chain.filter_hash(*hash) == Some(FilterHash::hash(&self.world.lie(*hash)))
        };
        if self.fooled || !lied.any(agreed) {
            return;
        }
        self.fooled = true;
        let is_there = |peer: &SimulatedPeer| peer.answered && !self.node.peer_map.is_gone(peer.id);
        let mut others = self.peers.iter().filter(|peer| peer.nature != Nature::Liar);
        if others.any(is_there) {
            self.breaks("a lie is agreed on while another peer is connected".into());
        }
    }

    // A clock that ends in replacing a lagging peer has to end indeed.
    fn check_lagging(&mut self, step: Duration) {
        let chain = &self.node.chain.header_chain;
        let (newest, height) = (chain.tip_hash(), chain.height());
        if std::mem::replace(&mut self.newest, newest) != newest {
            self.peers
                .iter_mut()
                .for_each(|peer| peer.lagged = Duration::ZERO);
        }
        let mut late = false;
        for peer in &mut self.peers {
            let shown = |hash: &BlockHash| {
                self.world.height(*hash) >= height && self.world.at(*hash, height) == newest
            };
            let others = |(kind, _): &(Kind, Instant)| !matches!(kind, Kind::Headers | Kind::Ping);
            let busy = !peer.clocks.batches.is_empty() || peer.clocks.answers.iter().any(others);
            if height == 0 || peer.shown.iter().any(shown) {
                peer.lagged = Duration::ZERO;
            } else if peer.answered && !busy {
                peer.lagged += step;
                late |= peer.lagged > LAGGING_TIME;
            }
        }
        if late {
            self.breaks("a peer that lags is not replaced".into());
        }
    }

    // If something is missing: is an answer on its way that helps, or does a clock run?
    fn check(&mut self) -> Result<(), String> {
        let more = |peer: &SimulatedPeer| peer.has_more && peer.clocks.batches.is_empty();
        let more = self.peers.iter().any(more);
        let chain = &self.node.chain.header_chain;
        let forgotten = |hash: &BlockHash| {
            chain.height_of_hash_canonical_only(*hash).is_some()
                && chain.filter_hash(*hash).is_none()
        };
        if self.agreed_to.as_ref().is_some_and(forgotten) {
            self.all_agreed = false;
            self.agreed_to = None;
        }
        let synced = self.node.chain.is_cf_headers_synced();
        if synced && self.node.state != NodeState::Behind && !more {
            self.all_agreed = true;
            self.agreed_to = Some(chain.tip_hash());
        }
        let synced = self.node.state == NodeState::FiltersSynced;
        if (synced && self.wanted_block.is_none()) || self.queue_full_until.is_some() {
            self.still_since = None;
            self.progress = Instant::now();
            self.heard = Instant::now();
            return Ok(());
        }
        // An outdated question still ends within its time, and the peer gets the next one then.
        let helps = |peer: &SimulatedPeer| {
            let mut answers = peer.clocks.answers.iter();
            answers.any(|(kind, _)| *kind != Kind::Ping) || peer.clocks.measured.is_some()
        };
        if self.peers.iter().any(helps) || self.node.peer_map.waits_for_lagging_peer() {
            self.still_since = None;
        } else if self.still_since.get_or_insert(Instant::now()).elapsed() > 4 * TICK && !synced {
            return Err(format!("nobody is asked, {:?}", self.node.state));
        }
        if self.progress.elapsed() > Duration::from_secs(240) {
            return Err(format!(
                "no progress for 240 seconds, {:?}",
                self.node.state
            ));
        }
        // A whole block may take longer, and nothing is said meanwhile
        let mut questions = self.peers.iter().flat_map(|peer| &peer.clocks.answers);
        if questions.any(|(kind, _)| matches!(kind, Kind::Block(_))) {
            self.heard = Instant::now();
        }
        if self.heard.elapsed() > Duration::from_secs(60) && !synced {
            self.breaks("the client heard nothing for a minute".into());
        }
        if self.misbehaved > self.dropped {
            self.breaks("more than one warning for a peer".into());
        }
        Ok(())
    }

    // A block and a batch of filters that share the line now
    fn note_overlap(&mut self) {
        let block = |peer: &SimulatedPeer| {
            let mut answers = peer.clocks.answers.iter();
            answers.find_map(|(kind, _)| match kind {
                Kind::Block(hash) => Some(*hash),
                _ => None,
            })
        };
        let sends = |peer: &&mut SimulatedPeer| !peer.line.is_empty();
        let hash = self
            .peers
            .iter_mut()
            .filter(sends)
            .find_map(|peer| block(peer));
        let batch = self
            .peers
            .iter()
            .any(|p| p.clocks.measured.is_some() && !p.line.is_empty());
        if let Some(hash) = hash.filter(|_| batch) {
            for peer in &mut self.peers {
                if peer.clocks.measured.is_some() || block(peer) == Some(hash) {
                    peer.clocks.beside = Some(hash);
                }
            }
        }
    }

    // One line for all: whoever sends gets the same part of it.
    async fn time_passes(&mut self, next_event: Instant) {
        let now = Instant::now();
        let heads = || self.peers.iter().filter_map(|peer| peer.line.front());
        let sending = heads().filter(|sent| sent.ready <= now).count();
        let rate = self.speed / sending.max(1) as f64;
        let mut step = TICK;
        for sent in heads() {
            step = step.min(if sent.ready <= now {
                Duration::from_secs_f64(sent.bytes_left.max(0.0) / rate)
            } else {
                sent.ready - now
            });
        }
        if !self.calm {
            step = step.min(next_event.saturating_duration_since(now));
        }
        let step = step.max(Duration::from_millis(1));
        self.note_overlap();
        for peer in &mut self.peers {
            if let Some(sent) = peer.line.front_mut().filter(|sent| sent.ready <= now) {
                sent.bytes_left -= rate * step.as_secs_f64();
                peer.clocks.last_bytes = now + step;
            }
        }
        tokio::time::advance(step).await;
        for peer in self
            .peers
            .iter_mut()
            .filter(|p| p.trickles_block && !p.silent)
        {
            peer.clocks.last_bytes = Instant::now();
        }
        self.check_lagging(step);
        self.check_pause(step);
    }

    async fn run(&mut self, mut events: usize) -> Result<(), String> {
        let mut next_event = Instant::now() + Duration::from_secs(1);
        let mut calm_since = Instant::now();
        loop {
            self.dial().await;
            if let Some((id, honest, message)) = self.late.pop_front() {
                self.handle(id, honest, message).await;
            }
            self.node.advance_state(&mut self.last_block);
            self.node.replace_lagging_peer();
            if self.node.peer_map.greeted().next().is_none() {
                self.paused = Duration::ZERO;
            }
            // Before anybody is asked now
            let block_is_alone = self.block_is_alone();
            self.node.ask_peers();
            if self.fooled {
                return Ok(());
            }
            let now = Instant::now();
            let leaves = |peer: &SimulatedPeer| peer.leaves.is_some_and(|at| at <= now);
            if let Some(index) = self.peers.iter().position(leaves) {
                self.hang_up(index, "hangs up");
                continue;
            }
            self.read_events()?;
            self.receive(block_is_alone)?;
            self.check()?;
            if self.calm {
                let read = self.synced_to == Some(self.world.best());
                if read && self.wanted_block.is_none() {
                    return Ok(());
                }
                if calm_since.elapsed() > Duration::from_secs(1_200) {
                    return Err(format!("not done after 20 minutes, {:?}", self.node.state));
                }
            }
            let mut late = self.peers.iter().enumerate();
            let late = late.find_map(|(index, peer)| Some((index, peer.clocks.ran_out()?)));
            if let Some((index, what)) = late {
                let peer = &self.peers[index];
                // On a weak line a block of 2 MB and a batch take longer than the minute for the batch, and one of
                // 4 MB may take longer than its two minutes. Known, but it may cost one peer for each block only.
                let weak = self.speed < 100_000.0 && matches!(what, "a batch" | "a block");
                let beside = peer
                    .clocks
                    .beside
                    .filter(|_| weak && !peer.silent && !peer.trickles_block);
                let excused = beside.is_some_and(|block| self.excused.insert(block));
                if peer.nature == Nature::Honest && !peer.silent && !excused {
                    let busy = !peer.clocks.batches.is_empty() && what != "a batch";
                    self.breaks(format!(
                        "an honest peer ran out of time for {what}, while it sends filters: {busy}"
                    ));
                }
                self.hang_up(index, "too slow");
                continue;
            }
            let arrived = self.peers.iter().position(|peer| {
                let head = peer.line.front();
                head.is_some_and(|sent| sent.ready <= Instant::now() && sent.bytes_left <= 0.5)
            });
            if let Some(index) = arrived {
                self.deliver(index).await?;
                continue;
            }
            if next_event <= Instant::now() && !self.calm {
                if events == 0 {
                    self.note("no more events".into());
                    self.calm = true;
                    calm_since = Instant::now();
                    self.queue_is_full(None);
                    self.peers.iter_mut().for_each(|peer| peer.announces = true);
                    let block = self.world.mine(self.world.best());
                    self.spread(block);
                } else {
                    events -= 1;
                    self.random_event();
                    // Some follow at once, some much later
                    let exponent = self.random.gen_range(0..15);
                    next_event = Instant::now() + Duration::from_millis(1 << exponent);
                }
                continue;
            }
            self.take_on_blocks();
            self.peers.iter_mut().for_each(SimulatedPeer::ping);
            if self
                .queue_full_until
                .is_some_and(|until| until <= Instant::now())
            {
                self.queue_is_full(None);
            }
            self.time_passes(next_event).await;
        }
    }
}

async fn simulate(seed: u64) -> (BTreeSet<String>, Vec<String>) {
    let mut simulation = Simulation::new(seed);
    let events = simulation.random.gen_range(3..60);
    if let Err(why) = simulation.run(events).await {
        simulation.breaks(why);
    }
    (simulation.broken, simulation.log)
}

// Whoever tries more seeds finds a few that fail, of two known kinds:
// - "an honest peer ran out of time for a block" or "for a batch", at 0.5 Mbit per second only (62,500 bytes). One try
//   beside the filters can cost two peers, that of the batch after one minute and that of the block after two. The
//   block arrives at the next try, when it has the line to itself. Seeds 201, 2120, 2260, 50154 and 50511.
// - "the client heard nothing for a minute", if one peer after the other falls silent right at the start, as each has
//   20 seconds to answer. Seed 301022.
#[tokio::test(start_paused = true)]
async fn random_events() {
    let number = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    if let Some(seed) = number("SEED") {
        let (broken, log) = simulate(seed).await;
        println!("{}", log.join("\n"));
        assert!(broken.is_empty(), "{broken:#?}");
        return;
    }
    let mut all: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    // The last ones have a block of 4 MB on a weak line, which took one peer after the other
    let some = (0..50).chain([79, 110, 218, 1_320, 2_179]).collect();
    let first = number("FIRST").unwrap_or(0);
    let range = |seeds| (first..first + seeds).collect();
    let tried: Vec<u64> = number("SEEDS").map_or(some, range);
    let seeds = tried.len();
    for seed in tried {
        for rule in simulate(seed).await.0 {
            all.entry(rule).or_default().push(seed);
        }
    }
    for (rule, seeds) in &all {
        let some = &seeds[..seeds.len().min(12)];
        println!("{} times: {rule}, seeds {some:?}", seeds.len());
    }
    let red: BTreeSet<_> = all.values().flatten().collect();
    assert!(red.is_empty(), "{} of {seeds} seeds", red.len());
}

// A peer that lacks a new block is asked for it at once, and then every ten seconds.
#[tokio::test(start_paused = true)]
async fn lagging_peers_are_asked_every_ten_seconds() {
    let Simulation { mut node, .. } = Simulation::new(0);
    let world = World::new(6);
    let headers = |last: u32| {
        let blocks = world.range(1, world.at(world.best(), last));
        blocks.into_iter().map(|hash| world.header(hash)).collect()
    };
    let mut peers = Vec::new();
    for _ in 0..2 {
        let services = ServiceFlags::COMPACT_FILTERS;
        let (id, asked, hang_up) = node.peer_map.connect_simulated(services);
        node.peer_map.set_services(id, services);
        node.handle_headers(id, headers(5)).await;
        peers.push((id, asked, hang_up));
    }
    // Both were asked when they had greeted
    node.ask_peers();
    for (id, asked, _) in &mut peers {
        node.handle_headers(*id, Vec::new()).await;
        while asked.try_recv().is_ok() {}
    }
    tokio::time::advance(Duration::from_secs(3)).await;

    node.handle_headers(peers[0].0, headers(6)).await;
    let mut seconds = [Vec::new(), Vec::new()];
    for second in 0..=25 {
        node.replace_lagging_peer();
        node.ask_peers();
        for (n, (id, asked, _)) in peers.iter_mut().enumerate() {
            while let Ok(request) = asked.try_recv() {
                if matches!(request, MainThreadMessage::GetHeaders(_)) {
                    seconds[n].push(second);
                    node.handle_headers(*id, Vec::new()).await;
                }
            }
        }
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    assert_eq!(seconds, [vec![], vec![0, 10, 20]]);
}

type Connection = (PeerId, Receiver<MainThreadMessage>, oneshot::Sender<()>);

/// A node with three peers that has blocks and filter headers, and has asked the last of them for the filters.
struct AskedForFilters {
    node: Node,
    client: Client,
    last_block: LastBlockMonitor,
    world: World,
    peers: Vec<Connection>,
}

impl AskedForFilters {
    async fn new() -> Self {
        let new = Simulation::new(0);
        let mut this = Self {
            node: new.node,
            client: new.client,
            last_block: new.last_block,
            world: World::new(20),
            peers: Vec::new(),
        };
        let services = ServiceFlags::COMPACT_FILTERS;
        for _ in 0..PEERS {
            let connection = this.node.peer_map.connect_simulated(services);
            this.node.peer_map.set_services(connection.0, services);
            let blocks = this.world.range(1, this.world.best()).into_iter();
            let headers = blocks.map(|hash| this.world.header(hash)).collect();
            this.node.handle_headers(connection.0, headers).await;
            this.peers.push(connection);
        }
        let sender = this.agree().await;
        let sender = this.peers.iter().position(|peer| Some(peer.0) == sender);
        let sender = this
            .peers
            .remove(sender.expect("nobody is asked for filters"));
        this.peers.push(sender);
        this
    }

    // All answer until somebody is asked for filters.
    async fn agree(&mut self) -> Option<PeerId> {
        for _ in 0..10 {
            self.node.advance_state(&mut self.last_block);
            self.node.ask_peers();
            for (id, asked, _) in &mut self.peers {
                while let Ok(request) = asked.try_recv() {
                    match request {
                        MainThreadMessage::GetHeaders(_) => {
                            self.node.handle_headers(*id, Vec::new()).await;
                        }
                        MainThreadMessage::GetFilterHeaders(request) => {
                            let answer = self.world.filter_headers(&request);
                            self.node.handle_cf_headers(*id, answer).await;
                        }
                        MainThreadMessage::GetFilters(_) => return Some(*id),
                        _ => (),
                    }
                }
            }
        }
        None
    }

    fn filter(&self, height: u32) -> CFilter {
        let block_hash = self.world.at(self.world.best(), height);
        CFilter {
            filter_type: 0,
            block_hash,
            filter: self.world.blocks[&block_hash].filter.clone(),
        }
    }

    fn accused(&mut self) -> bool {
        let warnings = std::iter::from_fn(|| self.client.warn_rx.try_recv().ok());
        warnings
            .into_iter()
            .any(|warning| matches!(warning, Warning::PeerMisbehaved(_)))
    }
}

// The filters still wait to be read when the peer is gone, and the client has looked back in between.
#[tokio::test(start_paused = true)]
async fn a_peer_that_has_hung_up_is_not_accused() {
    let mut test = AskedForFilters::new().await;
    let filters = [10, 11].map(|height| test.filter(height));
    let (sender, _, hang_up) = test.peers.pop().unwrap();
    // Another one is there to take its place
    let _spare = test.node.peer_map.connect_simulated(ServiceFlags::NONE);
    let messages = test.node.peer_map.simulated_messages();
    tokio::spawn(test.node.run());
    test.client.requester.rescan_from(3).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut hang_up = Some(hang_up);
    for filter in filters {
        let message = PeerMessage::Filter(filter);
        let message = PeerThreadMessage {
            nonce: sender,
            message,
        };
        if let Some(hang_up) = hang_up.take() {
            hang_up.send(()).unwrap();
        }
        messages.send(message).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    while let Ok(warning) = test.client.warn_rx.try_recv() {
        assert!(!matches!(warning, Warning::PeerMisbehaved(_)), "{warning}");
    }
    assert!(test.client.requester.is_running());
}

// The rest of a batch from before a look back is passed over, but it still must not differ from what was agreed.
#[tokio::test(start_paused = true)]
async fn a_false_filter_of_an_outdated_batch_is_punished() {
    let mut test = AskedForFilters::new().await;
    let sender = test.peers.last().unwrap().0;
    test.node.rescan(Some(3));
    let filter = test.filter(10);
    test.node.handle_filter(sender, filter).await;
    assert!(!test.accused());
    // The others agree again, but the sender is busy
    let services = ServiceFlags::COMPACT_FILTERS;
    let connection = test.node.peer_map.connect_simulated(services);
    test.node.peer_map.set_services(connection.0, services);
    let tip = test.world.header(test.world.best());
    test.node.handle_headers(connection.0, vec![tip]).await;
    test.peers.push(connection);
    assert!(test.agree().await.is_some_and(|asked| asked != sender));
    let mut filter = test.filter(11);
    filter.filter[0] ^= 1;
    test.node.handle_filter(sender, filter).await;
    assert!(test.accused());
}

// A block has the line to itself. If it costs a peer, it is asked for beside the filters, and has the line again once
// a batch was read, or if all peers are gone.
#[tokio::test(start_paused = true)]
async fn a_block_has_the_line_to_itself_in_turns() {
    let mut test = AskedForFilters::new().await;
    let services = ServiceFlags::COMPACT_FILTERS;
    let newest = test.world.header(test.world.best());
    let (sender, _receiver) = oneshot::channel();
    let request = ClientRequest::new((newest.block_hash(), None), sender);
    test.node.block_queue.add(request);
    // Whether the block is under way, and filters may not be requested
    let asked = |test: &mut AskedForFilters| {
        test.node.ask_for_block();
        let mut peers = test.node.peer_map.greeted();
        let block = |peer: &ManagedPeer| match peer.question() {
            Some(Question::Block(_, alone)) => Some(alone),
            _ => None,
        };
        peers.find_map(|(id, peer)| Some((id, block(peer)?)))
    };
    let (first, alone) = asked(&mut test).unwrap();
    assert!(alone);
    let index = test.peers.iter().position(|peer| peer.0 == first).unwrap();
    test.peers.remove(index).2.send(()).unwrap();
    tokio::task::yield_now().await;
    let (second, alone) = asked(&mut test).unwrap();
    assert!(!alone);
    // However fast that one fails, filters come first
    test.node.block_asked = None;
    for filters_read in [false, true] {
        let peer = test.node.peer_map.greeted_peer(second).unwrap();
        peer.answered(|_| true);
        test.node.block_asked = test.node.block_asked.or(Some((newest.block_hash(), false)));
        if filters_read {
            let sender = test.peers.last().unwrap().0;
            for height in 0..=20 {
                let filter = test.filter(height);
                test.node.handle_filter(sender, filter).await;
            }
        }
        let (_, alone) = asked(&mut test).unwrap();
        assert_eq!(alone, filters_read);
    }
    for (_, _, hang_up) in test.peers.drain(..) {
        hang_up.send(()).unwrap();
    }
    tokio::task::yield_now().await;
    assert_eq!(asked(&mut test), None);
    let connection = test.node.peer_map.connect_simulated(services);
    test.node.peer_map.set_services(connection.0, services);
    test.node.handle_headers(connection.0, vec![newest]).await;
    assert_eq!(asked(&mut test), Some((connection.0, true)));
}

// The batch that is under way when a block gets the line to itself still ends, but that is no reason to give the block
// the line once more: no other batch was requested in between.
#[tokio::test(start_paused = true)]
async fn a_batch_from_before_the_block_doesnt_count() {
    let mut test = AskedForFilters::new().await;
    let hash = test.world.best();
    let (sender, _receiver) = oneshot::channel();
    let request = ClientRequest::new((hash, None), sender);
    test.node.block_queue.add(request);
    test.node.ask_for_block();
    let is_asked = |node: &mut Node, alone| {
        let block = Question::Block(hash, alone);
        node.peer_map.is_asked(|open| open == block)
    };
    assert!(is_asked(&mut test.node, true));
    let sends_filters = test.peers.last().unwrap().0;
    for height in 0..=20 {
        let filter = test.filter(height);
        test.node.handle_filter(sends_filters, filter).await;
    }
    assert!(test.node.chain.is_filters_synced());
    // The block doesn't come
    for (_, peer) in test.node.peer_map.greeted() {
        peer.answered(|_| true);
    }
    test.node.ask_for_block();
    assert!(is_asked(&mut test.node, false));
}

// Three peers have to agree at the same time. Only answers to our requests count, and only while the peer is there.
#[tokio::test(start_paused = true)]
async fn who_agrees_on_filter_headers() {
    let mut test = AskedForFilters::new().await;
    let [first, second, sender] = [0, 1, 2].map(|n| test.peers[n].0);
    test.node.rescan(Some(3));
    test.node.ask_peers();
    let request = test.node.chain.next_cf_header_message();
    let answer = test.world.filter_headers(&request);
    // It is busy with filters, and hasn't been asked
    test.node.handle_cf_headers(sender, answer.clone()).await;
    assert!(!test.node.chain.has_answered(sender));
    for id in [first, second] {
        test.node.handle_cf_headers(id, answer.clone()).await;
        assert!(test.node.chain.has_answered(id));
    }
    // One leaves, and another one takes its place
    test.peers.remove(0).2.send(()).unwrap();
    tokio::task::yield_now().await;
    let mut join = Vec::new();
    for agreed in [false, true] {
        let services = ServiceFlags::COMPACT_FILTERS;
        let connection = test.node.peer_map.connect_simulated(services);
        test.node.peer_map.set_services(connection.0, services);
        let newest = test.world.header(test.world.best());
        test.node.handle_headers(connection.0, vec![newest]).await;
        test.node.ask_peers();
        let id = connection.0;
        test.node.handle_cf_headers(id, answer.clone()).await;
        assert_eq!(test.node.chain.is_cf_headers_synced(), agreed);
        // The one that stays doesn't have to answer again
        assert_eq!(test.node.chain.has_answered(second), !agreed);
        join.push(connection);
    }
    // What was agreed on stays, whoever leaves then
    test.peers.remove(0).2.send(()).unwrap();
    tokio::task::yield_now().await;
    test.node.advance_state(&mut test.last_block);
    test.node.ask_peers();
    assert!(test.node.chain.is_cf_headers_synced());
    assert!(!test.accused());
}

// With a single peer, a block that has cost one waits for the filters, but not if the client takes no more.
#[tokio::test(start_paused = true)]
async fn a_single_peer_sends_the_filters_first() {
    let mut test = AskedForFilters::new().await;
    test.node.required_peers = 1;
    let hash = test.world.best();
    let (sender, _receiver) = oneshot::channel();
    test.node
        .block_queue
        .add(ClientRequest::new((hash, None), sender));
    let asked = |node: &mut Node| {
        node.ask_for_block();
        node.peer_map
            .is_asked(|open| matches!(open, Question::Block(..)))
    };
    test.node.block_asked = Some((hash, false));
    assert!(!asked(&mut test.node));
    let bytes = &test.node.dialog.pending_event_bytes;
    bytes.fetch_add(1 << 40, Ordering::Relaxed);
    assert!(asked(&mut test.node));
}

// A header that doesn't change our newest block is no reason to wait longer for those that lag.
#[tokio::test(start_paused = true)]
async fn a_block_of_another_branch_gives_no_new_time() {
    let mut test = AskedForFilters::new().await;
    let (quick, lagging) = (test.peers[0].0, test.peers[1].0);
    tokio::time::advance(Duration::from_secs(11)).await;
    let parent = test.world.best();
    let block = test.world.mine(parent);
    let header = test.world.header(block);
    test.node.handle_headers(quick, vec![header]).await;
    assert_eq!(
        test.node.peer_map.lagging(|peer| peer.shown == Some(block)),
        None
    );
    tokio::time::advance(Duration::from_secs(20)).await;
    let sibling = test.world.mine(parent);
    let header = test.world.header(sibling);
    test.node.handle_headers(quick, vec![header]).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let has_newest = |peer: &ManagedPeer| peer.shown != Some(parent);
    assert_eq!(test.node.peer_map.lagging(has_newest), Some(lagging));
}
