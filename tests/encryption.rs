//! Connections to peers that are known to offer encryption (BIP-324).

use std::{
    io::{self, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use bip157::{
    chain::ChainState, error::NodeError, Builder, Client, Network, ServiceFlags, Snapshot,
    TrustedPeer,
};
use bip324::{
    io::{Payload, Protocol},
    Role,
};
use bitcoin::{consensus::encode::serialize, hashes::Hash, p2p::Magic};
use support::{synced, Behavior, FakeChain, FakeNode, Recorder};
use tokio::task::JoinHandle;

mod support;

fn start(
    address: SocketAddr,
    services: ServiceFlags,
) -> (JoinHandle<Result<(), NodeError>>, Client) {
    let mut peer = TrustedPeer::from_socket_addr(address);
    peer.set_services(services);
    let (node, client) = Builder::new(Network::Regtest)
        .add_peer(peer)
        .whitelist_only()
        .chain_state(ChainState::Snapshot(Snapshot::genesis(Network::Regtest)))
        .build();
    (tokio::spawn(node.run()), client)
}

fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[tokio::test]
async fn nothing_can_be_read_on_the_wire() {
    let mut conf = bitcoind::Conf::default();
    conf.p2p = bitcoind::P2P::Yes;
    conf.args.extend([
        "--blockfilterindex",
        "--peerblockfilters",
        "--v2transport=1",
    ]);
    let bitcoind = bitcoind::BitcoinD::with_conf(bitcoind::exe_path().unwrap(), &conf).unwrap();
    let rpc = &bitcoind.client;
    let miner = rpc.new_address().unwrap();
    rpc.generate_to_address(10, &miner).unwrap();
    // The filters are made in the background, and before that bitcoind doesn't answer a question about them
    let filters_made = async {
        loop {
            let index: bitcoind::serde_json::Value = rpc.call("getindexinfo", &[]).unwrap();
            if index["basic block filter index"]["best_block_height"] == 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), filters_made)
        .await
        .expect("bitcoind made no filters within a minute");
    let tip = rpc.get_best_block_hash().unwrap().block_hash().unwrap();
    let address = bitcoind.params.p2p_socket.unwrap().into();

    for (services, encrypted) in [(ServiceFlags::NONE, false), (ServiceFlags::P2P_V2, true)] {
        let recorder = Recorder::start(address);
        let (_, mut client) = start(recorder.address, services);
        assert_eq!(synced(&mut client, tip).await.filters.len(), 11);
        let block = client.requester.get_block(tip).await.unwrap().block;
        let coinbase = serialize(&block.txdata[0].output[0]);
        let header = client
            .requester
            .get_header(5)
            .await
            .unwrap()
            .unwrap()
            .header;
        client.requester.shutdown().unwrap();
        let bytes = recorder.bytes();
        for (what, part) in [
            ("start of a message", &Magic::REGTEST.to_bytes()[..]),
            ("name of the first message", b"version"),
            ("name of a filter request", b"getcfilters"),
            ("user agent of the node", b"/Satoshi:"),
            ("block header", &serialize(&header)),
            ("hash of the requested block", tip.as_byte_array()),
            ("output in the block", &coinbase),
        ] {
            // Without encryption all of them are found, so they would be here
            assert_eq!(contains(&bytes, part), !encrypted, "{what}");
        }
        assert_eq!(recorder.connections(), 1);
    }
}

#[tokio::test]
async fn a_peer_without_encryption_is_dropped() {
    // One doesn't understand the handshake, the other one hangs up once it began
    let node = FakeNode::start(&FakeChain::new(10), Behavior::default());
    let hangs_up = TcpListener::bind("127.0.0.1:0").unwrap();
    let hangs_up_address = hangs_up.local_addr().unwrap();
    thread::spawn(move || {
        for stream in hangs_up.incoming() {
            stream.unwrap().read_exact(&mut [0; 64]).unwrap();
        }
    });
    for address in [node.address, hangs_up_address] {
        let recorder = Recorder::start(address);
        let (node, _client) = start(recorder.address, ServiceFlags::P2P_V2);
        assert!(matches!(
            node.await.unwrap(),
            Err(NodeError::NoReachablePeers)
        ));
        assert_eq!(recorder.connections(), 1, "it was tried again");
        let bytes = recorder.bytes();
        assert!(bytes.len() >= 64, "no handshake was tried");
        assert!(!contains(&bytes, &Magic::REGTEST.to_bytes()));
        assert!(!contains(&bytes, b"version"));
    }
}

#[tokio::test]
async fn short_packets_end_the_connection() {
    static PANICS: AtomicUsize = AtomicUsize::new(0);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        hook(info);
    }));
    // Nothing at all, and the long form of a message type that is cut off
    for contents in [vec![], vec![0], vec![0, 4, 0]] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let reader = BufReader::new(stream.try_clone().unwrap());
            let writer: TcpStream = stream.try_clone().unwrap();
            let mut peer = Protocol::new(
                Network::Regtest,
                Role::Responder,
                None,
                None,
                reader,
                writer,
            )
            .unwrap();
            peer.write(&Payload::genuine(contents)).unwrap();
            // Until the client hangs up
            let _ = { stream }.read_to_end(&mut Vec::new());
        });
        let (node, _client) = start(address, ServiceFlags::P2P_V2);
        assert!(matches!(
            node.await.unwrap(),
            Err(NodeError::NoReachablePeers)
        ));
        peer.join().unwrap();
    }
    assert_eq!(PANICS.load(Ordering::Relaxed), 0);
}

/// Writes to the client until `left` bytes are written, then hangs up.
struct Cut {
    stream: TcpStream,
    left: Arc<AtomicUsize>,
}

impl Write for Cut {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = bytes.len().min(self.left.load(Ordering::Relaxed));
        self.stream.write_all(&bytes[..written])?;
        self.left.fetch_sub(written, Ordering::Relaxed);
        if written < bytes.len() {
            self.stream.shutdown(Shutdown::Both)?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[tokio::test]
async fn a_peer_that_hangs_up_is_replaced_at_once() {
    // In the handshake after its key, right after the handshake, and in the middle of a message
    for (in_handshake, in_message) in [(64, 0), (usize::MAX, 0), (usize::MAX, 1_000)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut hangs_up = TrustedPeer::from_socket_addr(listener.local_addr().unwrap());
        hangs_up.set_services(ServiceFlags::P2P_V2);
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let left = Arc::new(AtomicUsize::new(in_handshake));
            let writer = Cut {
                stream: stream.try_clone().unwrap(),
                left: left.clone(),
            };
            let role = Role::Responder;
            if let Ok(mut peer) = Protocol::new(Network::Regtest, role, None, None, stream, writer)
            {
                left.store(in_message, Ordering::Relaxed);
                let _ = peer.write(&Payload::genuine(vec![23; 20_000]));
            }
        });
        let chain = FakeChain::new(10);
        let stays = FakeNode::start(&chain, Behavior::default());
        let (node, mut client) = Builder::new(Network::Regtest)
            .add_peers([TrustedPeer::from_socket_addr(stays.address), hangs_up])
            .whitelist_only()
            .build();
        let started = Instant::now();
        tokio::spawn(node.run());
        synced(&mut client, chain.headers[10].block_hash()).await;
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(1),
            "{took:?}, {in_handshake}, {in_message}"
        );
    }
}
