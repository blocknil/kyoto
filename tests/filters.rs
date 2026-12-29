//! Which peers are asked for filters, against scripted nodes.

use std::time::Duration;

use bip157::{chain::ChainState, messages::Misbehavior, Client, Warning};
use support::{builder, synced, Behavior, FakeChain, FakeNode, Seen};

mod support;

fn everything(height: u32) -> Vec<u32> {
    (0..=height).collect()
}

fn start(builder: bip157::Builder, chain: &FakeChain) -> Client {
    let snapshot = ChainState::Snapshot(chain.snapshot(0));
    let (node, client) = builder.chain_state(snapshot).build();
    tokio::spawn(node.run());
    client
}

#[tokio::test]
async fn each_filter_is_sent_by_one_peer() {
    // More than one batch
    let chain = FakeChain::new(1_200);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut client = start(builder(&nodes.each_ref(), 0), &chain);
    let result = synced(&mut client, chain.headers[1_200].block_hash()).await;
    assert_eq!(result.filters, everything(1_200));
    assert!(nodes.iter().all(|node| node.was_asked_for_filter_headers()));
    let mut asked = nodes.iter().filter(|n| !n.filters_wanted().is_empty());
    let one = asked.next().unwrap();
    assert!(asked.next().is_none(), "more than one peer was asked");
    assert_eq!(one.filters_sent(), everything(1_200));

    // One new block: still one filter
    let mut chain = chain;
    chain.mine(1, 0);
    nodes.iter().for_each(|node| node.announce(&chain));
    let result = synced(&mut client, chain.headers[1_201].block_hash()).await;
    assert_eq!(result.filters, [1_201]);
    let mut sent: Vec<u32> = nodes.iter().flat_map(|node| node.filters_sent()).collect();
    sent.sort_unstable();
    assert_eq!(sent, everything(1_201));
}

#[tokio::test]
async fn a_rescan_asks_one_peer() {
    let chain = FakeChain::new(300);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let tip = chain.headers[300].block_hash();
    let mut client = start(builder(&nodes.each_ref(), 0).headers_only_sync(), &chain);
    synced(&mut client, tip).await;
    // Until all of them are connected and have sent their block headers
    while client.requester.peer_info().await.unwrap().len() < 3 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    client.requester.rescan_from(200).unwrap();
    let result = synced(&mut client, tip).await;
    assert_eq!(result.filters, (201..=300).collect::<Vec<_>>());
    let sent: Vec<u32> = nodes.iter().flat_map(|node| node.filters_sent()).collect();
    assert_eq!(sent, result.filters);
}

// Two blocks less
fn behind(chain: &FakeChain) -> FakeChain {
    let mut behind = chain.clone();
    behind.headers.truncate(chain.headers.len() - 2);
    behind.filters.truncate(chain.filters.len() - 2);
    behind
}

// Another peer that agreed goes on where the one that was asked stopped, and not the one that takes its
// place: that one lags behind.
async fn replaced(behavior: Behavior, first_missing: u32) -> Vec<Warning> {
    let chain = FakeChain::new(500);
    let agree = [(); 3].map(|_| FakeNode::start(&chain, behavior.clone()));
    let lags = FakeNode::start(&behind(&chain), Behavior::default());
    let [a, b, c] = &agree;
    let mut client = start(builder(&[a, b, c, &lags], 1), &chain);
    let result = synced(&mut client, chain.headers[500].block_hash()).await;
    assert_eq!(result.filters, everything(500));
    assert_eq!(lags.filters_wanted(), []);
    let mut asked: Vec<_> = agree.iter().flat_map(|n| n.filters_wanted()).collect();
    asked.sort_unstable();
    let [first, second] = asked[..] else {
        panic!("not two requests: {asked:?}")
    };
    assert_eq!(first, (0, Some(500)));
    assert!(second.0 <= first_missing, "a filter was skipped");
    result.warnings
}

#[tokio::test]
async fn a_peer_that_hangs_up_is_replaced() {
    let behavior = Behavior {
        hang_up_after: Some(200),
        ..Default::default()
    };
    replaced(behavior, 200).await;
}

#[tokio::test]
async fn a_peer_that_goes_silent_is_replaced() {
    let behavior = Behavior {
        silent_after: Some(200),
        ..Default::default()
    };
    replaced(behavior, 200).await;
}

#[tokio::test]
async fn a_peer_that_sends_a_wrong_filter_is_replaced() {
    let behavior = Behavior {
        wrong_filter: Some(200),
        ..Default::default()
    };
    let warnings = replaced(behavior, 200).await;
    assert!(warnings.contains(&Warning::PeerMisbehaved(Misbehavior::InvalidFilter)));
}

// A peer that hasn't agreed may not have the blocks: here it takes the place of one that agreed, while
// the last of the required answers is still on its way.
#[tokio::test]
async fn a_peer_that_lags_behind_is_not_asked() {
    let chain = FakeChain::new(100);
    let agrees = FakeNode::start(&chain, Behavior::default());
    let agrees_late = FakeNode::start(
        &chain,
        Behavior {
            filter_headers_delay: Duration::from_secs(2),
            ..Default::default()
        },
    );
    let agrees_and_leaves = FakeNode::start(
        &chain,
        Behavior {
            hang_up_after_filter_headers: true,
            ..Default::default()
        },
    );
    let lags = FakeNode::start(
        &behind(&chain),
        Behavior {
            version_delay: Duration::from_secs(3),
            ..Default::default()
        },
    );
    let nodes = [&agrees, &agrees_late, &agrees_and_leaves, &lags];
    let mut client = start(builder(&nodes, 1), &chain);
    let result = synced(&mut client, chain.headers[100].block_hash()).await;
    assert_eq!(result.filters, everything(100));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(lags.seen()[0], Seen::Connection);
    assert_eq!(lags.filters_wanted(), []);
}

// Nobody is left who agreed: the new peers have to agree before one of them is asked.
#[tokio::test]
async fn new_peers_agree_before_they_are_asked() {
    let chain = FakeChain::new(500);
    let leaves = Behavior {
        hang_up_after_filter_headers: true,
        ..Default::default()
    };
    let leave = [(); 3].map(|_| FakeNode::start(&chain, leaves.clone()));
    let lags = FakeNode::start(&behind(&chain), Behavior::default());
    let stay = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let nodes: Vec<_> = leave.iter().chain([&lags]).chain(&stay).collect();
    let mut client = start(builder(&nodes, 4), &chain);
    let result = synced(&mut client, chain.headers[500].block_hash()).await;
    assert_eq!(result.filters, everything(500));
    assert_eq!(lags.filters_wanted(), []);
    let sent: Vec<u32> = stay.iter().flat_map(|node| node.filters_sent()).collect();
    assert_eq!(sent, everything(500));
    assert!(stay.iter().all(|node| node.was_asked_for_filter_headers()));
}

// The client is slow to take the filters. When it goes on, two of the peers that agreed are gone.
#[tokio::test]
async fn after_a_pause_a_peer_that_agreed_is_asked() {
    let mut chain = FakeChain::new(1_200);
    chain.filters.iter_mut().for_each(|f| f.resize(3_000, 0));
    let agree = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let lag = [(); 2].map(|_| FakeNode::start(&behind(&chain), Behavior::default()));
    let nodes: Vec<_> = agree.iter().chain(&lag).collect();
    let mut client = start(builder(&nodes, 2).maximum_event_queue_size(0usize), &chain);
    // Its events are left waiting until the first batch is there
    let asked = loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(asked) = agree.iter().position(|n| n.filters_sent().len() == 1_000) {
            break asked;
        }
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    for (n, node) in agree.iter().enumerate() {
        if n != asked {
            node.hang_up();
        }
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(lag.iter().all(|node| node.seen() == [Seen::Connection]));
    let result = synced(&mut client, chain.headers[1_200].block_hash()).await;
    assert_eq!(result.filters, everything(1_200));
    assert!(lag.iter().all(|node| node.filters_wanted().is_empty()));
    let batches = [(0, Some(999)), (1_000, Some(1_200))];
    assert_eq!(agree[asked].filters_wanted(), batches);
}
