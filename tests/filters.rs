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

// Another peer goes on where the one that was asked stopped.
async fn replaced(behavior: Behavior, first_missing: u32) -> Vec<Warning> {
    let chain = FakeChain::new(500);
    let failing = [(); 3].map(|_| FakeNode::start(&chain, behavior.clone()));
    let spare = FakeNode::start(&chain, Behavior::default());
    let [a, b, c] = &failing;
    let mut client = start(builder(&[a, b, c, &spare], 1), &chain);
    let result = synced(&mut client, chain.headers[500].block_hash()).await;
    assert_eq!(result.filters, everything(500));
    let asked = failing.iter().filter(|n| !n.filters_wanted().is_empty());
    assert_eq!(asked.count(), 1, "more than one peer was asked at first");
    let (from, to) = spare.filters_wanted()[0];
    assert!(from <= first_missing, "a filter was skipped");
    assert_eq!(to, Some(500));
    let failed = failing.iter().find(|n| !n.filters_wanted().is_empty());
    let connections = |seen: &&Seen| **seen == Seen::Connection;
    let seen = failed.unwrap().seen();
    assert_eq!(seen.iter().filter(connections).count(), 1);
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
    let mut behind = chain.clone();
    behind.headers.truncate(99);
    behind.filters.truncate(99);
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
        &behind,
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
