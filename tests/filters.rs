//! Which filters are requested and from whom, against scripted nodes.

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};

use bip157::tokio::sync::Semaphore;
use bip157::{
    chain::ChainState,
    messages::{ConnectionFailure, Misbehavior},
    Client, Event, Snapshot, Warning,
};
use support::{builder, synced, Behavior, FakeChain, FakeNode, Seen};

mod support;

fn everything(height: u32) -> Vec<u32> {
    (0..=height).collect()
}

const BATCH: u32 = 100;

/// The first and the last filter of each request
fn batches(first: u32, last: u32) -> Vec<(u32, Option<u32>)> {
    let first = (first..=last).step_by(BATCH as usize);
    first
        .map(|first| (first, Some(last.min(first + BATCH - 1))))
        .collect()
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
    let mut asked: Vec<_> = nodes.iter().flat_map(|n| n.filters_wanted()).collect();
    asked.sort_unstable();
    assert_eq!(asked, batches(0, 1_200));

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

// Not always the one that answered first.
#[tokio::test]
async fn any_peer_that_agreed_may_be_asked() {
    let chain = FakeChain::new(10);
    let mut asked = HashSet::new();
    for _ in 0..30 {
        let nodes = [0, 20, 40].map(|delay| {
            let behavior = Behavior {
                filter_headers_delay: Duration::from_millis(delay),
                ..Default::default()
            };
            FakeNode::start(&chain, behavior)
        });
        let mut client = start(builder(&nodes.each_ref(), 0), &chain);
        synced(&mut client, chain.headers[10].block_hash()).await;
        asked.insert(nodes.iter().position(|n| !n.filters_wanted().is_empty()));
    }
    assert_eq!(asked.len(), 3);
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
    assert_eq!(asked.remove(0), (0, Some(BATCH - 1)));
    // The rest of that batch, then the others
    let rest = asked.remove(0);
    assert!(rest.0 <= first_missing, "a filter was skipped");
    assert_eq!(rest.1, Some(BATCH - 1));
    assert_eq!(asked, batches(BATCH, 500));
    result.warnings
}

#[tokio::test]
async fn a_peer_that_hangs_up_is_replaced() {
    let behavior = Behavior {
        hang_up_after: Some(50),
        ..Default::default()
    };
    replaced(behavior, 50).await;
}

#[tokio::test]
async fn a_peer_that_goes_silent_is_replaced() {
    let behavior = Behavior {
        silent_after: Some(50),
        ..Default::default()
    };
    replaced(behavior, 50).await;
}

#[tokio::test]
async fn a_peer_that_sends_a_wrong_filter_is_replaced() {
    let behavior = Behavior {
        wrong_filter: Some(50),
        ..Default::default()
    };
    let warnings = replaced(behavior, 50).await;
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
    // The one that has left doesn't count, so another one has to agree in the end
    let spare = FakeNode::start(&chain, Behavior::default());
    let nodes = [&agrees, &agrees_late, &agrees_and_leaves, &lags, &spare];
    let mut client = start(builder(&nodes, 2), &chain);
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
    assert_eq!(sent(&stay), everything(500));
    assert!(stay.iter().all(|node| node.was_asked_for_filter_headers()));
}

// The client is slow to take the filters. When it goes on, two of the peers that agreed are gone.
#[tokio::test]
async fn after_a_pause_a_peer_that_agreed_is_asked() {
    let mut chain = FakeChain::new(600);
    chain.filters.iter_mut().for_each(|f| f.resize(100_000, 0));
    let agree = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let lag = [(); 2].map(|_| FakeNode::start(&behind(&chain), Behavior::default()));
    let nodes: Vec<_> = agree.iter().chain(&lag).collect();
    let mut client = start(builder(&nodes, 2).maximum_event_queue_size(0usize), &chain);
    // Its events are left waiting until no more fit
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(sent(&agree), everything(299));
    let [stays, leave @ ..] = &agree;
    let before = stays.filters_wanted().len();
    leave.iter().for_each(FakeNode::hang_up);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(lag.iter().all(|node| node.seen() == [Seen::Connection]));
    let result = synced(&mut client, chain.headers[600].block_hash()).await;
    assert_eq!(result.filters, everything(600));
    assert!(lag.iter().all(|node| node.filters_wanted().is_empty()));
    assert_eq!(stays.filters_wanted()[before..], batches(300, 600));
}

// Starts with the headers and filter headers up to `height` of `before`.
fn start_again(nodes: &[&FakeNode], spare: u8, before: &FakeChain, height: u32) -> Client {
    let known = before
        .filter_headers()
        .into_iter()
        .take(height as usize + 1);
    let (node, client) = builder(nodes, spare)
        .chain_state(ChainState::Snapshot(before.snapshot(height)))
        .known_filter_headers(0, known)
        .build();
    tokio::spawn(node.run());
    client
}

fn mismatches(warnings: &[Warning]) -> Vec<u32> {
    let heights = warnings.iter().filter_map(|warning| match warning {
        Warning::PeerMisbehaved(Misbehavior::KnownFilterHeaderMismatch { height }) => Some(*height),
        _ => None,
    });
    heights.collect()
}

#[tokio::test]
async fn known_filters_are_not_requested_again() {
    let mut chain = FakeChain::new(300);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut client = start_again(&nodes.each_ref(), 0, &chain, 300);
    let result = synced(&mut client, chain.headers[300].block_hash()).await;
    assert_eq!(result.filters, []);
    for node in &nodes {
        assert_eq!(node.filters_wanted(), []);
        // The last 100 are compared with each peer
        let (start, stop) = (201, Some(300));
        assert!(node
            .seen()
            .contains(&Seen::FilterHeadersWanted { start, stop }));
    }

    // A day later
    let before = chain.clone();
    chain.mine(144, 0);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut client = start_again(&nodes.each_ref(), 0, &before, 300);
    let result = synced(&mut client, chain.headers[444].block_hash()).await;
    assert_eq!(result.filters, (301..=444).collect::<Vec<_>>());
    assert_eq!(sent(&nodes), result.filters);
    let new_headers = Seen::FilterHeadersWanted {
        start: 201,
        stop: Some(444),
    };
    assert!(nodes.iter().all(|node| node.seen().contains(&new_headers)));
}

#[tokio::test]
async fn a_peer_with_another_past_is_dropped() {
    let before = FakeChain::new(300);
    let mut chain = before.clone();
    chain.mine(10, 0);
    // One of them differs where headers are compared, the other one long before
    let mut lies = [chain.clone(), chain.clone()];
    lies[0].filters[250].push(1);
    lies[1].filters[50].push(1);
    let liars = lies
        .each_ref()
        .map(|lie| FakeNode::start(lie, Behavior::default()));
    let honest = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let nodes: Vec<_> = liars.iter().chain(&honest).collect();
    let mut client = start_again(&nodes, 2, &before, 300);
    let result = synced(&mut client, chain.headers[310].block_hash()).await;
    assert_eq!(result.filters, (301..=310).collect::<Vec<_>>());
    let mut heights = mismatches(&result.warnings);
    heights.sort_unstable();
    assert_eq!(heights, [201, 250]);
    assert!(liars.iter().all(|node| node.filters_wanted().is_empty()));
}

#[tokio::test]
async fn nothing_is_synced_if_all_peers_have_another_past() {
    let before = FakeChain::new(300);
    let mut chain = before.clone();
    chain.mine(10, 0);
    chain.filters[299].push(1);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut client = start_again(&nodes.each_ref(), 0, &before, 300);
    // Until the node ends, as there is no other peer
    while let Some(event) = client.event_rx.recv().await {
        assert!(matches!(event, Event::ChainUpdate(_)), "{event:?}");
    }
    let mut warnings = Vec::new();
    while let Some(warning) = client.warn_rx.recv().await {
        warnings.push(warning);
    }
    // It may end before the last one has answered
    let heights = mismatches(&warnings);
    assert!(!heights.is_empty() && heights.iter().all(|height| *height == 299));
    assert!(nodes.iter().all(|node| node.filters_wanted().is_empty()));
}

#[tokio::test]
async fn known_filter_headers_of_reorganized_blocks_are_ignored() {
    let before = FakeChain::new(300);
    let mut chain = before.clone();
    chain.reorganize(297, 1);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut client = start_again(&nodes.each_ref(), 0, &before, 300);
    let result = synced(&mut client, chain.headers[301].block_hash()).await;
    assert_eq!(result.filters, [298, 299, 300, 301]);
    assert_eq!(mismatches(&result.warnings), []);
}

// Without their blocks nothing is known about these.
#[tokio::test]
async fn known_filter_headers_outside_the_chain_are_ignored() {
    let chain = FakeChain::new(320);
    let headers = chain.filter_headers();
    // From below the first block to above the last one, and only a few
    for (first, first_compared) in [(150, 210), (290, 290)] {
        let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
        let snapshot = chain.snapshot(309).headers()[200..].to_vec();
        let (node, mut client) = builder(&nodes.each_ref(), 0)
            .chain_state(ChainState::Snapshot(Snapshot::new(snapshot).unwrap()))
            .known_filter_headers(first, headers[first as usize..].iter().copied())
            .build();
        tokio::spawn(node.run());
        let result = synced(&mut client, chain.headers[320].block_hash()).await;
        assert_eq!(result.filters, (310..=320).collect::<Vec<_>>());
        let wanted = Seen::FilterHeadersWanted {
            start: first_compared,
            stop: Some(320),
        };
        assert!(nodes.iter().all(|node| node.seen().contains(&wanted)));
    }
}

#[tokio::test]
async fn a_rescan_compares_known_filter_headers() {
    let chain = FakeChain::new(300);
    let mut lie = chain.clone();
    lie.filters[250].push(1);
    // More filters than are known are read again, then none
    for rescan_from in [220, 300] {
        let nodes = [&chain, &chain, &lie, &chain].map(|c| FakeNode::start(c, Behavior::default()));
        let tip = chain.headers[300].block_hash();
        let (node, mut client) = builder(&nodes.each_ref(), 1)
            .chain_state(ChainState::Snapshot(chain.snapshot(300)))
            .known_filter_headers(0, chain.filter_headers())
            .headers_only_sync()
            .build();
        tokio::spawn(node.run());
        synced(&mut client, tip).await;
        while client.requester.peer_info().await.unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        client.requester.rescan_from(rescan_from).unwrap();
        let result = synced(&mut client, tip).await;
        assert_eq!(result.filters, (rescan_from + 1..=300).collect::<Vec<_>>());
        assert_eq!(mismatches(&result.warnings), [250]);
    }
}

// Known filter headers are compared before the first filter, also if that is the one of a new block.
#[tokio::test]
async fn a_new_block_compares_known_filter_headers() {
    let before = FakeChain::new(300);
    let mut lie = before.clone();
    lie.filters[250].push(1);
    let nodes = [&before, &lie, &before, &before].map(|c| FakeNode::start(c, Behavior::default()));
    let (node, mut client) = builder(&nodes.each_ref(), 1)
        .chain_state(ChainState::Snapshot(before.snapshot(300)))
        .known_filter_headers(0, before.filter_headers())
        .headers_only_sync()
        .build();
    tokio::spawn(node.run());
    synced(&mut client, before.headers[300].block_hash()).await;
    while client.requester.peer_info().await.unwrap().len() < 3 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (mut chain, mut lie) = (before.clone(), lie);
    chain.mine(1, 0);
    lie.headers.push(chain.headers[301]);
    lie.filters.push(chain.filters[301].clone());
    nodes[1].announce(&lie);
    for node in [&nodes[0], &nodes[2], &nodes[3]] {
        node.announce(&chain);
    }
    let result = synced(&mut client, chain.headers[301].block_hash()).await;
    assert_eq!(result.filters, [301]);
    assert_eq!(mismatches(&result.warnings), [250]);
}

// Blocks that came since are read as well, whether a new one arrives first or the client starts above the
// known ones.
#[tokio::test]
async fn known_filter_headers_with_new_blocks_above() {
    for (known, blocks, rescan_from) in [
        (400, 144, None),
        (400, 144, Some(540)),
        (400, 144, Some(400)),
        (250, 288, None),
        (163, 1_100, Some(162)),
    ] {
        let mut chain = FakeChain::new(known);
        let before = chain.clone();
        chain.mine(blocks, 0);
        let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
        let (node, mut client) = builder(&nodes.each_ref(), 0)
            .chain_state(ChainState::Snapshot(before.snapshot(known)))
            .known_filter_headers(0, before.filter_headers())
            .headers_only_sync()
            .build();
        tokio::spawn(node.run());
        let mut tip = known + blocks;
        synced(&mut client, chain.headers[tip as usize].block_hash()).await;
        while client.requester.peer_info().await.unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let first = match rescan_from {
            Some(height) => {
                client.requester.rescan_from(height).unwrap();
                height + 1
            }
            None => {
                chain.mine(1, 0);
                nodes.iter().for_each(|node| node.announce(&chain));
                tip += 1;
                tip
            }
        };
        let result = synced(&mut client, chain.headers[tip as usize].block_hash()).await;
        assert_eq!(result.filters, (first..=tip).collect::<Vec<_>>());
        assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
    }
}

// Only one of them has the new block while the first batch is under way.
#[tokio::test]
async fn a_block_that_is_not_agreed_on_has_to_wait() {
    let mut chain = FakeChain::new(1_200);
    let behavior = Behavior {
        filter_delay: Duration::from_millis(1),
        ..Default::default()
    };
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, behavior.clone()));
    let mut client = start(builder(&nodes.each_ref(), 0), &chain);
    let sent = || {
        nodes
            .iter()
            .map(|node| node.filters_sent().len())
            .sum::<usize>()
    };
    asked(&nodes).await;
    chain.mine(1, 0);
    nodes[0].announce(&chain);
    // The second batch comes nonetheless
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(sent(), 1_201);
    nodes[1].announce(&chain);
    nodes[2].announce(&chain);
    let result = synced(&mut client, chain.headers[1_201].block_hash()).await;
    assert_eq!(result.filters, everything(1_201));
    assert_eq!(sent(), 1_202);
    assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
}

fn misbehaved(warnings: &[Warning]) -> Vec<&Warning> {
    let misbehaved = |warning: &&Warning| matches!(warning, Warning::PeerMisbehaved(_));
    warnings.iter().filter(misbehaved).collect()
}

#[derive(Debug, Clone, Copy)]
enum Then {
    Rescan,
    RescanNearTip,
    RescanBelowTheKnown,
    NewBlock,
    NewBlockAndRescan,
}

// Opened again `behind` blocks later, with peers that answer at different speeds. Returns what went wrong.
async fn opened_again(
    all_blocks: Arc<FakeChain>,
    known: u32,
    behind: u32,
    then: Then,
    delays: [u64; 3],
) -> Option<String> {
    let slow = delays.iter().any(|delay| *delay >= 1_000);
    let case = format!("{known} known, {behind} behind, {then:?}, {delays:?}");
    let before = all_blocks.up_to(known);
    let mut chain = all_blocks.up_to(known + behind);
    let nodes = delays.map(|delay| {
        let delay = Duration::from_millis(delay);
        let behavior = Behavior {
            version_delay: if slow { Duration::ZERO } else { delay },
            filter_headers_delay: delay,
            ..Default::default()
        };
        FakeNode::start(&chain, behavior)
    });
    let first = known.saturating_sub(100);
    let headers = before.filter_headers()[first as usize..].to_vec();
    let (node, mut client) = builder(&nodes.each_ref(), 0)
        .chain_state(ChainState::Snapshot(before.snapshot(known)))
        .known_filter_headers(first, headers)
        .headers_only_sync()
        // Twice to three times what the slowest answer takes
        .response_timeout(Duration::from_secs(if delays.contains(&8_000) {
            20
        } else {
            5
        }))
        .build();
    tokio::spawn(node.run());
    synced(
        &mut client,
        chain.headers[chain.height() as usize].block_hash(),
    )
    .await;
    let mut from = known;
    let announce = |chain: &mut FakeChain| {
        chain.mine(1, 0);
        nodes.iter().for_each(|node| node.announce(chain));
    };
    loop {
        match client.requester.peer_info().await {
            Ok(peers) if peers.len() >= 3 => break,
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(_) => return Some(format!("{case}: the node ended at once")),
        }
    }
    match then {
        // At once, so that some are asked twice
        Then::Rescan => (),
        _ => tokio::time::sleep(Duration::from_secs(1)).await,
    }
    match then {
        Then::Rescan => client.requester.rescan_from(from).unwrap(),
        Then::RescanNearTip => {
            from = (known + behind).saturating_sub(4).max(known);
            client.requester.rescan_from(from).unwrap();
        }
        Then::RescanBelowTheKnown => {
            from = known.saturating_sub(250);
            client.requester.rescan_from(from).unwrap();
        }
        Then::NewBlock => {
            from = known + behind;
            announce(&mut chain);
        }
        Then::NewBlockAndRescan => {
            announce(&mut chain);
            client.requester.rescan_from(known).unwrap();
        }
    }
    let mut filters = Vec::new();
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(40), client.event_rx.recv()).await {
            Err(_) => break "nothing came",
            Ok(None) => break "the node ended",
            Ok(Some(Event::IndexedFilter(filter))) => filters.push(filter.height()),
            Ok(Some(Event::FiltersSynced(update))) if update.tip().height() == chain.height() => {
                break "synced"
            }
            _ => (),
        }
    };
    let mut warnings = Vec::new();
    while let Ok(warning) = client.warn_rx.try_recv() {
        warnings.push(warning);
    }
    nodes.iter().for_each(FakeNode::stop);
    let complete = filters == (from + 1..=chain.height()).collect::<Vec<_>>();
    // The rescan is ignored if the block headers of the new block are not there yet
    let complete = complete || matches!(then, Then::NewBlockAndRescan);
    let misbehaved = misbehaved(&warnings);
    let too_early = nodes.iter().any(FakeNode::asked_too_early);
    let good = end == "synced" && complete && misbehaved.is_empty() && !too_early;
    (!good).then(|| {
        format!(
            "{case}: {end}, {} filters, {misbehaved:?}, {too_early}",
            filters.len()
        )
    })
}

async fn opened_again_in_each_case(
    known: &[u32],
    behind: &[u32],
    delays: &[[u64; 3]],
    cases_at_once: usize,
) {
    let all_blocks = Arc::new(FakeChain::new(10_050));
    let at_once = Arc::new(Semaphore::new(cases_at_once));
    let mut cases = tokio::task::JoinSet::new();
    for &known in known {
        for &behind in behind {
            for then in [
                Then::Rescan,
                Then::RescanNearTip,
                Then::RescanBelowTheKnown,
                Then::NewBlock,
                Then::NewBlockAndRescan,
            ] {
                for &delays in delays {
                    let (at_once, all_blocks) = (at_once.clone(), all_blocks.clone());
                    cases.spawn(async move {
                        let _one_of_them = at_once.acquire().await;
                        opened_again(all_blocks, known, behind, then, delays).await
                    });
                }
            }
        }
    }
    let mut wrong = Vec::new();
    while let Some(case) = cases.join_next().await {
        wrong.extend(case.unwrap());
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn opened_again_after_any_time() {
    let behind = [
        0, 1, 37, 100, 101, 144, 432, 1_008, 1_898, 1_899, 1_900, 2_000, 2_500, 4_320, 6_100,
    ];
    let known = [100, 163, 400, 1_777, 2_016, 3_950];
    opened_again_in_each_case(&known, &behind, &[[0, 0, 0], [0, 20, 300]], 40).await;
}

// As over a slow connection: one, two or all peers take seconds for an answer with filter headers.
#[tokio::test(flavor = "multi_thread")]
async fn opened_again_with_slow_peers() {
    let delays = [
        [2_500, 0, 0],
        [0, 100, 2_500],
        [0, 2_500, 2_500],
        [2_500, 2_500, 2_500],
        [0, 1_000, 8_000],
        [8_000, 8_000, 8_000],
    ];
    let behind = [0, 144, 1_898, 2_500, 4_320];
    opened_again_in_each_case(&[300, 2_016], &behind, &delays, 60).await;
}

fn slow() -> Behavior {
    Behavior {
        filter_delay: Duration::from_millis(5),
        ..Default::default()
    }
}

// The index of the node that was asked, once it has sent some filters
async fn asked(nodes: &[FakeNode]) -> usize {
    for _ in 0..1_000 {
        if let Some(asked) = nodes.iter().position(|n| n.filters_sent().len() > 20) {
            return asked;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nobody sends filters");
}

fn sent(nodes: &[FakeNode]) -> Vec<u32> {
    let mut sent: Vec<_> = nodes.iter().flat_map(|n| n.filters_sent()).collect();
    sent.sort_unstable();
    sent
}

#[tokio::test]
async fn a_new_peer_doesnt_ask_for_filters_that_are_on_their_way() {
    let chain = FakeChain::new(300);
    let nodes = [(); 4].map(|_| FakeNode::start(&chain, slow()));
    let mut client = start(builder(&nodes.each_ref(), 1), &chain);
    let asked = asked(&nodes).await;
    nodes[(asked + 1) % 3].hang_up();
    let result = synced(&mut client, chain.headers[300].block_hash()).await;
    assert_eq!(result.filters, everything(300));
    assert_eq!(nodes[3].seen()[0], Seen::Connection);
    assert_eq!(sent(&nodes), everything(300));
}

#[tokio::test]
async fn empty_headers_dont_ask_for_filters() {
    for messages in [10, 20_000] {
        // One batch
        let chain = FakeChain::new(90);
        let nodes = [(); 4].map(|_| FakeNode::start(&chain, slow()));
        let mut client = start(builder(&nodes.each_ref(), 1), &chain);
        let asked = asked(&nodes).await;
        nodes[(asked + 1) % 3].send_empty_headers(messages);
        let result = synced(&mut client, chain.headers[90].block_hash()).await;
        assert_eq!(result.filters, everything(90));
        assert_eq!(sent(&nodes), everything(90));
        assert_eq!(nodes[asked].filters_sent(), everything(90));
    }
}

// The others that agreed are still there, so nobody has to wait for the new peers.
#[tokio::test]
async fn another_peer_that_agreed_goes_on_at_once() {
    let chain = FakeChain::new(300);
    let agree = [(); 3].map(|_| FakeNode::start(&chain, slow()));
    let mute = [(); 2].map(|_| {
        let behavior = Behavior {
            version_delay: Duration::from_secs(60),
            ..Default::default()
        };
        FakeNode::start(&chain, behavior)
    });
    let nodes: Vec<_> = agree.iter().chain(&mute).collect();
    let mut client = start(builder(&nodes, 2), &chain);
    let asked = asked(&agree).await;
    agree[asked].hang_up();
    let hung_up = Instant::now();
    let result = synced(&mut client, chain.headers[300].block_hash()).await;
    assert_eq!(result.filters, everything(300));
    // 1.5 seconds of filters
    assert!(
        hung_up.elapsed() < Duration::from_secs(4),
        "{:?}",
        hung_up.elapsed()
    );
}

/// Whether these nodes, of which three are connected at a time, make the client take a filter that is not the one
/// of `chain`.
async fn is_fooled(nodes: &[&FakeNode], chain: &FakeChain) -> bool {
    let mut client = start(builder(nodes, nodes.len() as u8 - 3), chain);
    let mut filters = Vec::new();
    while filters.len() <= 300 {
        let event = tokio::time::timeout(Duration::from_secs(60), client.event_rx.recv());
        if let Event::IndexedFilter(filter) = event.await.unwrap().expect("the node ended") {
            filters.push(filter.into_contents());
        }
    }
    filters != chain.filters
}

// Three liars, of which never more than two are connected at once, beside an honest peer that has told the truth.
#[tokio::test]
async fn unasked_filter_headers_dont_count() {
    let chain = FakeChain::new(300);
    let mut lie = chain.clone();
    lie.filters[250] = vec![0];
    let turns = |leaves_after| Behavior {
        truth_first: Some(Arc::new(chain.clone())),
        leaves_after,
        ..slow()
    };
    let unasked = Behavior {
        votes_unasked: true,
        ..slow()
    };
    let leaves = Duration::from_millis(100);
    let first = [turns(Some(leaves)), turns(None)].map(|b| FakeNode::start(&lie, b));
    let last = FakeNode::start(&lie, unasked);
    let honest = [(); 5].map(|_| FakeNode::start(&chain, slow()));
    let [a, b] = &first;
    let nodes = [a, b, &honest[0], &last].into_iter();
    let nodes: Vec<_> = nodes.chain(&honest[1..]).collect();
    assert!(!is_fooled(&nodes, &chain).await);
}

// The same, but one of them agrees and leaves, while the honest peer is slow to answer.
#[tokio::test]
async fn peers_that_have_left_dont_agree() {
    let chain = FakeChain::new(300);
    let mut lie = chain.clone();
    lie.filters[250] = vec![0];
    let leaves = Behavior {
        hang_up_after_filter_headers: true,
        ..Default::default()
    };
    let late = Behavior {
        filter_headers_delay: Duration::from_secs(3),
        ..Default::default()
    };
    let liars = [leaves, Behavior::default(), Behavior::default()];
    let liars = liars.map(|behavior| FakeNode::start(&lie, behavior));
    let late = FakeNode::start(&chain, late);
    let honest = [(); 4].map(|_| FakeNode::start(&chain, Behavior::default()));
    let [a, b, c] = &liars;
    let nodes: Vec<_> = [a, b, &late, c].into_iter().chain(&honest).collect();
    assert!(!is_fooled(&nodes, &chain).await);
}

// The first peer is on a branch that has lost. It can't agree with the others, so another one takes its place.
#[tokio::test]
async fn a_first_peer_on_a_weaker_branch_is_replaced() {
    for (weaker, stronger) in [(1, 2), (1, 3), (2, 3)] {
        let mut lost = FakeChain::new(50);
        let mut chain = lost.clone();
        lost.mine(weaker, 1);
        chain.mine(stronger, 2);
        let first = FakeNode::start(&lost, Behavior::default());
        let others = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
        let [a, b, c] = &others;
        let mut client = start(builder(&[&first, a, b, c], 1), &chain);
        let started = Instant::now();
        let tip = chain.headers.last().unwrap().block_hash();
        let result = synced(&mut client, tip).await;
        assert_eq!(result.filters, everything(50 + stronger));
        assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
        let seconds = started.elapsed().as_secs();
        assert!((9..20).contains(&seconds), "{seconds} seconds");
    }
}

// A block that a peer can't or won't send, as these don't. Everything else goes on, also with a single peer.
#[tokio::test]
async fn a_block_that_never_comes_doesnt_stop_the_filters() {
    for (count, spare) in [(12, 9), (8, 7)] {
        let chain = FakeChain::new(1_000);
        let nodes: Vec<_> = (0..count)
            .map(|_| FakeNode::start(&chain, slow()))
            .collect();
        let builder = builder(&nodes.iter().collect::<Vec<_>>(), spare);
        let builder = builder.response_timeout(Duration::from_secs(3));
        let mut client = start(builder, &chain);
        asked(&nodes).await;
        let block = client
            .requester
            .request_block(chain.headers[10].block_hash());
        let result = synced(&mut client, chain.headers[1_000].block_hash()).await;
        assert_eq!(result.filters, everything(1_000));
        drop(block);
    }
}

async fn reorg_during_a_batch(blocks_before: usize) {
    let mut chain = FakeChain::new(300);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, slow()));
    let mut client = start(builder(&nodes.each_ref(), 0), &chain);
    while sent(&nodes).len() < blocks_before {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    chain.reorganize(290, 1);
    nodes.iter().for_each(|node| node.announce(&chain));
    let result = synced(&mut client, chain.headers[301].block_hash()).await;
    assert_eq!(result.filters, everything(301));
    assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
}

// The last blocks are replaced while filters are on their way, at sixty different points. The batch goes on, and
// whoever hasn't agreed on the new blocks yet is asked as soon as it is free.
#[tokio::test]
async fn a_reorg_during_a_batch() {
    let mut rounds = tokio::task::JoinSet::new();
    for round in 0..60 {
        rounds.spawn(reorg_during_a_batch(20 + round * 4));
    }
    while let Some(round) = rounds.join_next().await {
        round.unwrap();
    }
}

// The filters still on their way fit no agreed filter header at that moment. They are passed over, and the peer
// that sends them stays.
#[tokio::test]
async fn a_rescan_during_a_batch() {
    let chain = FakeChain::new(300);
    let nodes = [(); 4].map(|_| FakeNode::start(&chain, slow()));
    let mut client = start(builder(&nodes.each_ref(), 1), &chain);
    asked(&nodes).await;
    client.requester.rescan_from(100).unwrap();
    let result = synced(&mut client, chain.headers[300].block_hash()).await;
    let again = result.filters.iter().rposition(|height| *height == 101);
    let again = &result.filters[again.unwrap()..];
    assert_eq!(again, (101..=300).collect::<Vec<_>>());
    assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
}

// Nothing of the batch that is under way is needed anymore, and its last filter doesn't count.
#[tokio::test]
async fn a_rescan_from_above_the_batch() {
    let chain = FakeChain::new(2_500);
    let behavior = Behavior {
        filter_delay: Duration::from_millis(1),
        ..Default::default()
    };
    let nodes = [(); 6].map(|_| FakeNode::start(&chain, behavior.clone()));
    let mut client = start(builder(&nodes.each_ref(), 3), &chain);
    asked(&nodes).await;
    client.requester.rescan_from(1_200).unwrap();
    let mut filters = synced(&mut client, chain.headers[2_500].block_hash())
        .await
        .filters;
    filters.retain(|height| *height > 1_000);
    assert_eq!(filters, (1_201..=2_500).collect::<Vec<_>>());
}

// A peer keeps back the filter of block 49 until this and the blocks before are replaced. It answers last when
// the peers agree on the new ones, and sends the filter at once: the one that was next in the batch before.
async fn unasked_filter_after_a_reorg() -> Option<Vec<u32>> {
    let mut chain = FakeChain::new(50);
    let honest = [(); 2].map(|_| FakeNode::start(&chain, Behavior::default()));
    let hostile = FakeNode::start(
        &chain,
        Behavior {
            silent_after: Some(49),
            unasked_filter: Some(49),
            filter_headers_delay: Duration::from_millis(200),
            ..Default::default()
        },
    );
    let spare = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut nodes: Vec<_> = honest.iter().chain([&hostile]).collect();
    nodes.extend(&spare);
    let mut client = start(builder(&nodes, 3), &chain);
    tokio::time::sleep(Duration::from_secs(1)).await;
    if hostile.filters_sent().len() != 49 {
        // Another one was asked
        return None;
    }
    chain.reorganize(45, 1);
    nodes.iter().for_each(|node| node.announce(&chain));
    let result = synced(&mut client, chain.headers[51].block_hash()).await;
    Some(result.filters[49..].to_vec())
}

#[tokio::test]
async fn filters_stay_in_order_after_a_reorg() {
    let mut rounds = tokio::task::JoinSet::new();
    for _ in 0..40 {
        rounds.spawn(unasked_filter_after_a_reorg());
    }
    let mut tried = 0;
    while let Some(filters) = rounds.join_next().await {
        if let Some(filters) = filters.unwrap() {
            assert_eq!(filters, (46..=51).collect::<Vec<_>>());
            tried += 1;
        }
    }
    assert!(tried > 0, "the hostile peer was never asked");
}

const LAGS: Warning = Warning::ConnectionFailed(ConnectionFailure::Lagging);

fn connections(node: &FakeNode) -> usize {
    let connection = |seen: &&Seen| **seen == Seen::Connection;
    node.seen().iter().filter(connection).count()
}

#[tokio::test]
async fn a_peer_that_announces_nothing_is_asked() {
    let mut chain = FakeChain::new(50);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut client = start(builder(&nodes.each_ref(), 0), &chain);
    synced(&mut client, chain.headers[50].block_hash()).await;
    chain.mine(1, 0);
    nodes[1].take_on(&chain);
    nodes[2].take_on(&chain);
    nodes[0].announce(&chain);
    let announced = Instant::now();
    let result = synced(&mut client, chain.headers[51].block_hash()).await;
    assert_eq!(result.filters, [51]);
    assert!(announced.elapsed() < Duration::from_secs(5));
    assert!(!nodes.iter().any(FakeNode::asked_too_early));
}

// It never sends the header of the block, but an `inv` shows as well that it has it.
#[tokio::test]
async fn an_inv_shows_a_block() {
    let mut chain = FakeChain::new(50);
    let only_inv = Behavior {
        no_headers: true,
        ..Default::default()
    };
    let nodes = [Behavior::default(), Behavior::default(), only_inv]
        .map(|behavior| FakeNode::start(&chain, behavior));
    let mut client = start(builder(&nodes.each_ref(), 0).headers_only_sync(), &chain);
    synced(&mut client, chain.headers[50].block_hash()).await;
    while client.requester.peer_info().await.unwrap().len() < 3 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    chain.mine(1, 0);
    nodes[0].announce(&chain);
    nodes[1].announce(&chain);
    tokio::time::sleep(Duration::from_secs(1)).await;
    nodes[2].announce_by_inv(&chain);
    let announced = Instant::now();
    let result = synced(&mut client, chain.headers[51].block_hash()).await;
    assert_eq!(result.filters, [51]);
    assert!(announced.elapsed() < Duration::from_secs(5));
}

// One peer never has the new block, and the one that was asked for filters leaves. What was agreed on is read
// nonetheless, and nobody is asked about a block it hasn't shown.
#[tokio::test]
async fn agreed_blocks_are_read_while_a_peer_lags() {
    let mut chain = FakeChain::new(1_500);
    let behavior = Behavior {
        filter_delay: Duration::from_millis(1),
        ..Default::default()
    };
    let nodes = [(); 6].map(|_| FakeNode::start(&chain, behavior.clone()));
    let mut client = start(builder(&nodes.each_ref(), 3), &chain);
    let asked = asked(&nodes).await;
    chain.mine(1, 0);
    nodes[(asked + 1) % 3].announce(&chain);
    nodes[3..].iter().for_each(|node| node.take_on(&chain));
    tokio::time::sleep(Duration::from_millis(100)).await;
    nodes[asked].hang_up();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut read = sent(&nodes);
    read.dedup();
    assert_eq!(read, everything(1_500));
    let result = synced(&mut client, chain.headers[1_501].block_hash()).await;
    assert_eq!(result.filters, everything(1_501));
    assert_eq!(result.warnings.iter().filter(|w| **w == LAGS).count(), 1);
    assert!(!nodes.iter().any(FakeNode::asked_too_early));
}

// The filters wait until all filter headers are agreed on, also if there is more than one batch of these.
#[tokio::test]
async fn filters_wait_for_all_filter_headers() {
    let chain = FakeChain::new(4_500);
    let behavior = Behavior {
        filter_headers_delay: Duration::from_millis(200),
        ..Default::default()
    };
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, behavior.clone()));
    let mut client = start(builder(&nodes.each_ref(), 0), &chain);
    let result = synced(&mut client, chain.headers[4_500].block_hash()).await;
    assert_eq!(result.filters, everything(4_500));
    for node in &nodes {
        let filters = |seen: &Seen| matches!(seen, Seen::FiltersWanted { .. });
        let headers = |seen: &Seen| matches!(seen, Seen::FilterHeadersWanted { .. });
        let seen = node.seen();
        if let Some(first) = seen.iter().position(filters) {
            assert!(seen[first..].iter().all(|seen| !headers(seen)));
        }
    }
}

// Two blocks of the same height. A peer on the other branch can't agree on ours, so another one takes its place.
#[tokio::test]
async fn a_peer_on_another_branch_is_replaced() {
    let common = FakeChain::new(50);
    let (mut one, mut other) = (common.clone(), common);
    one.mine(1, 1);
    other.mine(1, 2);
    let nodes = [&one, &one, &other, &one].map(|c| FakeNode::start(c, Behavior::default()));
    let mut client = start(builder(&nodes.each_ref(), 1), &one);
    let started = Instant::now();
    let result = synced(&mut client, one.headers[51].block_hash()).await;
    assert_eq!(result.filters, everything(51));
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(result.warnings.iter().filter(|w| **w == LAGS).count(), 1);
    assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
    assert!(!nodes.iter().any(FakeNode::asked_too_early));
}

// The client heard of the losing branch first, from one peer. The honest ones are on the other branch, so are
// those that take their place: one every 30 seconds until the next block decides.
#[tokio::test]
async fn on_the_losing_branch() {
    let common = FakeChain::new(50);
    let (mut losing, mut winning) = (common.clone(), common);
    losing.mine(1, 1);
    winning.mine(1, 2);
    let one = FakeNode::start(&losing, Behavior::default());
    let others = [(); 7].map(|_| FakeNode::start(&winning, Behavior::default()));
    let nodes: Vec<_> = [&one].into_iter().chain(&others).collect();
    let mut client = start(builder(&nodes, 5), &losing);
    tokio::time::sleep(Duration::from_secs(65)).await;
    let used = others.iter().filter(|node| connections(node) > 0).count();
    assert_eq!(used, 4, "two connected, and two replaced");
    winning.mine(1, 2);
    nodes.iter().for_each(|node| node.announce(&winning));
    let result = synced(&mut client, winning.headers[52].block_hash()).await;
    assert_eq!(result.filters, everything(52));
    assert_eq!(result.warnings.iter().filter(|w| **w == LAGS).count(), 2);
    assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
}

// A peer answers in order, so the one that sends the filters says nothing about a new block before it is done.
#[tokio::test]
async fn a_new_block_doesnt_cost_the_peer_that_sends_the_filters() {
    for announces_early in [true, false] {
        let mut chain = FakeChain::new(990);
        let behavior = Behavior {
            filter_delay: Duration::from_millis(8),
            ..Default::default()
        };
        let nodes = [(); 6].map(|_| FakeNode::start(&chain, behavior.clone()));
        let builder = builder(&nodes.each_ref(), 3).response_timeout(Duration::from_secs(3));
        let mut client = start(builder, &chain);
        let asked = asked(&nodes).await;
        chain.mine(1, 0);
        for (n, node) in nodes.iter().enumerate() {
            if n != asked || announces_early {
                node.announce(&chain);
            } else {
                node.take_on(&chain);
            }
        }
        let result = synced(&mut client, chain.headers[991].block_hash()).await;
        assert_eq!(result.filters, everything(991));
        assert_eq!(
            sent(&nodes),
            everything(991),
            "announces early: {announces_early}"
        );
        let connected = nodes.iter().filter(|node| connections(node) > 0).count();
        assert_eq!(connected, 3, "{:?}", result.warnings);
    }
}

// Longer than a lagging peer has, but within the time for an answer
#[tokio::test]
async fn a_slow_first_answer_is_no_lag() {
    let chain = FakeChain::new(50);
    let slow = Behavior {
        headers_delay: Duration::from_secs(12),
        ..Default::default()
    };
    let behaviors = [
        Behavior::default(),
        Behavior::default(),
        slow,
        Behavior::default(),
    ];
    let nodes = behaviors.map(|behavior| FakeNode::start(&chain, behavior));
    let builder = builder(&nodes.each_ref(), 1).response_timeout(Duration::from_secs(20));
    let mut client = start(builder, &chain);
    let result = synced(&mut client, chain.headers[50].block_hash()).await;
    assert_eq!(result.filters, everything(50));
    assert_eq!(nodes[3].seen(), []);
}

async fn nothing_newer(chain: FakeChain, snapshot: Snapshot) {
    let nodes = [(); 4].map(|_| FakeNode::start(&chain, Behavior::default()));
    let (node, mut client) = builder(&nodes.each_ref(), 1)
        .chain_state(ChainState::Snapshot(snapshot))
        .build();
    tokio::spawn(node.run());
    let tip = chain.headers.last().unwrap().block_hash();
    assert_eq!(synced(&mut client, tip).await.filters, [chain.height()]);
    // Longer than a lagging peer would have
    tokio::time::sleep(Duration::from_secs(32)).await;
    assert_eq!(nodes[3].seen(), []);
}

// There is nothing to ask from below the first block, and nobody can show the genesis block.
#[tokio::test]
async fn nothing_newer_than_the_first_block() {
    let chain = FakeChain::new(50);
    let last = Snapshot::new(chain.snapshot(50).headers()[50..].to_vec()).unwrap();
    tokio::join!(
        nothing_newer(chain.up_to(0), chain.snapshot(0)),
        nothing_newer(chain, last)
    );
}

#[tokio::test]
async fn a_peer_that_shows_a_block_but_no_filter_header_is_replaced() {
    let chain = FakeChain::new(50);
    let mute = Behavior {
        filter_headers_delay: Duration::from_secs(300),
        ..Default::default()
    };
    let behaviors = [
        mute,
        Behavior::default(),
        Behavior::default(),
        Behavior::default(),
    ];
    let nodes = behaviors.map(|behavior| FakeNode::start(&chain, behavior));
    let mut client = start(builder(&nodes.each_ref(), 1), &chain);
    let started = Instant::now();
    let result = synced(&mut client, chain.headers[50].block_hash()).await;
    assert_eq!(result.filters, everything(50));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_new_block_during_the_first_sync() {
    let mut chain = FakeChain::new(6_100);
    let nodes = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
    let mut client = start(builder(&nodes.each_ref(), 0), &chain);
    for blocks in 1..=5 {
        tokio::time::sleep(Duration::from_millis(blocks * 7)).await;
        chain.mine(1, 0);
        // Without the header, as Bitcoin Core does when the other side may lack the block before
        nodes[blocks as usize % 3].announce_by_inv(&chain);
        nodes.iter().for_each(|node| node.take_on(&chain));
    }
    let result = synced(&mut client, chain.headers[6_105].block_hash()).await;
    assert_eq!(result.filters, everything(6_105));
    assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
    assert!(!nodes.iter().any(FakeNode::asked_too_early));
}

// Its first answer already costs a peer the connection. What it has sent after that isn't looked at.
#[tokio::test]
async fn a_false_answer_counts_once() {
    let chain = FakeChain::new(300);
    let mut lie = chain.clone();
    lie.filters[250].push(1);
    for again in [2, 5, 999] {
        for _ in 0..5 {
            let repeats = Behavior {
                filter_headers_again: again,
                ..Default::default()
            };
            let liar = FakeNode::start(&lie, repeats);
            let honest = [(); 3].map(|_| FakeNode::start(&chain, Behavior::default()));
            let nodes: Vec<_> = [&liar].into_iter().chain(&honest).collect();
            let mut client = start_again(&nodes, 1, &chain, 300);
            let result = synced(&mut client, chain.headers[300].block_hash()).await;
            assert_eq!(
                mismatches(&result.warnings),
                [250],
                "sent {again} times more"
            );
        }
    }
}

// The third peer takes its time, and no other one can answer in its place.
#[tokio::test]
async fn an_agreeing_answer_counts_once() {
    let chain = FakeChain::new(300);
    for again in [2, 5, 999] {
        let repeats = Behavior {
            filter_headers_again: again,
            ..Default::default()
        };
        let late = Behavior {
            filter_headers_delay: Duration::from_secs(2),
            ..Default::default()
        };
        let nodes = [repeats, Behavior::default(), late].map(|b| FakeNode::start(&chain, b));
        let mut client = start(builder(&nodes.each_ref(), 0), &chain);
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(sent(&nodes), [], "sent {again} times more");
        let result = synced(&mut client, chain.headers[300].block_hash()).await;
        assert_eq!(result.filters, everything(300));
        assert_eq!(misbehaved(&result.warnings), [] as [&Warning; 0]);
    }
}

// Two peers with the same lie, and an honest one: all are dropped. Whatever the two have sent more often must
// not count towards the agreement of those that follow.
#[tokio::test]
async fn answers_of_dropped_peers_dont_count() {
    let chain = FakeChain::new(300);
    let mut lie = chain.clone();
    lie.filters[250].push(1);
    let repeats = Behavior {
        filter_headers_again: 20,
        ..Default::default()
    };
    for _ in 0..10 {
        let liars = [(); 3].map(|_| FakeNode::start(&lie, repeats.clone()));
        let honest = [(); 7].map(|_| FakeNode::start(&chain, Behavior::default()));
        let [a, b, c] = &liars;
        let nodes: Vec<_> = [a, b, &honest[0], c]
            .into_iter()
            .chain(&honest[1..])
            .collect();
        let mut client = start(builder(&nodes, 7), &chain);
        let mut contents = Vec::new();
        while contents.len() <= 300 {
            let event = tokio::time::timeout(Duration::from_secs(60), client.event_rx.recv());
            if let Event::IndexedFilter(filter) = event.await.unwrap().expect("the node ended") {
                contents.push(filter.into_contents());
            }
        }
        assert!(contents == chain.filters, "a false filter was taken");
    }
}
