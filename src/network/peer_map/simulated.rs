//! For the simulation in `node`, which stands in for the network.

use std::{cell::Cell, collections::BTreeMap};

use super::*;

pub(super) type Peers = BTreeMap<PeerId, ManagedPeer>;

// So that a simulation can be repeated
thread_local! {
    static SEED: Cell<u64> = const { Cell::new(0) };
}

pub(crate) fn seed_random(seed: u64) {
    SEED.set(seed);
}

pub(super) fn random() -> StdRng {
    SEED.set(SEED.get().wrapping_add(1 << 32));
    StdRng::seed_from_u64(SEED.get())
}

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

    // Where the connections put what has arrived
    pub(crate) fn simulated_messages(&self) -> Sender<PeerThreadMessage> {
        self.peer_thread_tx.clone()
    }
}
