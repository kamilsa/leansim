//! Announce and pull on one Waggle topic: the same policy as the request-response arm,
//! but every message is a frame on the long-lived subscription streams, so no stream
//! is opened and no protocol is negotiated per message.
//!
//! A link joins once both subscription streams of the topic are open: ours to the peer
//! (we receive on it) and the peer's to us (we write to it). A host that holds a proof
//! announces it to every joined peer, and to every peer that joins later. A host that
//! hears of a proof it lacks fetches it from one announcer at a time, in the order of
//! `Pulls`. A fetch with no proof back within `FETCH_TIMEOUT` (1 s, as on the
//! request-response arm) moves on to the next announcer without cancelling the
//! first: whichever copy arrives first completes the proof and later copies are
//! counted as duplicates. Proofs carry no signature check,
//! as on the request-response arm; only their length is checked.
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use bincode::Options;
use libp2p::{swarm::ConnectionId, PeerId};
use serde::Serialize;
use tokio::time::Instant;
use waggle::{
    behaviour::Event,
    handler::{ObjectPieces, PieceSender, TopicEvent},
};

use super::subnet_proof_run::codec;
use super::subnet_proofs::{ProofKey, Pulls};
use crate::network::swarm::peer_id_for;

/// How long a fetch waits for the proof before the next announcer is asked. The
/// request-response arm uses it as its request timeout, so both arms retry alike.
pub(crate) const FETCH_TIMEOUT: Duration = Duration::from_secs(1);
/// Messages queued to one peer: up to every announce of a round can wait behind a proof.
pub(crate) const SEND_QUEUE: usize = 1024;
/// Bytes beyond the proof in the largest message: key, kind and protobuf framing.
pub(crate) const MESSAGE_OVERHEAD: usize = 1024;

const ANNOUNCE: u8 = 0;
const FETCH: u8 = 1;
const PROOF: u8 = 2;

/// Counters for the traffic summary; a round's are the difference of two snapshots.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct Stats {
    pub announces_sent: u64,
    pub fetches_sent: u64,
    pub proofs_sent: u64,
    /// Fetches that waited `FETCH_TIMEOUT` and moved on to the next announcer.
    pub fetch_timeouts: u64,
    /// Proofs that arrived when this host already held them: the cost of the timeout.
    pub duplicate_proofs: u64,
    /// Announces from a peer whose link had not joined yet.
    pub announces_dropped: u64,
    /// Fetches for a proof this host does not hold; the requester times out.
    pub fetches_unanswered: u64,
    /// Fetches for a proof this host holds back as a withholder; the requester times out.
    pub fetches_withheld: u64,
    /// Messages refused because the peer's send queue was full.
    pub queue_full: u64,
    /// Proofs nobody here asked that peer for, or of the wrong length.
    pub proofs_rejected: u64,
}

struct Link {
    id: ConnectionId,
    receiving: bool,
    sender: Option<PieceSender>,
}

struct Fetch {
    provider: u32,
    peer: PeerId,
    deadline: Instant,
}

pub(crate) struct ProofWagglePull {
    node_id: u32,
    bytes: usize,
    topic: Vec<u8>,
    roster: BTreeSet<ProofKey>,
    links: BTreeMap<PeerId, Link>,
    /// Only links with both subscription streams open take part.
    senders: BTreeMap<PeerId, PieceSender>,
    pulls: Pulls,
    whole: BTreeMap<ProofKey, Vec<u8>>,
    /// The active fetch of each proof this host lacks.
    active: BTreeMap<ProofKey, Fetch>,
    /// Every peer asked for each proof not yet held, timed out or not.
    asked: BTreeMap<ProofKey, BTreeSet<PeerId>>,
    /// This host holds proofs back: it announces and fetches them but serves none.
    withhold: bool,
    pub(crate) stats: Stats,
}

fn message(key: ProofKey, kind: u8, node_id: u32, proof: Option<Vec<u8>>) -> ObjectPieces {
    let mut metadata = vec![kind];
    metadata.extend_from_slice(&node_id.to_le_bytes());
    ObjectPieces {
        object_id: codec().serialize(&key).expect("a proof key serializes"),
        metadata: Some(metadata),
        pieces: proof,
    }
}

impl ProofWagglePull {
    pub(crate) fn new(
        node_id: u32,
        bytes: usize,
        topic: Vec<u8>,
        roster: impl IntoIterator<Item = ProofKey>,
    ) -> Self {
        Self {
            node_id,
            bytes,
            topic,
            roster: roster.into_iter().collect(),
            links: BTreeMap::new(),
            senders: BTreeMap::new(),
            pulls: Pulls::default(),
            whole: BTreeMap::new(),
            active: BTreeMap::new(),
            asked: BTreeMap::new(),
            withhold: false,
            stats: Stats::default(),
        }
    }

    /// Makes this host a withholder: it takes part as any host does, announcing what it
    /// holds and fetching what it lacks, but never answers a fetch.
    pub(crate) fn with_withholding(mut self, withhold: bool) -> Self {
        self.withhold = withhold;
        self
    }

    pub(crate) fn max_message_bytes(bytes: usize) -> usize {
        bytes + MESSAGE_OVERHEAD
    }

    fn send(&mut self, peer: PeerId, message: ObjectPieces) -> bool {
        let Some(sender) = self.senders.get(&peer) else {
            return false;
        };
        match sender.try_send(message) {
            Ok(()) => true,
            Err(err) => {
                if err.is_full() {
                    self.stats.queue_full += 1;
                }
                false
            }
        }
    }

    fn announce_to(&mut self, peer: PeerId, key: ProofKey) {
        if self.send(peer, message(key, ANNOUNCE, self.node_id, None)) {
            self.stats.announces_sent += 1;
        }
    }

    /// Takes the proof and announces it. Returns whether it is new here.
    fn hold(&mut self, key: ProofKey, data: Vec<u8>) -> bool {
        if !self.pulls.finish(key) {
            return false;
        }
        self.active.remove(&key);
        self.asked.remove(&key);
        self.whole.insert(key, data);
        for peer in self.senders.keys().copied().collect::<Vec<_>>() {
            self.announce_to(peer, key);
        }
        true
    }

    pub(crate) fn release(&mut self, key: ProofKey, data: Vec<u8>) -> anyhow::Result<()> {
        anyhow::ensure!(
            key.producer == self.node_id,
            "only its producer releases a proof"
        );
        anyhow::ensure!(self.roster.contains(&key), "proof is not on the roster");
        anyhow::ensure!(self.hold(key, data), "proof released twice");
        Ok(())
    }

    /// Asks `provider` for `key`, or the next announcer while a fetch cannot be queued.
    fn fetch(&mut self, key: ProofKey, mut provider: Option<u32>, now: Instant) {
        while let Some(id) = provider {
            let peer = peer_id_for(id);
            if self.send(peer, message(key, FETCH, self.node_id, None)) {
                self.stats.fetches_sent += 1;
                self.asked.entry(key).or_default().insert(peer);
                self.active.insert(
                    key,
                    Fetch {
                        provider: id,
                        peer,
                        deadline: now + FETCH_TIMEOUT,
                    },
                );
                return;
            }
            provider = self.pulls.failed(key, id);
        }
        self.active.remove(&key);
    }

    /// The active fetch of `key` failed: try the next announcer.
    fn fail(&mut self, key: ProofKey, now: Instant) {
        if let Some(fetch) = self.active.remove(&key) {
            let next = self.pulls.failed(key, fetch.provider);
            self.fetch(key, next, now);
        }
    }

    pub(crate) fn next_due(&self) -> Option<Instant> {
        self.active.values().map(|f| f.deadline).min()
    }

    pub(crate) fn drive(&mut self) {
        let now = Instant::now();
        let late: Vec<ProofKey> = self
            .active
            .iter()
            .filter(|(_, f)| f.deadline <= now)
            .map(|(&key, _)| key)
            .collect();
        for key in late {
            self.stats.fetch_timeouts += 1;
            self.fail(key, now);
        }
    }

    fn link(&mut self, peer: PeerId, id: ConnectionId) -> Option<&mut Link> {
        let link = self.links.entry(peer).or_insert(Link {
            id,
            receiving: false,
            sender: None,
        });
        (link.id == id).then_some(link)
    }

    fn ready(&mut self, peer: PeerId) {
        let Some(sender) = self
            .links
            .get(&peer)
            .filter(|l| l.receiving)
            .and_then(|l| l.sender.clone())
        else {
            return;
        };
        if self.senders.insert(peer, sender).is_some() {
            // A replaced stream: what was queued on the old one may be lost.
            self.drop_fetches_to(peer);
        }
        for key in self.whole.keys().copied().collect::<Vec<_>>() {
            self.announce_to(peer, key);
        }
    }

    fn drop_fetches_to(&mut self, peer: PeerId) {
        let now = Instant::now();
        let keys: Vec<ProofKey> = self
            .active
            .iter()
            .filter(|(_, f)| f.peer == peer)
            .map(|(&key, _)| key)
            .collect();
        for key in keys {
            self.fail(key, now);
        }
    }

    fn not_ready(&mut self, peer: PeerId) {
        if self.senders.remove(&peer).is_some() {
            self.drop_fetches_to(peer);
        }
    }

    pub(crate) fn disconnected(&mut self, peer: PeerId, id: ConnectionId) {
        if self.links.get(&peer).is_some_and(|l| l.id == id) {
            self.links.remove(&peer);
            self.not_ready(peer);
        }
    }

    pub(crate) fn on_behaviour(&mut self, event: Event) {
        match event {
            Event::Subscribed {
                peer_id,
                connection_id,
                topic_id,
                sender,
            } if topic_id == self.topic => {
                if let Some(link) = self.link(peer_id, connection_id) {
                    link.sender = Some(sender);
                    self.ready(peer_id);
                }
            }
            Event::Unsubscribed {
                peer_id,
                connection_id,
                topic_id,
            } if topic_id == self.topic => {
                if let Some(link) = self
                    .links
                    .get_mut(&peer_id)
                    .filter(|l| l.id == connection_id)
                {
                    link.sender = None;
                    self.not_ready(peer_id);
                }
            }
            _ => {}
        }
    }

    /// Returns the proof this event completed, if any.
    pub(crate) fn on_topic(&mut self, event: TopicEvent) -> Option<ProofKey> {
        match event {
            TopicEvent::Opened {
                peer_id,
                connection_id,
            } => {
                if let Some(link) = self.link(peer_id, connection_id) {
                    link.receiving = true;
                    self.ready(peer_id);
                }
                None
            }
            TopicEvent::Closed {
                peer_id,
                connection_id,
            } => {
                if let Some(link) = self
                    .links
                    .get_mut(&peer_id)
                    .filter(|l| l.id == connection_id)
                {
                    link.receiving = false;
                    self.not_ready(peer_id);
                }
                None
            }
            TopicEvent::Pieces {
                peer_id,
                connection_id,
                pieces,
            } => {
                if !self
                    .links
                    .get(&peer_id)
                    .is_some_and(|l| l.id == connection_id && l.receiving)
                {
                    return None;
                }
                self.receive(peer_id, pieces, Instant::now())
            }
        }
    }

    fn receive(&mut self, peer: PeerId, message: ObjectPieces, now: Instant) -> Option<ProofKey> {
        let key = codec().deserialize::<ProofKey>(&message.object_id).ok()?;
        if !self.roster.contains(&key) {
            return None;
        }
        let metadata = message.metadata?;
        let (&kind, id) = metadata.split_first()?;
        let id = u32::from_le_bytes(id.try_into().ok()?);
        if peer_id_for(id) != peer {
            return None;
        }
        match kind {
            ANNOUNCE => {
                if self.pulls.holds(key) {
                    return None;
                }
                if !self.senders.contains_key(&peer) {
                    self.stats.announces_dropped += 1;
                    return None;
                }
                let provider = self.pulls.announce(key, id);
                if provider.is_some() {
                    self.fetch(key, provider, now);
                }
                None
            }
            FETCH => {
                match self.whole.get(&key).cloned() {
                    Some(_) if self.withhold => self.stats.fetches_withheld += 1,
                    Some(data) => {
                        if self.send(peer, message_with_proof(key, self.node_id, data)) {
                            self.stats.proofs_sent += 1;
                        }
                    }
                    None => self.stats.fetches_unanswered += 1,
                }
                None
            }
            PROOF => {
                let data = message.pieces?;
                if self.pulls.holds(key) {
                    self.stats.duplicate_proofs += 1;
                    return None;
                }
                let asked = self.asked.get(&key).is_some_and(|a| a.contains(&peer));
                if !asked || data.len() != self.bytes {
                    self.stats.proofs_rejected += 1;
                    return None;
                }
                self.hold(key, data).then_some(key)
            }
            _ => None,
        }
    }

    /// Fetches still waiting for a proof at the end of the run.
    pub(crate) fn pending(&self) -> usize {
        self.active.len()
    }
}

fn message_with_proof(key: ProofKey, node_id: u32, data: Vec<u8>) -> ObjectPieces {
    message(key, PROOF, node_id, Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(subnet: u32, producer: u32) -> ProofKey {
        ProofKey { subnet, producer }
    }

    fn host(node_id: u32) -> ProofWagglePull {
        ProofWagglePull::new(node_id, 8, b"t".to_vec(), [key(0, 1), key(1, 2)])
    }

    #[test]
    fn messages_name_their_kind_and_sender() {
        let m = message(key(0, 1), FETCH, 7, None);
        assert_eq!(m.metadata, Some(vec![FETCH, 7, 0, 0, 0]));
        assert_eq!(
            codec().deserialize::<ProofKey>(&m.object_id).unwrap(),
            key(0, 1)
        );
        assert!(m.pieces.is_none());
        let p = message_with_proof(key(0, 1), 7, vec![1; 8]);
        assert_eq!(p.pieces, Some(vec![1; 8]));
    }

    #[test]
    fn a_proof_is_accepted_only_from_a_peer_asked_for_it() {
        let mut h = host(5);
        let now = Instant::now();
        let from = |id: u32, data: Vec<u8>| message_with_proof(key(0, 1), id, data);
        // Nobody was asked: rejected.
        assert_eq!(h.receive(peer_id_for(1), from(1, vec![0; 8]), now), None);
        assert_eq!(h.stats.proofs_rejected, 1);
        // Asked, but the wrong length: rejected.
        h.asked.entry(key(0, 1)).or_default().insert(peer_id_for(1));
        assert_eq!(h.receive(peer_id_for(1), from(1, vec![0; 7]), now), None);
        assert_eq!(h.stats.proofs_rejected, 2);
        // A message whose claimed sender is not the stream's peer is ignored.
        assert_eq!(h.receive(peer_id_for(3), from(1, vec![0; 8]), now), None);
        assert_eq!(h.stats.proofs_rejected, 2);
        // Asked and the right length: held once, then a duplicate.
        assert_eq!(
            h.receive(peer_id_for(1), from(1, vec![0; 8]), now),
            Some(key(0, 1))
        );
        assert!(h.asked.is_empty());
        assert_eq!(h.receive(peer_id_for(1), from(1, vec![0; 8]), now), None);
        assert_eq!(h.stats.duplicate_proofs, 1);
        // A proof off the roster is ignored outright.
        let off = message_with_proof(key(9, 1), 1, vec![0; 8]);
        assert_eq!(h.receive(peer_id_for(1), off, now), None);
    }

    #[test]
    fn an_announce_from_a_peer_that_has_not_joined_is_counted_and_dropped() {
        let mut h = host(5);
        let m = message(key(0, 1), ANNOUNCE, 1, None);
        assert_eq!(h.receive(peer_id_for(1), m, Instant::now()), None);
        assert_eq!(h.stats.announces_dropped, 1);
        assert!(h.active.is_empty());
        assert_eq!(h.stats.fetches_sent, 0);
    }

    #[test]
    fn a_fetch_for_a_proof_not_held_goes_unanswered() {
        let mut h = host(5);
        let m = message(key(0, 1), FETCH, 1, None);
        assert_eq!(h.receive(peer_id_for(1), m, Instant::now()), None);
        assert_eq!(h.stats.fetches_unanswered, 1);
        assert_eq!(h.stats.proofs_sent, 0);
    }

    #[test]
    fn a_withholder_announces_a_proof_but_never_serves_it() {
        for withhold in [false, true] {
            let mut h = host(1).with_withholding(withhold);
            let (tx, rx) = async_channel::bounded(SEND_QUEUE);
            h.senders.insert(peer_id_for(7), tx);
            h.release(key(0, 1), vec![0; 8]).unwrap();
            // The peer hears of the proof either way.
            assert_eq!(rx.try_recv().unwrap().metadata.unwrap()[0], ANNOUNCE);
            let fetch = message(key(0, 1), FETCH, 7, None);
            assert_eq!(h.receive(peer_id_for(7), fetch, Instant::now()), None);
            assert_eq!(
                (h.stats.proofs_sent, h.stats.fetches_withheld),
                if withhold { (0, 1) } else { (1, 0) }
            );
            assert_eq!(rx.try_recv().is_ok(), !withhold);
        }
    }

    #[test]
    fn only_the_producer_releases_and_only_once() {
        let mut h = host(1);
        assert!(h.release(key(1, 2), vec![0; 8]).is_err());
        h.release(key(0, 1), vec![0; 8]).unwrap();
        assert!(h.pulls.holds(key(0, 1)));
        assert!(h.release(key(0, 1), vec![0; 8]).is_err());
    }

    #[test]
    fn a_fetch_that_cannot_be_queued_moves_to_the_next_announcer() {
        let mut h = host(5);
        let now = Instant::now();
        // Two announcers known, no link to either: both fail at once, nothing stays active.
        assert_eq!(h.pulls.announce(key(0, 1), 1), Some(1));
        assert_eq!(h.pulls.announce(key(0, 1), 3), None);
        h.fetch(key(0, 1), Some(1), now);
        assert!(h.active.is_empty());
        assert_eq!(h.stats.fetches_sent, 0);
        // A later announcer is tried as soon as it announces.
        assert_eq!(h.pulls.announce(key(0, 1), 4), Some(4));
    }
}
