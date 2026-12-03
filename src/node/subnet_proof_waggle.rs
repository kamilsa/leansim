//! Proof-specific policy on top of Waggle's per-topic subscription streams.
//!
//! Like ec-sim's Lighthouse payload port, mutually subscribed peers exchange
//! inventories, eagerly push to a small set of peers, and pull missing chunks.
//! The producer builds a Merkle tree over the chunks and signs only its root. Every
//! chunk message carries the chunk's Merkle path, which leads to that root. The root
//! signature goes along only while the peer may lack it: once a peer has received or
//! advertised a chunk, or we have queued it a signed one, the path alone is enough.
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::Context;
use bincode::Options;
use libp2p::{
    identity::{Keypair, PublicKey},
    swarm::ConnectionId,
    PeerId,
};
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use tokio::time::Instant;
use waggle::{
    behaviour::Event,
    handler::{ObjectPieces, PieceSender, TopicEvent},
};

use super::subnet_proof_run::codec;
use super::subnet_proofs::{
    sign_commitment, Commitment, Piece, ProofKey, Root, COMMITMENT_SIGNATURE_BYTES,
};
use crate::network::swarm::node_keypair;

/// Peers each piece is pushed to, unless a run sets another value.
pub(crate) const DEFAULT_FANOUT: u8 = 2;
/// Buckets of the per-piece send count: 0..=SENT_BUCKETS-2, then "that many or more".
const SENT_BUCKETS: usize = 10;
/// How long after its first verified piece of a proof a relay keeps pushing, unless a
/// run sets another value. The producer always pushes.
pub(crate) const DEFAULT_PUSH_WINDOW: Duration = Duration::from_millis(250);
/// How long after first hearing of a proof a host waits before requesting its pieces,
/// so pushed pieces can arrive first, unless a run sets another value.
pub(crate) const DEFAULT_REQUEST_DELAY: Duration = Duration::from_millis(100);
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(50);
const QUEUE_RETRY: Duration = Duration::from_millis(100);
pub(super) const DRIVE_INTERVAL: Duration = Duration::from_millis(25);

/// The wire uses only ceil(chunk_count / 8) bytes of each bitmap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Bitmap([u8; 32]);

impl Bitmap {
    fn get(self, index: usize) -> bool {
        self.0[index / 8] & (1 << (index % 8)) != 0
    }

    fn set(&mut self, index: usize) {
        self.0[index / 8] |= 1 << (index % 8);
    }

    fn includes(self, other: Self) -> bool {
        self.0.iter().zip(other.0).all(|(a, b)| a & b == b)
    }

    fn decode(bytes: &[u8], count: usize) -> Option<Self> {
        if bytes.len() != count.div_ceil(8) {
            return None;
        }
        let mut bits = Self::default();
        bits.0[..bytes.len()].copy_from_slice(bytes);
        if count % 8 != 0 && bits.0[bytes.len() - 1] >> (count % 8) != 0 {
            return None;
        }
        Some(bits)
    }
}

#[derive(Clone, Copy)]
struct Request {
    peer: PeerId,
    until: Instant,
    /// The request passed `until` with no piece back and was counted as timed out.
    timed_out: bool,
}

#[derive(Default)]
struct PeerProof {
    has: Option<Bitmap>,
    announced: Option<Bitmap>,
    sent: Bitmap,
    pushes: usize,
    /// The peer sent us a valid chunk, so it holds the signed root.
    received_from: bool,
    /// A chunk with the signature is queued to the peer on its current stream.
    signature_sent: bool,
}

impl PeerProof {
    /// A peer that holds, sent or was sent a valid chunk has verified the root signature
    /// and keeps it for the life of the proof.
    fn needs_signature(&self) -> bool {
        !self.signature_sent
            && !self.received_from
            && self.has.unwrap_or_default() == Bitmap::default()
    }
}

/// The chunk with its Merkle path, followed by the root signature if the peer needs it.
fn encode_chunk(piece: &[u8], signature: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(piece.len() + signature.map_or(0, <[u8]>::len));
    bytes.extend_from_slice(piece);
    bytes.extend_from_slice(signature.unwrap_or_default());
    bytes
}

/// Splits a chunk message into the piece, its encoding and the signature, which is
/// either absent or of the full size.
fn decode_chunk(encoded: &[u8]) -> Option<(Piece, &[u8], &[u8])> {
    let mut signature = encoded;
    let piece = codec()
        .allow_trailing_bytes()
        .deserialize_from(&mut signature)
        .ok()?;
    (signature.is_empty() || signature.len() == COMMITMENT_SIGNATURE_BYTES).then(|| {
        (
            piece,
            &encoded[..encoded.len() - signature.len()],
            signature,
        )
    })
}

struct Slot {
    /// Encoded chunk with its Merkle path, reused for pushes and request replies.
    piece: Option<Vec<u8>>,
    requested: Option<Request>,
    pushes: u8,
    /// Copies of this piece sent in answer to a peer's request.
    replies: u32,
}

/// What one host did with the pieces of a set of proofs: how many peers it pushed
/// each held piece to, and how many copies it sent in all, split by whether the
/// host produced the proof or relayed it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PushStats {
    /// Held pieces by number of peers they were pushed to, index = peers.
    pub(crate) pushed_to_producer: Vec<u64>,
    pub(crate) pushed_to_relay: Vec<u64>,
    /// Held pieces by copies sent (pushes and replies), the last bucket open-ended.
    pub(crate) sent_producer: Vec<u64>,
    pub(crate) sent_relay: Vec<u64>,
    /// Piece messages sent as pushes and as replies to requests, and requests sent.
    pub(crate) pushes: u64,
    pub(crate) replies: u64,
    pub(crate) requests: u64,
    /// Pieces requested again because the first request went unanswered until it timed out.
    pub(crate) request_timeouts: u64,
}

struct Proof {
    key: ProofKey,
    object_id: Vec<u8>,
    producer_key: PublicKey,
    /// The signed root of the first valid chunk; later chunks must lead to it.
    commitment: Commitment,
    /// Chunks sent without and with the signature.
    signatures: [u64; 2],
    /// Requests this host sent for the proof's pieces.
    requests: u64,
    /// Requests sent again after the first went unanswered until it timed out.
    request_timeouts: u64,
    /// This host holds the proof back: it advertises its pieces but sends none.
    withhold: bool,
    fanout: u8,
    push_window: Duration,
    /// Whether this host, as a relay, may push the piece it is receiving. Set per
    /// message by the owner when pushes are ordered; the producer always pushes.
    relay_pushes: bool,
    /// When this host first heard of the proof.
    registered: Instant,
    /// No piece is requested before `registered + request_delay`.
    request_delay: Duration,
    first_chunk: Option<Instant>,
    producer: bool,
    have: Bitmap,
    received: usize,
    slots: Vec<Slot>,
    peers: BTreeMap<PeerId, PeerProof>,
    announce_at: Option<Instant>,
    pull_at: Option<Instant>,
}

type Senders = BTreeMap<PeerId, PieceSender>;

impl Proof {
    fn new(
        key: ProofKey,
        producer_key: PublicKey,
        count: usize,
        now: Instant,
        producer: bool,
        fanout: u8,
        push_window: Duration,
    ) -> Self {
        Self {
            key,
            object_id: codec().serialize(&key).expect("proof key encodes"),
            producer_key,
            commitment: Commitment::default(),
            signatures: [0; 2],
            requests: 0,
            request_timeouts: 0,
            withhold: false,
            fanout,
            push_window,
            relay_pushes: true,
            registered: now,
            request_delay: DEFAULT_REQUEST_DELAY,
            first_chunk: None,
            producer,
            have: Bitmap::default(),
            received: 0,
            slots: (0..count)
                .map(|_| Slot {
                    piece: None,
                    requested: None,
                    pushes: 0,
                    replies: 0,
                })
                .collect(),
            peers: BTreeMap::new(),
            announce_at: Some(now),
            pull_at: None,
        }
    }

    fn insert(&mut self, index: usize, piece: Vec<u8>, now: Instant) -> bool {
        debug_assert!(!self.have.get(index));
        self.slots[index].piece = Some(piece);
        self.slots[index].requested = None;
        self.have.set(index);
        self.received += 1;
        self.first_chunk.get_or_insert(now);
        self.announce_at.get_or_insert(now + ANNOUNCE_INTERVAL);
        self.received == self.slots.len()
    }

    fn send(
        &mut self,
        peer: PeerId,
        sender: &PieceSender,
        chunk: Option<usize>,
        request: Option<usize>,
    ) -> bool {
        let state = self.peers.entry(peer).or_default();
        // An empty inventory says nothing: every peer on the topic is assumed to want the proof.
        let announce = state.announced.unwrap_or_default() != self.have || request.is_some();
        if !announce && chunk.is_none() {
            return true;
        }
        let metadata = announce.then(|| {
            let n = self.slots.len().div_ceil(8);
            let mut metadata = Vec::with_capacity(n * 2);
            let mut requests = Bitmap::default();
            if let Some(index) = request {
                requests.set(index);
            }
            metadata.extend_from_slice(&self.have.0[..n]);
            metadata.extend_from_slice(&requests.0[..n]);
            metadata
        });
        let sign = chunk.is_some() && state.needs_signature();
        let pieces = chunk.map(|i| {
            encode_chunk(
                self.slots[i].piece.as_ref().expect("held piece"),
                sign.then(|| self.commitment.signature().expect("held chunks are signed")),
            )
        });
        if sender
            .try_send(ObjectPieces {
                object_id: self.object_id.clone(),
                metadata,
                pieces,
            })
            .is_err()
        {
            return false;
        }
        if let Some(index) = chunk {
            state.sent.set(index);
            state.signature_sent |= sign;
            self.signatures[usize::from(sign)] += 1;
        }
        if announce {
            state.announced = Some(self.have);
        }
        true
    }

    fn announce(&mut self, senders: &Senders, now: Instant) {
        self.announce_at = None;
        for (&peer, sender) in senders {
            if !self.send(peer, sender, None, None) {
                self.announce_at = Some(now + QUEUE_RETRY);
            }
        }
    }

    fn push(&mut self, senders: &Senders, mut indices: Vec<usize>, now: Instant, rng: &mut StdRng) {
        if self.withhold
            || self.first_chunk.is_none()
            || (!self.producer
                && (!self.relay_pushes
                    || self
                        .first_chunk
                        .is_some_and(|at| now >= at + self.push_window)))
        {
            return;
        }
        let fanout = self.fanout;
        indices.retain(|&i| self.have.get(i) && self.slots[i].pushes < fanout);
        if indices.is_empty() {
            return;
        }
        let per_peer = (self.slots.len() * usize::from(fanout) * 2).div_ceil(senders.len().max(1));
        // A peer need not have advertised anything to be pushed to.
        for &peer in senders.keys() {
            self.peers.entry(peer).or_default();
        }
        let mut candidates = senders
            .iter()
            .filter(|(peer, sender)| !sender.is_full() && self.peers[peer].pushes < per_peer)
            .map(|(&peer, sender)| (peer, sender, sender.len()))
            .collect::<Vec<_>>();
        candidates.shuffle(rng);
        for _ in 0..fanout {
            indices.shuffle(rng);
            indices.sort_by_key(|&i| self.slots[i].pushes);
            for &i in &indices {
                if self.slots[i].pushes >= fanout {
                    continue;
                }
                if let Some((peer, sender, queued)) = candidates
                    .iter_mut()
                    .filter(|(p, s, _)| {
                        let state = &self.peers[p];
                        state.pushes < per_peer
                            && !state.sent.get(i)
                            && !state.has.unwrap_or_default().get(i)
                            && !s.is_full()
                            && !s.is_closed()
                    })
                    .min_by_key(|(_, _, queued)| *queued)
                {
                    if self.send(*peer, sender, Some(i), None) {
                        *queued += 1;
                        self.peers.get_mut(peer).expect("candidate").pushes += 1;
                        self.slots[i].pushes += 1;
                    }
                }
            }
        }
    }

    fn nudge_pull(&mut self, now: Instant) {
        if self.received < self.slots.len() {
            let earliest = now.max(self.registered + self.request_delay);
            self.pull_at = Some(self.pull_at.map_or(earliest, |at| at.min(earliest)));
        }
    }

    fn pull(&mut self, senders: &Senders, now: Instant, timeout: Duration, rng: &mut StdRng) {
        self.pull_at = None;
        if self.received == self.slots.len() {
            return;
        }
        let mut busy = BTreeSet::new();
        // A request still recorded here got no piece back; count it once when it expires.
        for req in self
            .slots
            .iter_mut()
            .filter_map(|slot| slot.requested.as_mut())
        {
            if req.until <= now && !req.timed_out {
                req.timed_out = true;
                self.request_timeouts += 1;
            }
        }
        for req in self.slots.iter().filter_map(|slot| slot.requested) {
            if req.until > now && senders.contains_key(&req.peer) {
                busy.insert(req.peer);
                self.pull_at = Some(self.pull_at.map_or(req.until, |at| at.min(req.until)));
            }
        }
        let mut providers = senders
            .iter()
            .filter_map(|(&peer, sender)| Some((peer, sender, self.peers.get(&peer)?.has?)))
            .collect::<Vec<_>>();
        providers.shuffle(rng);
        let mut missing = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| {
                if slot.piece.is_some()
                    || slot
                        .requested
                        .is_some_and(|req| req.until > now && senders.contains_key(&req.peer))
                {
                    return None;
                }
                let count = providers
                    .iter()
                    .filter(|(p, _, have)| !busy.contains(p) && have.get(i))
                    .count();
                (count != 0).then_some((i, count))
            })
            .collect::<Vec<_>>();
        missing.shuffle(rng);
        missing.sort_by_key(|&(_, count)| count);
        for (i, _) in missing {
            let failed = self.slots[i].requested.map(|req| req.peer);
            if let Some(&(peer, sender, _)) = providers
                .iter()
                .filter(|(p, _, has)| !busy.contains(p) && has.get(i))
                .min_by_key(|(p, _, _)| Some(*p) == failed)
            {
                let at = if self.send(peer, sender, None, Some(i)) {
                    self.requests += 1;
                    busy.insert(peer);
                    let until = now + timeout;
                    self.slots[i].requested = Some(Request {
                        peer,
                        until,
                        timed_out: false,
                    });
                    until
                } else {
                    now + QUEUE_RETRY
                };
                self.pull_at = Some(self.pull_at.map_or(at, |due| due.min(at)));
            }
        }
    }

    fn receive(
        &mut self,
        peer: PeerId,
        msg: ObjectPieces,
        senders: &Senders,
        bytes: usize,
        now: Instant,
        rng: &mut StdRng,
    ) -> bool {
        let count = self.slots.len();
        let mut complete = false;
        let mut added = None;
        if let Some(encoded) = msg.pieces {
            let Some((piece, body, signature)) = decode_chunk(&encoded) else {
                return false;
            };
            if piece.key != self.key || piece.index >= count {
                return false;
            }
            let index = piece.index;
            if let Some(held) = &self.slots[index].piece {
                if held != body {
                    return false;
                }
            } else {
                // The Merkle path leads to a root. The first chunk must bring the producer's
                // signature over it; once that root is held the path alone is enough.
                let Some(root) = piece.root(count, bytes) else {
                    return false;
                };
                if self
                    .commitment
                    .admit(&self.producer_key, self.key, root, signature, true)
                    .is_err()
                {
                    return false;
                }
                let body = body.to_vec();
                complete = self.insert(index, body, now);
                added = Some(index);
                self.nudge_pull(now);
            }
            // A peer that sends a valid chunk holds the signed root.
            self.peers.entry(peer).or_default().received_from = true;
        }
        if let Some(metadata) = msg.metadata {
            let n = count.div_ceil(8);
            if metadata.len() == 2 * n {
                if let (Some(has), Some(requests)) = (
                    Bitmap::decode(&metadata[..n], count),
                    Bitmap::decode(&metadata[n..], count),
                ) {
                    let state = self.peers.entry(peer).or_default();
                    if state.has.is_none_or(|old| has.includes(old)) {
                        if state.has != Some(has) {
                            state.has = Some(has);
                            self.nudge_pull(now);
                        }
                        if let Some(sender) = senders.get(&peer).filter(|_| !self.withhold) {
                            for i in 0..count {
                                if requests.get(i)
                                    && !has.get(i)
                                    && self.have.get(i)
                                    && !self.peers[&peer].sent.get(i)
                                {
                                    if !self.send(peer, sender, Some(i), None) {
                                        break;
                                    }
                                    self.slots[i].replies += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(i) = added {
            self.push(senders, vec![i], now, rng);
        }
        complete
    }
}

struct Link {
    id: ConnectionId,
    receiving: bool,
    sender: Option<PieceSender>,
}

pub(crate) struct ProofWaggle {
    node_id: u32,
    count: usize,
    bytes: usize,
    topic: Vec<u8>,
    /// Peers each piece is pushed to.
    fanout: u8,
    /// How long a relay pushes after its first piece of a proof.
    push_window: Duration,
    /// Request pieces only for the earliest unfinished proof of each committee.
    oldest_first: bool,
    /// Relay pushes only for the earliest unfinished proof of each committee.
    ordered_pushes: bool,
    /// How long after first hearing of a proof this host waits before requesting pieces.
    request_delay: Duration,
    /// This host holds proofs back: it advertises and requests pieces but sends none.
    withhold: bool,
    rng: StdRng,
    keypair: Keypair,
    /// Proofs this host accepts, with the key that must sign each commitment.
    roster: BTreeMap<ProofKey, PublicKey>,
    links: BTreeMap<PeerId, Link>,
    /// Only links with both subscription streams open participate.
    senders: Senders,
    proofs: BTreeMap<ProofKey, Proof>,
}

impl ProofWaggle {
    pub(crate) fn new(
        node_id: u32,
        seed: u64,
        count: usize,
        bytes: usize,
        topic: Vec<u8>,
        roster: impl IntoIterator<Item = ProofKey>,
    ) -> Self {
        Self {
            node_id,
            count,
            bytes,
            fanout: DEFAULT_FANOUT,
            push_window: DEFAULT_PUSH_WINDOW,
            oldest_first: false,
            ordered_pushes: false,
            request_delay: DEFAULT_REQUEST_DELAY,
            withhold: false,
            topic,
            rng: StdRng::seed_from_u64(seed ^ u64::from(node_id)),
            keypair: node_keypair(node_id),
            roster: roster
                .into_iter()
                .map(|key| (key, node_keypair(key.producer).public()))
                .collect(),
            links: BTreeMap::new(),
            senders: BTreeMap::new(),
            proofs: BTreeMap::new(),
        }
    }

    /// Pushes each piece to `fanout` peers instead of the default.
    pub(crate) fn with_fanout(mut self, fanout: u8) -> Self {
        assert!(fanout >= 1, "a piece must be pushed to at least one peer");
        self.fanout = fanout;
        self
    }

    /// Relays push for `window` after their first piece of a proof instead of the default.
    pub(crate) fn with_push_window(mut self, window: Duration) -> Self {
        self.push_window = window;
        self
    }

    /// Per committee, requests pieces only for the unfinished proof this host heard of
    /// first; the others wait until it is complete. Pushes are not held back.
    pub(crate) fn with_oldest_first(mut self, oldest_first: bool) -> Self {
        self.oldest_first = oldest_first;
        self
    }

    /// Per committee, a relay pushes a piece on only if it belongs to the unfinished proof
    /// this host heard of first; pieces of later proofs are held and served on request.
    /// The producer still pushes its own proof.
    pub(crate) fn with_ordered_pushes(mut self, ordered_pushes: bool) -> Self {
        self.ordered_pushes = ordered_pushes;
        self
    }

    /// Waits `delay` after first hearing of a proof before requesting its pieces, instead
    /// of the default.
    pub(crate) fn with_request_delay(mut self, delay: Duration) -> Self {
        self.request_delay = delay;
        self
    }

    /// Makes this host a withholder: it takes part as any host does, advertising what it
    /// holds and requesting what it lacks, but never pushes a piece or answers a request.
    pub(crate) fn with_withholding(mut self, withhold: bool) -> Self {
        self.withhold = withhold;
        self
    }

    /// Whether `key` is the unfinished proof of its committee that this host heard of first.
    fn is_turn(&self, key: ProofKey) -> bool {
        let Some(proof) = self.proofs.get(&key) else {
            return true;
        };
        let mine = (proof.registered, key);
        let committee = ProofKey {
            subnet: key.subnet,
            producer: 0,
        }..=ProofKey {
            subnet: key.subnet,
            producer: u32::MAX,
        };
        !self
            .proofs
            .range(committee)
            .any(|(_, p)| p.received < p.slots.len() && (p.registered, p.key) < mine)
    }

    /// The unfinished proof of each committee that this host heard of first.
    fn first_unfinished(&self) -> BTreeSet<ProofKey> {
        let mut first: BTreeMap<u32, (Instant, ProofKey)> = BTreeMap::new();
        for proof in self.proofs.values() {
            if proof.received < proof.slots.len() {
                let entry = (proof.registered, proof.key);
                first
                    .entry(proof.key.subnet)
                    .and_modify(|held| *held = (*held).min(entry))
                    .or_insert(entry);
            }
        }
        first.into_values().map(|(_, key)| key).collect()
    }

    /// The proof for `key`, created when this host first hears of it.
    fn proof(&mut self, key: ProofKey) -> Option<&mut Proof> {
        let producer_key = self.roster.get(&key)?;
        let (count, producer, fanout) = (self.count, self.node_id == key.producer, self.fanout);
        let (window, delay, withhold) = (self.push_window, self.request_delay, self.withhold);
        Some(self.proofs.entry(key).or_insert_with(|| {
            let mut proof = Proof::new(
                key,
                producer_key.clone(),
                count,
                Instant::now(),
                producer,
                fanout,
                window,
            );
            proof.request_delay = delay;
            proof.withhold = withhold;
            proof
        }))
    }

    /// Signs the Merkle root and starts pushing the chunks.
    pub(crate) fn release(
        &mut self,
        key: ProofKey,
        root: Root,
        chunks: Vec<Piece>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            key.producer == self.node_id,
            "only its producer releases a proof"
        );
        let signature = sign_commitment(&self.keypair, key, root)?;
        let proof = self.proof(key).context("proof is not on the roster")?;
        proof.commitment = Commitment::signed(root, signature);
        let now = Instant::now();
        for piece in chunks {
            proof.insert(piece.index, codec().serialize(&piece)?, now);
        }
        let proof = self.proofs.get_mut(&key).expect("just created");
        proof.push(&self.senders, (0..self.count).collect(), now, &mut self.rng);
        Ok(())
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
        if self.senders.insert(peer, sender).is_none() {
            let now = Instant::now();
            for proof in self.proofs.values_mut() {
                proof.announce_at = Some(now);
                proof.nudge_pull(now);
            }
        } else {
            // A signature queued on the replaced stream may never have arrived.
            for proof in self.proofs.values_mut() {
                if let Some(state) = proof.peers.get_mut(&peer) {
                    state.signature_sent = false;
                }
            }
        }
    }

    fn not_ready(&mut self, peer: PeerId) {
        if self.senders.remove(&peer).is_some() {
            let now = Instant::now();
            for proof in self.proofs.values_mut() {
                proof.peers.remove(&peer);
                for slot in &mut proof.slots {
                    if slot.requested.is_some_and(|r| r.peer == peer) {
                        slot.requested = None;
                    }
                }
                proof.nudge_pull(now);
            }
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
            }
            TopicEvent::Pieces {
                peer_id,
                connection_id,
                pieces,
            } => {
                // An inventory can arrive while the reverse subscription is still opening.
                if !self
                    .links
                    .get(&peer_id)
                    .is_some_and(|l| l.id == connection_id && l.receiving)
                {
                    return None;
                }
                let key = codec().deserialize::<ProofKey>(&pieces.object_id).ok()?;
                self.proof(key)?;
                let relay_pushes = !self.ordered_pushes || self.is_turn(key);
                let proof = self.proofs.get_mut(&key).expect("just created");
                proof.relay_pushes = relay_pushes;
                if proof.receive(
                    peer_id,
                    pieces,
                    &self.senders,
                    self.bytes,
                    Instant::now(),
                    &mut self.rng,
                ) {
                    return Some(key);
                }
            }
        }
        None
    }

    pub(crate) fn drive(&mut self) {
        let now = Instant::now();
        let timeout = Duration::from_millis(500)
            + Duration::from_micros(16 * self.bytes.div_ceil(self.count) as u64);
        // A proof that must wait keeps its `pull_at`, so it is tried again on the next tick.
        let turn = self.oldest_first.then(|| self.first_unfinished());
        for proof in self.proofs.values_mut() {
            if proof.announce_at.is_some_and(|at| now >= at) {
                proof.announce(&self.senders, now);
            }
            if proof.pull_at.is_some_and(|at| now >= at)
                && turn.as_ref().is_none_or(|turn| turn.contains(&proof.key))
            {
                proof.pull(&self.senders, now, timeout, &mut self.rng);
            }
        }
    }

    /// Chunk messages sent without and with the root signature.
    pub(super) fn signatures(&self) -> [u64; 2] {
        self.proofs.values().fold([0; 2], |sum, proof| {
            [sum[0] + proof.signatures[0], sum[1] + proof.signatures[1]]
        })
    }

    /// Push and reply counts over the held pieces of the proofs `keep` selects.
    pub(super) fn push_stats(&self, keep: impl Fn(ProofKey) -> bool) -> PushStats {
        let pushed = usize::from(self.fanout) + 1;
        let mut stats = PushStats {
            pushed_to_producer: vec![0; pushed],
            pushed_to_relay: vec![0; pushed],
            sent_producer: vec![0; SENT_BUCKETS],
            sent_relay: vec![0; SENT_BUCKETS],
            ..PushStats::default()
        };
        for proof in self.proofs.values().filter(|p| keep(p.key)) {
            stats.requests += proof.requests;
            stats.request_timeouts += proof.request_timeouts;
            let (pushed_to, sent) = if proof.producer {
                (&mut stats.pushed_to_producer, &mut stats.sent_producer)
            } else {
                (&mut stats.pushed_to_relay, &mut stats.sent_relay)
            };
            for slot in proof.slots.iter().filter(|s| s.piece.is_some()) {
                pushed_to[usize::from(slot.pushes)] += 1;
                let copies = u64::from(slot.pushes) + u64::from(slot.replies);
                sent[usize::try_from(copies)
                    .unwrap_or(usize::MAX)
                    .min(SENT_BUCKETS - 1)] += 1;
                stats.pushes += u64::from(slot.pushes);
                stats.replies += u64::from(slot.replies);
            }
        }
        stats
    }

    pub(super) fn pending(&self) -> usize {
        self.proofs
            .values()
            .flat_map(|proof| &proof.slots)
            .filter(|slot| slot.requested.is_some())
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::swarm::node_keypair;
    use crate::node::subnet_proofs::{pieces, sign_commitment};

    /// A chunk message as a relay would send it: the chunk with its Merkle path, and
    /// the producer's root signature only if `signer` is given.
    fn chunk(signer: Option<u32>, root: Root, piece: &Piece) -> ObjectPieces {
        let signature =
            signer.map(|id| sign_commitment(&node_keypair(id), piece.key, root).unwrap());
        ObjectPieces {
            object_id: codec().serialize(&piece.key).unwrap(),
            metadata: None,
            pieces: Some(encode_chunk(
                &codec().serialize(piece).unwrap(),
                signature.as_deref(),
            )),
        }
    }

    #[test]
    fn only_distinct_authenticated_pieces_complete_a_proof() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (root, chunks) = pieces(key, b"abcd", 2);
        let now = Instant::now();
        let mut proof = Proof::new(
            key,
            node_keypair(2).public(),
            2,
            now,
            false,
            DEFAULT_FANOUT,
            DEFAULT_PUSH_WINDOW,
        );
        let peer = PeerId::random();
        let mut rng = StdRng::seed_from_u64(9);
        let senders = BTreeMap::new();
        let mut receive = |piece: &Piece| {
            proof.receive(
                peer,
                chunk(Some(2), root, piece),
                &senders,
                4,
                now,
                &mut rng,
            )
        };
        let mut wrong = chunks[0].clone();
        wrong.data[0] ^= 1;
        assert!(!receive(&wrong));
        assert!(!receive(&chunks[1]));
        assert!(!receive(&chunks[1]));
        assert!(receive(&chunks[0]));
        assert!(!receive(&chunks[0]));
    }

    #[test]
    fn a_chunk_without_the_signature_is_accepted_only_after_a_signed_one() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (root, chunks) = pieces(key, b"abcd", 2);
        let (other_root, other) = pieces(key, b"wxyz", 2);
        let now = Instant::now();
        let mut proof = Proof::new(
            key,
            node_keypair(2).public(),
            2,
            now,
            false,
            DEFAULT_FANOUT,
            DEFAULT_PUSH_WINDOW,
        );
        let peer = PeerId::random();
        let mut rng = StdRng::seed_from_u64(9);
        let senders = BTreeMap::new();
        let mut receive = |msg: ObjectPieces| proof.receive(peer, msg, &senders, 4, now, &mut rng);
        // Nothing holds this proof to a root yet, so a bare Merkle path proves nothing.
        assert!(!receive(chunk(None, root, &chunks[1])));
        // Signed by a host that is not the producer, or over another root.
        assert!(!receive(chunk(Some(3), root, &chunks[0])));
        assert!(!receive(chunk(Some(2), other_root, &chunks[0])));
        assert!(!receive(chunk(Some(2), root, &chunks[0])));
        // The signed root is known now: the Merkle path alone authenticates the next chunk,
        // and a chunk of another tree fails with or without a signature.
        assert!(!receive(chunk(None, other_root, &other[1])));
        assert!(!receive(chunk(Some(2), other_root, &other[1])));
        let unsigned = chunk(None, root, &chunks[1]);
        let signed = chunk(Some(2), root, &chunks[1]);
        assert_eq!(
            signed.pieces.as_ref().unwrap().len(),
            unsigned.pieces.as_ref().unwrap().len() + 2400
        );
        assert!(receive(unsigned));
        assert!(proof.peers[&peer].received_from);
    }

    #[test]
    fn the_signature_goes_only_to_a_peer_that_may_lack_it() {
        let mut peer = PeerProof::default();
        assert!(peer.needs_signature());
        // An empty inventory does not show that the peer has verified anything.
        peer.has = Some(Bitmap::default());
        assert!(peer.needs_signature());
        let mut holding = Bitmap::default();
        holding.set(3);
        peer.has = Some(holding);
        assert!(!peer.needs_signature());
        let sent = PeerProof {
            signature_sent: true,
            ..PeerProof::default()
        };
        assert!(!sent.needs_signature());
        let received = PeerProof {
            received_from: true,
            ..PeerProof::default()
        };
        assert!(!received.needs_signature());
    }

    #[test]
    fn a_producer_pushes_each_piece_to_fanout_peers_and_counts_it() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        for fanout in [2u8, 4] {
            let (root, chunks) = pieces(key, &[7; 64], 4);
            let mut waggle =
                ProofWaggle::new(2, 42, 4, 64, b"t".to_vec(), [key]).with_fanout(fanout);
            // Six peers with room for every message; keep the receivers so the channels stay open.
            let receivers: Vec<_> = (0..6)
                .map(|_| {
                    let (tx, rx) = async_channel::bounded(1024);
                    waggle.senders.insert(PeerId::random(), tx);
                    rx
                })
                .collect();
            waggle.release(key, root, chunks).unwrap();
            let stats = waggle.push_stats(|_| true);
            let mut pushed_to = vec![0; usize::from(fanout) + 1];
            pushed_to[usize::from(fanout)] = 4;
            assert_eq!(stats.pushed_to_producer, pushed_to);
            assert_eq!(stats.pushed_to_relay, vec![0; usize::from(fanout) + 1]);
            assert_eq!(stats.sent_producer[usize::from(fanout)], 4);
            assert_eq!(
                (stats.pushes, stats.replies, stats.requests),
                (4 * u64::from(fanout), 0, 0)
            );
            // Every push went to a distinct peer per piece.
            let delivered: usize = receivers.iter().map(async_channel::Receiver::len).sum();
            assert_eq!(delivered, 4 * usize::from(fanout));
            // Proofs the filter leaves out are not counted.
            assert_eq!(waggle.push_stats(|_| false).pushes, 0);
        }
    }

    #[test]
    fn a_relay_pushes_only_within_its_push_window() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (root, chunks) = pieces(key, &[7; 64], 4);
        let peer = PeerId::random();
        let now = Instant::now();
        for (window_ms, late_ms, pushed) in [(250, 300, false), (500, 300, true), (500, 600, false)]
        {
            let mut proof = Proof::new(
                key,
                node_keypair(2).public(),
                4,
                now,
                false,
                DEFAULT_FANOUT,
                Duration::from_millis(window_ms),
            );
            let (tx, _rx) = async_channel::bounded(1024);
            let senders = BTreeMap::from([(PeerId::random(), tx)]);
            let mut rng = StdRng::seed_from_u64(9);
            // The first piece opens the window; a piece arriving `late_ms` later is pushed
            // only while the window is open.
            proof.receive(
                peer,
                chunk(Some(2), root, &chunks[0]),
                &senders,
                64,
                now,
                &mut rng,
            );
            let before = proof.slots[1].pushes;
            let late = now + Duration::from_millis(late_ms);
            proof.receive(
                peer,
                chunk(None, root, &chunks[1]),
                &senders,
                64,
                late,
                &mut rng,
            );
            assert_eq!(
                proof.slots[1].pushes > before,
                pushed,
                "{window_ms} ms window, piece at {late_ms} ms"
            );
        }
    }

    #[test]
    fn a_host_requests_pieces_only_after_its_request_delay() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (root, chunks) = pieces(key, &[7; 64], 4);
        let now = Instant::now();
        for (delay_ms, expected_ms) in [(100, 100), (0, 0)] {
            let mut proof = Proof::new(
                key,
                node_keypair(2).public(),
                4,
                now,
                false,
                DEFAULT_FANOUT,
                DEFAULT_PUSH_WINDOW,
            );
            proof.request_delay = Duration::from_millis(delay_ms);
            let senders = BTreeMap::new();
            let mut rng = StdRng::seed_from_u64(9);
            // The first piece arrives as the host hears of the proof; the rest must be pulled.
            proof.receive(
                PeerId::random(),
                chunk(Some(2), root, &chunks[0]),
                &senders,
                64,
                now,
                &mut rng,
            );
            assert_eq!(
                proof.pull_at,
                Some(now + Duration::from_millis(expected_ms)),
                "{delay_ms} ms delay"
            );
        }
        assert_eq!(DEFAULT_REQUEST_DELAY, Duration::from_millis(100));
    }

    #[test]
    fn oldest_first_requests_one_proof_of_a_committee_at_a_time() {
        let older = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let newer = ProofKey {
            subnet: 1,
            producer: 3,
        };
        let other = ProofKey {
            subnet: 2,
            producer: 4,
        };
        for oldest_first in [false, true] {
            let mut waggle = ProofWaggle::new(9, 42, 4, 64, b"t".to_vec(), [older, newer, other])
                .with_oldest_first(oldest_first);
            let peer = PeerId::random();
            let (tx, _rx) = async_channel::bounded(1024);
            waggle.senders.insert(peer, tx);
            // The peer holds every piece of all three proofs; this host holds none.
            let mut all = Bitmap::default();
            (0..4).for_each(|i| all.set(i));
            let start = Instant::now() - Duration::from_secs(1);
            for (i, key) in [older, newer, other].into_iter().enumerate() {
                waggle.proof(key).unwrap();
                let proof = waggle.proofs.get_mut(&key).unwrap();
                proof.registered = start + Duration::from_millis(i as u64);
                proof.peers.entry(peer).or_default().has = Some(all);
                proof.pull_at = Some(start);
            }
            let requests =
                |w: &ProofWaggle| [older, newer, other].map(|key| w.proofs[&key].requests);
            waggle.drive();
            // Another committee's proof never waits; the newer proof of this one does.
            assert_eq!(requests(&waggle), [1, u64::from(!oldest_first), 1]);
            // Once the older proof is complete the newer one takes its turn.
            waggle.proofs.get_mut(&older).unwrap().received = 4;
            waggle.drive();
            assert_eq!(requests(&waggle)[1], 1);
        }
    }

    #[test]
    fn ordered_pushes_relay_only_the_first_unfinished_proof_of_a_committee() {
        let older = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let newer = ProofKey {
            subnet: 1,
            producer: 3,
        };
        let (root, chunks) = pieces(newer, &[7; 64], 4);
        for ordered in [false, true] {
            let mut waggle = ProofWaggle::new(9, 42, 4, 64, b"t".to_vec(), [older, newer])
                .with_ordered_pushes(ordered);
            let from = PeerId::random();
            let id = ConnectionId::new_unchecked(1);
            let link = |sender| Link {
                id,
                receiving: true,
                sender,
            };
            waggle.links.insert(from, link(None));
            // Two peers to push to; keep the receivers so the channels stay open.
            let receivers: Vec<_> = (0..2)
                .map(|_| {
                    let (tx, rx) = async_channel::bounded(1024);
                    waggle.senders.insert(PeerId::random(), tx);
                    rx
                })
                .collect();
            // This host heard of the older proof first and holds none of it.
            waggle.proof(older).unwrap();
            let mut deliver = |w: &mut ProofWaggle, signer, piece: &Piece| {
                w.on_topic(TopicEvent::Pieces {
                    peer_id: from,
                    connection_id: id,
                    pieces: chunk(signer, root, piece),
                });
            };
            deliver(&mut waggle, Some(3), &chunks[0]);
            assert!(waggle.is_turn(older) && !waggle.is_turn(newer));
            assert_eq!(waggle.proofs[&newer].slots[0].pushes > 0, !ordered);
            // Once the older proof is complete the newer one is pushed on again.
            waggle.proofs.get_mut(&older).unwrap().received = 4;
            assert!(waggle.is_turn(newer));
            deliver(&mut waggle, None, &chunks[1]);
            assert!(waggle.proofs[&newer].slots[1].pushes > 0);
            drop(receivers);
        }
    }

    /// An inventory from a peer that holds nothing and asks for piece `index`.
    fn request(key: ProofKey, index: usize) -> ObjectPieces {
        ObjectPieces {
            object_id: codec().serialize(&key).unwrap(),
            metadata: Some(vec![0, 1 << index]),
            pieces: None,
        }
    }

    #[test]
    fn a_withholder_advertises_its_pieces_but_sends_none() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (root, chunks) = pieces(key, &[7; 64], 4);
        let now = Instant::now();
        for withhold in [false, true] {
            let mut proof = Proof::new(
                key,
                node_keypair(2).public(),
                4,
                now,
                false,
                DEFAULT_FANOUT,
                DEFAULT_PUSH_WINDOW,
            );
            proof.withhold = withhold;
            let asker = PeerId::random();
            let (tx, rx) = async_channel::bounded(1024);
            let senders = BTreeMap::from([(asker, tx)]);
            let mut rng = StdRng::seed_from_u64(9);
            // A piece arrives inside the push window: a relay pushes it on, a withholder does not.
            let from = PeerId::random();
            proof.receive(
                from,
                chunk(Some(2), root, &chunks[0]),
                &senders,
                64,
                now,
                &mut rng,
            );
            assert_eq!(proof.slots[0].pushes > 0, !withhold);
            // A piece that arrives after the window is pushed by neither.
            let late = now + Duration::from_secs(1);
            proof.receive(
                from,
                chunk(None, root, &chunks[1]),
                &senders,
                64,
                late,
                &mut rng,
            );
            assert_eq!(proof.slots[1].pushes, 0);
            // The peer asks for that piece: only a relay answers.
            proof.receive(asker, request(key, 1), &senders, 64, late, &mut rng);
            assert_eq!(proof.slots[1].replies, u32::from(!withhold));
            // Either way the peer is told which pieces this host holds.
            while rx.try_recv().is_ok() {}
            proof.peers.get_mut(&asker).unwrap().announced = None;
            proof.announce(&senders, now);
            let inventory = rx.try_recv().unwrap();
            assert!(inventory.pieces.is_none());
            assert_eq!(inventory.metadata.unwrap()[0], 0b11);
        }
    }

    #[test]
    fn a_request_sent_again_after_its_timeout_is_counted() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let now = Instant::now();
        let mut proof = Proof::new(
            key,
            node_keypair(2).public(),
            4,
            now,
            false,
            DEFAULT_FANOUT,
            DEFAULT_PUSH_WINDOW,
        );
        let peer = PeerId::random();
        let (tx, _rx) = async_channel::bounded(1024);
        let senders = BTreeMap::from([(peer, tx)]);
        let mut rng = StdRng::seed_from_u64(9);
        // The peer advertises every piece and answers nothing.
        let mut all = Bitmap::default();
        (0..4).for_each(|i| all.set(i));
        proof.peers.entry(peer).or_default().has = Some(all);
        let timeout = Duration::from_millis(550);
        proof.pull(&senders, now, timeout, &mut rng);
        assert_eq!((proof.requests, proof.request_timeouts), (1, 0));
        // Before the timeout the request stands; after it the piece is asked for again.
        proof.pull(&senders, now + timeout / 2, timeout, &mut rng);
        assert_eq!((proof.requests, proof.request_timeouts), (1, 0));
        proof.pull(&senders, now + timeout, timeout, &mut rng);
        assert_eq!((proof.requests, proof.request_timeouts), (2, 1));
        // The expired request is counted once, however often the host looks again.
        proof.pull(&senders, now + timeout + timeout / 2, timeout, &mut rng);
        assert_eq!((proof.requests, proof.request_timeouts), (2, 1));
    }

    #[test]
    fn inventories_reject_values_outside_the_chunk_roster() {
        assert!(Bitmap::decode(&[4], 2).is_none());
        assert!(Bitmap::decode(&[0, 1], 2).is_none());
        assert!(Bitmap::decode(&[3], 2)
            .unwrap()
            .includes(Bitmap::decode(&[1], 2).unwrap()));
    }
}
