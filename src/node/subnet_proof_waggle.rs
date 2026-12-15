//! Proof-specific policy on top of Waggle's per-topic subscription streams.
//!
//! Like ec-sim's Lighthouse payload port, mutually subscribed peers exchange
//! inventories, eagerly push to a small set of peers, and pull missing chunks.
//! The producer builds a Merkle tree over the chunks and signs only its root. Every
//! chunk message carries the chunk's Merkle path, which leads to that root. The root
//! signature goes along only while the peer may lack it: once a peer has received or
//! advertised a chunk, or we have queued it a signed one, the path alone is enough.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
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

use super::rs_code::Code;
use super::subnet_proof_run::{codec, ROUND_SUBNETS};
use super::subnet_proofs::{
    pieces, sign_commitment, Commitment, Piece, ProofKey, Root, COMMITMENT_SIGNATURE_BYTES,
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
/// Chunks of a proof requested from one peer at a time (EIP-8529 `MAX_REQUESTS_PER_PEER`).
pub(crate) const DEFAULT_MAX_REQUESTS_PER_PEER: usize = 1;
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

    fn union(mut self, other: Self) -> Self {
        self.0.iter_mut().zip(other.0).for_each(|(a, b)| *a |= b);
        self
    }

    /// Whether every one of the first `count` bits is set.
    fn all(self, count: usize) -> bool {
        (0..count).all(|i| self.get(i))
    }

    fn count(self) -> usize {
        self.0.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Whether these chunks give the whole proof: all `count` of them, or with erasure
    /// coding any `required` of them.
    fn enough(self, count: usize, required: usize) -> bool {
        if required < count {
            self.count() >= required
        } else {
            self.all(count)
        }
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

/// Caps on a host's outstanding chunk requests: requested, not yet received and not yet
/// timed out, across all proofs. `None` is no cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RequestCaps {
    /// Outstanding requests in total.
    pub(crate) total: Option<usize>,
    /// Outstanding requests to any one peer, on top of one per peer and proof.
    pub(crate) per_peer: Option<usize>,
}

impl RequestCaps {
    fn active(&self) -> bool {
        self.total.is_some() || self.per_peer.is_some()
    }
}

/// What a capped host may still request in one drive tick.
struct Budget {
    /// Requests left before the total cap.
    left: usize,
    per_peer: usize,
    /// Outstanding requests per peer.
    outstanding: BTreeMap<PeerId, usize>,
}

impl Budget {
    fn new(caps: RequestCaps, total: usize, outstanding: BTreeMap<PeerId, usize>) -> Self {
        Self {
            left: caps
                .total
                .map_or(usize::MAX, |cap| cap.saturating_sub(total)),
            per_peer: caps.per_peer.unwrap_or(usize::MAX),
            outstanding,
        }
    }

    fn peer_open(&self, peer: &PeerId) -> bool {
        self.outstanding.get(peer).copied().unwrap_or(0) < self.per_peer
    }

    fn take(&mut self, peer: PeerId) {
        self.left = self.left.saturating_sub(1);
        *self.outstanding.entry(peer).or_default() += 1;
    }
}

#[derive(Default)]
struct PeerProof {
    has: Option<Bitmap>,
    announced: Option<Bitmap>,
    sent: Bitmap,
    pushes: usize,
    /// The peer sent us a valid chunk, so it holds the signed root.
    received_from: bool,
    /// The valid chunks the peer sent us.
    received: Bitmap,
    /// A chunk with the signature is queued to the peer on its current stream.
    signature_sent: bool,
}

impl PeerProof {
    /// The chunks the peer is known to hold: it announced them, we sent them to it, or it
    /// sent them to us (Lighthouse's `known_chunks`, EIP-8529's per-peer knowledge).
    fn known(&self) -> Bitmap {
        self.has
            .unwrap_or_default()
            .union(self.sent)
            .union(self.received)
    }

    /// A peer that holds, sent or was sent a valid chunk has verified the root signature
    /// and keeps it for the life of the proof.
    fn needs_signature(&self) -> bool {
        !self.signature_sent
            && !self.received_from
            && self.has.unwrap_or_default() == Bitmap::default()
    }
}

/// The chunk with its Merkle path, followed by the root signature if the peer needs it.
#[cfg(test)]
fn encode_chunk(piece: &[u8], signature: Option<&[u8]>) -> Vec<u8> {
    encode_chunk_padded(piece, signature, 0)
}

/// As `encode_chunk`, with `padding` zero bytes after the signature, so that the header
/// has the size of another client's: the rest of a header (the aggregate, the aggregator
/// index, the root) is not modelled.
fn encode_chunk_padded(piece: &[u8], signature: Option<&[u8]>, padding: usize) -> Vec<u8> {
    let header = signature.map_or(0, |s| s.len() + padding);
    let mut bytes = Vec::with_capacity(piece.len() + header);
    bytes.extend_from_slice(piece);
    if let Some(signature) = signature {
        bytes.extend_from_slice(signature);
        bytes.resize(piece.len() + header, 0);
    }
    bytes
}

/// Splits a chunk message into the piece, its encoding and the signature, which is
/// either absent or of the full size, followed by `padding` zero bytes.
fn decode_chunk(encoded: &[u8], padding: usize) -> Option<(Piece, &[u8], &[u8])> {
    let mut signature = encoded;
    let piece = codec()
        .allow_trailing_bytes()
        .deserialize_from(&mut signature)
        .ok()?;
    let body = &encoded[..encoded.len() - signature.len()];
    if signature.is_empty() {
        return Some((piece, body, signature));
    }
    (signature.len() == COMMITMENT_SIGNATURE_BYTES + padding
        && signature[COMMITMENT_SIGNATURE_BYTES..]
            .iter()
            .all(|&b| b == 0))
    .then(|| (piece, body, &signature[..COMMITMENT_SIGNATURE_BYTES]))
}

/// The bytes of an unsigned LEB128 varint holding `value`.
fn varint_len(value: usize) -> usize {
    (usize::BITS - value.max(1).leading_zeros()).div_ceil(7) as usize
}

/// One protobuf `bytes` field of `len` bytes: tag, length and the bytes.
fn field_len(len: usize) -> usize {
    1 + varint_len(len) + len
}

/// The bytes Waggle writes for an `ObjectPieces` message: the protobuf message and its
/// varint length prefix.
fn message_len(object_id: usize, metadata: Option<usize>, pieces: Option<usize>) -> usize {
    let body = field_len(object_id) + metadata.map_or(0, field_len) + pieces.map_or(0, field_len);
    varint_len(body) + body
}

/// How a host's WOOF messages are built and which optional rules it follows. The default
/// is the behaviour of runs that predate these options.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WireOptions {
    /// Object ids are padded with zero bytes to this length; 0 leaves them unpadded.
    pub(crate) object_id_bytes: usize,
    /// Zero bytes after the root signature, so a header has another client's size.
    pub(crate) header_padding: usize,
    /// EIP-8529 (1a7fbdc): omit an announcement to a peer known to hold every chunk.
    pub(crate) skip_complete_peers: bool,
    /// Stricter (reverted EIP-8529 draft, bb18399): omit an announcement to a peer known to
    /// hold every chunk in our `have`.
    pub(crate) skip_covering_peers: bool,
    /// Push a chunk only to peers not known to hold it, counting the chunks they sent us,
    /// as Lighthouse does; otherwise a relay may push a chunk back to the peer it came from.
    pub(crate) push_skips_received: bool,
    /// Count messages and bytes by type, per proof and per `SERIES_BUCKET`.
    pub(crate) stats: bool,
    /// Which peers each announcement round of a proof goes to.
    pub(crate) announce: AnnounceMode,
    /// Time between announcement rounds, which is also the wait from a relay's first new
    /// chunk to its first round; zero means `ANNOUNCE_INTERVAL`.
    pub(crate) announce_interval: Duration,
}

impl WireOptions {
    fn round_interval(&self) -> Duration {
        if self.announce_interval.is_zero() {
            ANNOUNCE_INTERVAL
        } else {
            self.announce_interval
        }
    }
}

/// Which peers a host announces a proof's `have` to, one round per `ANNOUNCE_INTERVAL`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum AnnounceMode {
    /// After `have` changed, every peer that has not been told the current `have`.
    #[default]
    All,
    /// Every round, at most this many peers not yet told the current `have`, taken in
    /// turn from a random first peer per proof; rounds stop once every peer has been told.
    Stale(usize),
}

/// Whether an announcement of `have` to a peer in `state` is omitted under `wire`'s rules.
/// With erasure coding a peer known to hold `required` chunks counts as holding every chunk.
fn omits(
    wire: WireOptions,
    state: &PeerProof,
    have: Bitmap,
    count: usize,
    required: usize,
) -> bool {
    let known = state.known();
    (wire.skip_complete_peers && known.enough(count, required))
        || (wire.skip_covering_peers && known.includes(have))
}

/// Width of the time buckets of the per-type byte series.
pub(crate) const SERIES_BUCKET: Duration = Duration::from_millis(100);
/// Byte series by message type, in this order.
pub(crate) const SERIES_KINDS: [&str; 5] = ["announcement", "request", "push", "serve", "header"];

/// A host's WOOF messages by type, as encoded on the Waggle stream. A chunk message's
/// bytes are split: the header (signature and padding) counts as `header_bytes`, an
/// announcement it carries as `piggybacked_announcement_bytes`, the rest as a pushed or a
/// served chunk.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct WireStats {
    pub(crate) announcements: u64,
    pub(crate) announcement_bytes: u64,
    /// Announcements omitted because the peer was known to hold every chunk.
    pub(crate) announcements_skipped: u64,
    pub(crate) piggybacked_announcements: u64,
    pub(crate) piggybacked_announcement_bytes: u64,
    pub(crate) requests: u64,
    pub(crate) request_bytes: u64,
    pub(crate) pushed_chunks: u64,
    pub(crate) pushed_chunk_bytes: u64,
    pub(crate) served_chunks: u64,
    pub(crate) served_chunk_bytes: u64,
    pub(crate) headers: u64,
    pub(crate) header_bytes: u64,
}

impl WireStats {
    fn add(&mut self, other: &Self) {
        self.announcements += other.announcements;
        self.announcement_bytes += other.announcement_bytes;
        self.announcements_skipped += other.announcements_skipped;
        self.piggybacked_announcements += other.piggybacked_announcements;
        self.piggybacked_announcement_bytes += other.piggybacked_announcement_bytes;
        self.requests += other.requests;
        self.request_bytes += other.request_bytes;
        self.pushed_chunks += other.pushed_chunks;
        self.pushed_chunk_bytes += other.pushed_chunk_bytes;
        self.served_chunks += other.served_chunks;
        self.served_chunk_bytes += other.served_chunk_bytes;
        self.headers += other.headers;
        self.header_bytes += other.header_bytes;
    }
}

/// Why a chunk is sent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkKind {
    Push,
    Serve,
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
    /// Most chunks of this proof requested from one peer at a time (EIP-8529
    /// `MAX_REQUESTS_PER_PEER`).
    max_requests_per_peer: usize,
    /// This host aggregates in the proof's round: up to this many chunks per peer while
    /// `now` is before the instant (its own last release of the round).
    aggregator_boost: Option<(usize, Instant)>,
    /// When this host sent its first request for a chunk of the proof.
    first_request: Option<Instant>,
    first_chunk: Option<Instant>,
    producer: bool,
    have: Bitmap,
    received: usize,
    slots: Vec<Slot>,
    peers: BTreeMap<PeerId, PeerProof>,
    announce_at: Option<Instant>,
    /// `AnnounceMode::Stale`: the last peer told, where the next round starts.
    announce_cursor: Option<PeerId>,
    pull_at: Option<Instant>,
    wire: WireOptions,
    /// Start of the per-type byte series.
    origin: Instant,
    stats: WireStats,
    /// Bytes by `SERIES_KINDS` per `SERIES_BUCKET` since `origin`.
    series: BTreeMap<u64, [u64; 5]>,
    /// Erasure coding: the chunks are the `n` shards of a code, and any `k` of them
    /// rebuild the proof. `None`: every chunk is needed.
    code: Option<Arc<Code>>,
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
            max_requests_per_peer: DEFAULT_MAX_REQUESTS_PER_PEER,
            aggregator_boost: None,
            first_request: None,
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
            announce_cursor: None,
            pull_at: None,
            wire: WireOptions::default(),
            origin: now,
            stats: WireStats::default(),
            series: BTreeMap::new(),
            code: None,
        }
    }

    /// Chunks that give the whole proof: every chunk, or `k` with erasure coding.
    fn required(&self) -> usize {
        self.code.as_ref().map_or(self.slots.len(), |code| code.k())
    }

    /// Erasure coding: rebuilds the proof from the `k` chunks held, codes it again and
    /// checks the Merkle root of all `n` chunks against the signed root, then holds the
    /// chunks it lacked. They are announced and served, never pushed. Whether it held.
    fn rebuild(&mut self, now: Instant) -> bool {
        let (Some(code), Some(root)) = (self.code.clone(), self.commitment.root()) else {
            return false;
        };
        let held: Vec<Piece> = self
            .slots
            .iter()
            .filter_map(|slot| codec().deserialize(slot.piece.as_ref()?).ok())
            .collect();
        let shards: Vec<(usize, &[u8])> = held.iter().map(|p| (p.index, &p.data[..])).collect();
        let Some(data) = code.reconstruct(&shards) else {
            return false;
        };
        let (rebuilt, chunks) = pieces(self.key, &code.code_shards(data), self.slots.len());
        if rebuilt != root {
            return false;
        }
        for piece in chunks {
            if !self.have.get(piece.index) {
                let body = codec().serialize(&piece).expect("piece encodes");
                self.insert(piece.index, body, now);
            }
        }
        true
    }

    fn insert(&mut self, index: usize, piece: Vec<u8>, now: Instant) -> bool {
        debug_assert!(!self.have.get(index));
        self.slots[index].piece = Some(piece);
        self.slots[index].requested = None;
        self.have.set(index);
        self.received += 1;
        self.first_chunk.get_or_insert(now);
        self.announce_at.get_or_insert(now + self.wire.round_interval());
        self.received == self.slots.len()
    }

    fn send(
        &mut self,
        peer: PeerId,
        sender: &PieceSender,
        chunk: Option<usize>,
        request: Option<usize>,
    ) -> bool {
        self.send_chunk(peer, sender, chunk.map(|i| (i, ChunkKind::Push)), request)
    }

    fn send_chunk(
        &mut self,
        peer: PeerId,
        sender: &PieceSender,
        chunk: Option<(usize, ChunkKind)>,
        request: Option<usize>,
    ) -> bool {
        let count = self.slots.len();
        let required = self.required();
        let (have, wire) = (self.have, self.wire);
        let state = self.peers.entry(peer).or_default();
        // An empty inventory says nothing: every peer on the topic is assumed to want the proof.
        let mut announce = state.announced.unwrap_or_default() != have || request.is_some();
        // EIP-8529: a peer known to hold every chunk has nothing to request or push. It is
        // counted as told, so that each omitted announcement is counted once.
        let skipped = announce && request.is_none() && omits(wire, state, have, count, required);
        if skipped {
            announce = false;
            state.announced = Some(self.have);
            self.stats.announcements_skipped += 1;
        }
        let (chunk, kind) = (chunk.map(|(i, _)| i), chunk.map(|(_, kind)| kind));
        if !announce && chunk.is_none() {
            return true;
        }
        let metadata = announce.then(|| {
            let n = count.div_ceil(8);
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
            encode_chunk_padded(
                self.slots[i].piece.as_ref().expect("held piece"),
                sign.then(|| self.commitment.signature().expect("held chunks are signed")),
                self.wire.header_padding,
            )
        });
        let sizes = (
            self.object_id.len(),
            metadata.as_ref().map(Vec::len),
            pieces.as_ref().map(Vec::len),
        );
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
        if self.wire.stats {
            let header = if sign {
                COMMITMENT_SIGNATURE_BYTES + self.wire.header_padding
            } else {
                0
            };
            self.record(sizes, request.is_some(), kind, header);
        }
        true
    }

    /// Counts a sent message of the given field sizes by type.
    fn record(
        &mut self,
        (object_id, metadata, pieces): (usize, Option<usize>, Option<usize>),
        request: bool,
        kind: Option<ChunkKind>,
        header: usize,
    ) {
        let total = message_len(object_id, metadata, pieces) as u64;
        let mut bytes = [0u64; 5];
        let stats = &mut self.stats;
        match kind {
            None if request => {
                stats.requests += 1;
                stats.request_bytes += total;
                bytes[1] = total;
            }
            None => {
                stats.announcements += 1;
                stats.announcement_bytes += total;
                bytes[0] = total;
            }
            Some(kind) => {
                let piggyback = metadata.map_or(0, field_len) as u64;
                let header = header as u64;
                let chunk = total - piggyback - header;
                if metadata.is_some() {
                    stats.piggybacked_announcements += 1;
                    stats.piggybacked_announcement_bytes += piggyback;
                }
                if header > 0 {
                    stats.headers += 1;
                    stats.header_bytes += header;
                }
                bytes[0] = piggyback;
                bytes[4] = header;
                if kind == ChunkKind::Push {
                    stats.pushed_chunks += 1;
                    stats.pushed_chunk_bytes += chunk;
                    bytes[2] = chunk;
                } else {
                    stats.served_chunks += 1;
                    stats.served_chunk_bytes += chunk;
                    bytes[3] = chunk;
                }
            }
        }
        let bucket = (Instant::now()
            .saturating_duration_since(self.origin)
            .as_millis()
            / SERIES_BUCKET.as_millis()) as u64;
        let slot = self.series.entry(bucket).or_default();
        slot.iter_mut().zip(bytes).for_each(|(sum, b)| *sum += b);
    }

    fn announce(&mut self, senders: &Senders, now: Instant, rng: &mut StdRng) {
        self.announce_at = None;
        match self.wire.announce {
            AnnounceMode::All => {
                for (&peer, sender) in senders {
                    if !self.send(peer, sender, None, None) {
                        self.announce_at = Some(now + QUEUE_RETRY);
                    }
                }
            }
            AnnounceMode::Stale(n) => self.announce_stale(senders, now, n, rng),
        }
    }

    fn announce_stale(&mut self, senders: &Senders, now: Instant, n: usize, rng: &mut StdRng) {
        // Each proof starts its turns at a random peer, so the same peers are not told
        // first about every proof.
        if self.announce_cursor.is_none() {
            self.announce_cursor = senders
                .keys()
                .copied()
                .collect::<Vec<_>>()
                .choose(rng)
                .copied();
        }
        let count = self.slots.len();
        let required = self.required();
        let have = self.have;
        let stale = |proof: &Self, peer: &PeerId| {
            proof
                .peers
                .get(peer)
                .and_then(|s| s.announced)
                .unwrap_or_default()
                != have
        };
        // Peers in turn, starting after the last one told.
        let start = self.announce_cursor;
        let (after, before): (Vec<_>, Vec<_>) = senders
            .iter()
            .map(|(&p, s)| (p, s))
            .partition(|(p, _)| start.is_some_and(|last| *p > last));
        let mut told = 0;
        for (peer, sender) in after.into_iter().chain(before) {
            if told == n {
                break;
            }
            if !stale(self, &peer) {
                continue;
            }
            // A peer an omission rule passes over gets no message; `send` counts it as skipped.
            let free = self
                .peers
                .get(&peer)
                .is_some_and(|s| omits(self.wire, s, have, count, required));
            if self.send(peer, sender, None, None) && !free {
                told += 1;
                self.announce_cursor = Some(peer);
            }
        }
        if senders.keys().any(|p| stale(self, p)) {
            self.announce_at = Some(now + self.wire.round_interval());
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
        // Erasure coding: a peer known to hold the chunks that rebuild the proof is not
        // pushed more (Prysm's `--woof-ec`).
        let enough = self.code.as_ref().map(|code| code.k());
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
                            && !(self.wire.push_skips_received && state.received.get(i))
                            && enough.is_none_or(|k| state.known().count() < k)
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

    /// Requests missing pieces, the rarest first, at most `max_requests_per_peer` of this
    /// proof outstanding to any one peer. A piece goes to a peer other than the one its last
    /// request timed out on, then to the peer with the fewest of this proof's requests
    /// outstanding (ties in random order).
    fn pull(&mut self, senders: &Senders, now: Instant, timeout: Duration, rng: &mut StdRng) {
        self.pull_capped(senders, now, timeout, rng, None);
    }

    /// `pull` within `budget`, when the host caps its outstanding requests: no request once
    /// the total is spent, and none to a peer at its cap. A chunk a cap kept back is tried
    /// again on the next drive tick.
    fn pull_capped(
        &mut self,
        senders: &Senders,
        now: Instant,
        timeout: Duration,
        rng: &mut StdRng,
        mut budget: Option<&mut Budget>,
    ) {
        self.pull_at = None;
        if self.received == self.slots.len() {
            return;
        }
        let limit = match self.aggregator_boost {
            Some((boosted, until)) if now < until => boosted,
            _ => self.max_requests_per_peer,
        };
        // Outstanding requests of this proof per peer.
        let mut busy = BTreeMap::<PeerId, usize>::new();
        let open =
            |busy: &BTreeMap<PeerId, usize>, p: &PeerId| busy.get(p).copied().unwrap_or(0) < limit;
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
                *busy.entry(req.peer).or_default() += 1;
                self.pull_at = Some(self.pull_at.map_or(req.until, |at| at.min(req.until)));
            }
        }
        let mut providers = senders
            .iter()
            .filter_map(|(&peer, sender)| Some((peer, sender, self.peers.get(&peer)?.has?)))
            .collect::<Vec<_>>();
        providers.shuffle(rng);
        // A chunk some provider has was left unrequested because of a cap.
        let mut blocked = false;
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
                    .filter(|(p, _, have)| open(&busy, p) && have.get(i))
                    .count();
                let usable = match budget.as_deref() {
                    None => count,
                    Some(b) => providers
                        .iter()
                        .filter(|(p, _, have)| open(&busy, p) && have.get(i) && b.peer_open(p))
                        .count(),
                };
                if usable < count {
                    blocked = true;
                }
                (usable != 0).then_some((i, usable))
            })
            .collect::<Vec<_>>();
        missing.shuffle(rng);
        missing.sort_by_key(|&(_, count)| count);
        // Erasure coding: only the chunks still needed to rebuild the proof, counting the
        // requests outstanding (Prysm's `--woof-ec` with no request surplus).
        let mut room = self.code.as_ref().map(|code| {
            code.k()
                .saturating_sub(self.received + busy.values().sum::<usize>())
        });
        for (i, _) in missing {
            if room == Some(0) {
                break;
            }
            if budget.as_deref().is_some_and(|b| b.left == 0) {
                blocked = true;
                break;
            }
            let failed = self.slots[i].requested.map(|req| req.peer);
            let chosen = providers
                .iter()
                .filter(|(p, _, has)| {
                    open(&busy, p) && has.get(i) && budget.as_deref().is_none_or(|b| b.peer_open(p))
                })
                .min_by_key(|(p, _, _)| (Some(*p) == failed, busy.get(p).copied().unwrap_or(0)))
                .map(|&(peer, sender, _)| (peer, sender));
            // Peers taken by this round's earlier requests may have reached their cap.
            if chosen.is_none()
                && budget.is_some()
                && providers
                    .iter()
                    .any(|(p, _, has)| open(&busy, p) && has.get(i))
            {
                blocked = true;
            }
            if let Some((peer, sender)) = chosen {
                let at = if self.send(peer, sender, None, Some(i)) {
                    self.requests += 1;
                    self.first_request.get_or_insert(now);
                    if let Some(room) = room.as_mut() {
                        *room -= 1;
                    }
                    *busy.entry(peer).or_default() += 1;
                    if let Some(b) = budget.as_deref_mut() {
                        b.take(peer);
                    }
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
        if blocked {
            self.pull_at = Some(now);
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
            let Some((piece, body, signature)) = decode_chunk(&encoded, self.wire.header_padding)
            else {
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
                if !complete && self.code.is_some() && self.received >= self.required() {
                    complete = self.rebuild(now);
                    if !complete {
                        tracing::warn!(key = ?self.key, "erasure-coded proof failed to rebuild");
                    }
                }
                added = Some(index);
                self.nudge_pull(now);
            }
            // A peer that sends a valid chunk holds the signed root.
            let state = self.peers.entry(peer).or_default();
            state.received_from = true;
            state.received.set(index);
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
                                    if !self.send_chunk(
                                        peer,
                                        sender,
                                        Some((i, ChunkKind::Serve)),
                                        None,
                                    ) {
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
    /// Most chunks of a proof requested from one peer at a time.
    max_requests_per_peer: usize,
    /// Rounds in which this host aggregates: chunks per peer for the round's proofs, and
    /// per round the instant of its own last release, when that limit ends.
    aggregator_windows: Option<(usize, BTreeMap<u32, Instant>)>,
    /// This host holds proofs back: it advertises and requests pieces but sends none.
    withhold: bool,
    wire: WireOptions,
    /// Start of the per-type byte series.
    origin: Instant,
    rng: StdRng,
    keypair: Keypair,
    /// Proofs this host accepts, with the key that must sign each commitment.
    roster: BTreeMap<ProofKey, PublicKey>,
    links: BTreeMap<PeerId, Link>,
    /// Only links with both subscription streams open participate.
    senders: Senders,
    proofs: BTreeMap<ProofKey, Proof>,
    /// Caps on outstanding requests; with any cap, proofs are driven oldest first.
    caps: RequestCaps,
    /// Per `SERIES_BUCKET`, the most outstanding requests seen at a drive tick: in total,
    /// and to any one peer. `None` unless asked for.
    outstanding_series: Option<BTreeMap<u64, [usize; 2]>>,
    /// Erasure coding of every proof's chunks; `None`: every chunk is needed.
    code: Option<Arc<Code>>,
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
            max_requests_per_peer: DEFAULT_MAX_REQUESTS_PER_PEER,
            aggregator_windows: None,
            withhold: false,
            wire: WireOptions::default(),
            origin: Instant::now(),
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
            caps: RequestCaps::default(),
            outstanding_series: None,
            code: None,
        }
    }

    /// Erasure coding: the `count` chunks of a proof are the shards of a Reed-Solomon
    /// code, any `data_chunks` of which rebuild it; 0 leaves every chunk needed.
    pub(crate) fn with_erasure_coding(mut self, data_chunks: usize) -> Self {
        assert!(data_chunks < self.count, "fewer data chunks than chunks");
        self.code = (data_chunks > 0).then(|| Arc::new(Code::new(data_chunks, self.count)));
        self
    }

    /// Caps this host's outstanding requests. With any cap, proofs get their turn to
    /// request oldest first (by when this host heard of them).
    pub(crate) fn with_request_caps(mut self, caps: RequestCaps) -> Self {
        self.caps = caps;
        self
    }

    /// Records the outstanding requests per `SERIES_BUCKET`, see `outstanding_series`.
    pub(crate) fn with_outstanding_series(mut self, record: bool) -> Self {
        self.outstanding_series = record.then(BTreeMap::new);
        self
    }

    /// Outstanding requests at `now`: requested, no piece yet, not timed out, to a peer
    /// still linked. In total and per peer.
    fn outstanding(&self, now: Instant) -> (usize, BTreeMap<PeerId, usize>) {
        let mut per_peer = BTreeMap::new();
        let mut total = 0;
        for proof in self.proofs.values().filter(|p| p.received < p.slots.len()) {
            for req in proof.slots.iter().filter_map(|slot| slot.requested) {
                if req.until > now && self.senders.contains_key(&req.peer) {
                    total += 1;
                    *per_peer.entry(req.peer).or_default() += 1;
                }
            }
        }
        (total, per_peer)
    }

    /// Per `SERIES_BUCKET` from the series origin, the most outstanding requests seen at a
    /// drive tick in total (`total`) and to one peer (`max_peer`); `None` unless recorded.
    pub(super) fn outstanding_series(&self) -> Option<BTreeMap<&'static str, Vec<usize>>> {
        let series = self.outstanding_series.as_ref()?;
        let len = series.keys().next_back().map_or(0, |last| last + 1) as usize;
        let mut total = vec![0; len];
        let mut max_peer = vec![0; len];
        for (&bucket, &[t, m]) in series {
            total[bucket as usize] = t;
            max_peer[bucket as usize] = m;
        }
        Some(BTreeMap::from([("total", total), ("max_peer", max_peer)]))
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

    /// Requests at most `limit` chunks of a proof from one peer at a time instead of the
    /// default (EIP-8529 `MAX_REQUESTS_PER_PEER`, 1).
    pub(crate) fn with_max_requests_per_peer(mut self, limit: usize) -> Self {
        assert!(
            limit >= 1,
            "a host must be able to request a chunk from a peer"
        );
        self.max_requests_per_peer = limit;
        self
    }

    /// In each round of `windows` (round -> instant of this host's own last release that
    /// round), requests up to `limit` chunks of the round's proofs from one peer at a time
    /// until that instant. `limit` 0 or no window leaves every proof as it was.
    pub(crate) fn with_aggregator_windows(
        mut self,
        limit: usize,
        windows: BTreeMap<u32, Instant>,
    ) -> Self {
        self.aggregator_windows = (limit > 0 && !windows.is_empty()).then_some((limit, windows));
        self
    }

    /// Per proof this host heard of: when it first did, and when it first requested a
    /// chunk of it.
    pub(crate) fn timeline(&self) -> Vec<(ProofKey, Instant, Option<Instant>)> {
        self.proofs
            .values()
            .map(|p| (p.key, p.registered, p.first_request))
            .collect()
    }

    /// Makes this host a withholder: it takes part as any host does, advertising what it
    /// holds and requesting what it lacks, but never pushes a piece or answers a request.
    pub(crate) fn with_withholding(mut self, withhold: bool) -> Self {
        self.withhold = withhold;
        self
    }

    /// Builds messages and follows the optional rules as `wire` says; the byte series
    /// starts at `origin`.
    pub(crate) fn with_wire(mut self, wire: WireOptions, origin: Instant) -> Self {
        self.wire = wire;
        self.origin = origin;
        self
    }

    /// The object id of `key` on the wire.
    fn object_id(&self, key: ProofKey) -> Vec<u8> {
        let mut id = codec().serialize(&key).expect("proof key encodes");
        if self.wire.object_id_bytes > id.len() {
            id.resize(self.wire.object_id_bytes, 0);
        }
        id
    }

    /// The proof an object id names; padded ids must have the padded length and zeros.
    fn decode_object_id(&self, id: &[u8]) -> Option<ProofKey> {
        let key = codec()
            .serialize(&ProofKey {
                subnet: 0,
                producer: 0,
            })
            .ok()?
            .len();
        if self.wire.object_id_bytes > key {
            if id.len() != self.wire.object_id_bytes || id[key..].iter().any(|&b| b != 0) {
                return None;
            }
            return codec().deserialize(&id[..key]).ok();
        }
        codec().deserialize(id).ok()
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
        let max_requests_per_peer = self.max_requests_per_peer;
        let aggregator_boost = self
            .aggregator_windows
            .as_ref()
            .and_then(|(limit, windows)| {
                windows
                    .get(&(key.subnet / ROUND_SUBNETS))
                    .map(|&until| (*limit, until))
            });
        let (wire, origin, object_id) = (self.wire, self.origin, self.object_id(key));
        let code = self.code.clone();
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
            proof.max_requests_per_peer = max_requests_per_peer;
            proof.aggregator_boost = aggregator_boost;
            proof.withhold = withhold;
            proof.wire = wire;
            proof.origin = origin;
            proof.object_id = object_id;
            proof.code = code;
            proof
        }))
    }

    /// The bytes a producer cuts into chunks: the proof itself, or with erasure coding
    /// its `n` coded shards back to back.
    pub(crate) fn payload(&self, proof: Vec<u8>) -> Vec<u8> {
        match &self.code {
            Some(code) => code.code_bytes(&proof),
            None => proof,
        }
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
                let key = self.decode_object_id(&pieces.object_id)?;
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
        if !self.caps.active() {
            for proof in self.proofs.values_mut() {
                if proof.announce_at.is_some_and(|at| now >= at) {
                    proof.announce(&self.senders, now, &mut self.rng);
                }
                if proof.pull_at.is_some_and(|at| now >= at)
                    && turn.as_ref().is_none_or(|turn| turn.contains(&proof.key))
                {
                    proof.pull(&self.senders, now, timeout, &mut self.rng);
                }
            }
        } else {
            // Capped: the proofs this host heard of first spend the budget first.
            let (total, per_peer) = self.outstanding(now);
            let mut budget = Budget::new(self.caps, total, per_peer);
            let mut order = self
                .proofs
                .values()
                .map(|p| (p.registered, p.key))
                .collect::<Vec<_>>();
            order.sort();
            for (_, key) in order {
                let proof = self.proofs.get_mut(&key).expect("listed");
                if proof.announce_at.is_some_and(|at| now >= at) {
                    proof.announce(&self.senders, now, &mut self.rng);
                }
                if proof.pull_at.is_some_and(|at| now >= at)
                    && turn.as_ref().is_none_or(|turn| turn.contains(&proof.key))
                {
                    proof.pull_capped(
                        &self.senders,
                        now,
                        timeout,
                        &mut self.rng,
                        Some(&mut budget),
                    );
                }
            }
        }
        if self.outstanding_series.is_some() {
            let (total, per_peer) = self.outstanding(now);
            let max_peer = per_peer.values().copied().max().unwrap_or(0);
            let bucket = (now.saturating_duration_since(self.origin).as_millis()
                / SERIES_BUCKET.as_millis()) as u64;
            let slot = self
                .outstanding_series
                .as_mut()
                .expect("recorded")
                .entry(bucket)
                .or_default();
            slot[0] = slot[0].max(total);
            slot[1] = slot[1].max(max_peer);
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

    /// Messages and bytes by type over the proofs `keep` selects.
    pub(super) fn wire_stats(&self, keep: impl Fn(ProofKey) -> bool) -> WireStats {
        let mut stats = WireStats::default();
        for proof in self.proofs.values().filter(|p| keep(p.key)) {
            stats.add(&proof.stats);
        }
        stats
    }

    /// Bytes per `SERIES_BUCKET` by `SERIES_KINDS`, from the series origin to the last
    /// bucket with traffic.
    pub(super) fn wire_series(&self) -> BTreeMap<&'static str, Vec<u64>> {
        let mut total: BTreeMap<u64, [u64; 5]> = BTreeMap::new();
        for (&bucket, bytes) in self.proofs.values().flat_map(|p| &p.series) {
            let slot = total.entry(bucket).or_default();
            slot.iter_mut().zip(bytes).for_each(|(sum, b)| *sum += b);
        }
        let len = total.keys().next_back().map_or(0, |last| last + 1) as usize;
        SERIES_KINDS
            .iter()
            .enumerate()
            .map(|(kind, &name)| {
                let mut values = vec![0; len];
                for (&bucket, bytes) in &total {
                    values[bucket as usize] = bytes[kind];
                }
                (name, values)
            })
            .collect()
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
    /// A host that holds none of three proofs (one per committee, heard of in the order
    /// given) and `peers` peers that hold every piece of all three.
    fn capped_host(caps: RequestCaps, peers: usize) -> (ProofWaggle, [ProofKey; 3]) {
        // Heard of in this order, the reverse of the key order.
        let keys = [3, 2, 1].map(|subnet| ProofKey {
            subnet,
            producer: 7,
        });
        let mut waggle = ProofWaggle::new(9, 42, 4, 64, b"t".to_vec(), keys)
            .with_request_caps(caps)
            .with_outstanding_series(true);
        let mut all = Bitmap::default();
        (0..4).for_each(|i| all.set(i));
        let start = Instant::now() - Duration::from_secs(1);
        waggle.origin = start;
        let ids = (0..peers).map(|_| PeerId::random()).collect::<Vec<_>>();
        for &peer in &ids {
            let (tx, rx) = async_channel::bounded(1024);
            std::mem::forget(rx);
            waggle.senders.insert(peer, tx);
        }
        for (i, key) in keys.into_iter().enumerate() {
            waggle.proof(key).unwrap();
            let proof = waggle.proofs.get_mut(&key).unwrap();
            proof.registered = start + Duration::from_millis(i as u64);
            for &peer in &ids {
                proof.peers.entry(peer).or_default().has = Some(all);
            }
            proof.pull_at = Some(start);
        }
        (waggle, keys)
    }

    #[test]
    fn the_total_cap_goes_to_the_proofs_heard_of_first() {
        let requests =
            |w: &ProofWaggle, keys: [ProofKey; 3]| keys.map(|key| w.proofs[&key].requests);
        // Uncapped, each proof asks each of the three peers for one piece.
        let (mut free, keys) = capped_host(RequestCaps::default(), 3);
        free.drive();
        assert_eq!(requests(&free, keys), [3, 3, 3]);
        let capped = RequestCaps {
            total: Some(4),
            per_peer: None,
        };
        let (mut waggle, keys) = capped_host(capped, 3);
        waggle.drive();
        assert_eq!(requests(&waggle, keys), [3, 1, 0]);
        // The proof left out tries again on the next tick; nothing frees up yet.
        assert!(waggle.proofs[&keys[2]].pull_at.is_some());
        waggle.drive();
        assert_eq!(requests(&waggle, keys), [3, 1, 0]);
        // Once the first proof is complete its three requests no longer count.
        waggle.proofs.get_mut(&keys[0]).unwrap().received = 4;
        for slot in &mut waggle.proofs.get_mut(&keys[0]).unwrap().slots {
            slot.requested = None;
        }
        waggle.drive();
        assert_eq!(requests(&waggle, keys), [3, 3, 1]);
        assert_eq!(waggle.outstanding(Instant::now()).0, 4);
    }

    #[test]
    fn the_per_peer_cap_counts_requests_across_proofs() {
        let requests =
            |w: &ProofWaggle, keys: [ProofKey; 3]| keys.map(|key| w.proofs[&key].requests);
        // Uncapped, the one peer is asked for a piece of every proof at once.
        let (mut free, keys) = capped_host(RequestCaps::default(), 1);
        free.drive();
        assert_eq!(requests(&free, keys), [1, 1, 1]);
        let capped = RequestCaps {
            total: None,
            per_peer: Some(2),
        };
        let (mut waggle, keys) = capped_host(capped, 1);
        waggle.drive();
        assert_eq!(requests(&waggle, keys), [1, 1, 0]);
        assert!(waggle.proofs[&keys[2]].pull_at.is_some());
        // The series holds the most outstanding requests seen: two, both to the one peer.
        let series = waggle.outstanding_series().unwrap();
        assert_eq!(series["total"].last(), Some(&2));
        assert_eq!(series["max_peer"].last(), Some(&2));
        assert_eq!(series["total"].len(), 11);
    }

    #[test]
    fn outstanding_requests_are_recorded_only_when_asked() {
        let waggle = ProofWaggle::new(9, 42, 4, 64, b"t".to_vec(), []);
        assert!(waggle.outstanding_series().is_none());
        assert!(!waggle.caps.active());
    }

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
            proof.announce(&senders, now, &mut StdRng::seed_from_u64(1));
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
    fn a_peer_gets_at_most_max_requests_per_peer_of_a_proof_spread_by_fewest_outstanding() {
        // `pieces` pieces, `peers` peers that hold all of them and answer nothing; one pull.
        let pull = |limit: usize, pieces: usize, peers: usize| {
            let key = ProofKey {
                subnet: 1,
                producer: 2,
            };
            let now = Instant::now();
            let mut proof = Proof::new(
                key,
                node_keypair(2).public(),
                pieces,
                now,
                false,
                DEFAULT_FANOUT,
                DEFAULT_PUSH_WINDOW,
            );
            proof.max_requests_per_peer = limit;
            let mut all = Bitmap::default();
            (0..pieces).for_each(|i| all.set(i));
            let mut senders = BTreeMap::new();
            let mut receivers = Vec::new();
            for _ in 0..peers {
                let peer = PeerId::random();
                let (tx, rx) = async_channel::bounded(1024);
                receivers.push(rx);
                senders.insert(peer, tx);
                proof.peers.entry(peer).or_default().has = Some(all);
            }
            let mut rng = StdRng::seed_from_u64(9);
            proof.pull(&senders, now, Duration::from_millis(550), &mut rng);
            let mut per_peer = BTreeMap::<PeerId, usize>::new();
            for req in proof.slots.iter().filter_map(|slot| slot.requested) {
                *per_peer.entry(req.peer).or_default() += 1;
            }
            let mut counts = per_peer.into_values().collect::<Vec<_>>();
            counts.sort();
            (proof.requests, counts)
        };
        // One per peer and proof by default.
        assert_eq!(pull(DEFAULT_MAX_REQUESTS_PER_PEER, 8, 2), (2, vec![1, 1]));
        // Four: each peer is asked for four of the eight pieces at once.
        assert_eq!(pull(4, 8, 2), (8, vec![4, 4]));
        // Six pieces, three peers, a limit of four: spread two each, not four, two, none.
        assert_eq!(pull(4, 6, 3), (6, vec![2, 2, 2]));
        // Fewer pieces than room: every piece once.
        assert_eq!(pull(8, 4, 1), (4, vec![4]));
    }

    #[test]
    fn an_aggregator_requests_more_per_peer_only_until_its_own_release() {
        // Eight pieces, two peers that hold all of them and answer nothing; one pull at
        // `at`, with the aggregator limit 4 ending at `until`.
        let pull = |boost: Option<(usize, Duration)>, at: Duration| {
            let key = ProofKey {
                subnet: 1,
                producer: 2,
            };
            let now = Instant::now();
            let mut proof = Proof::new(
                key,
                node_keypair(2).public(),
                8,
                now,
                false,
                DEFAULT_FANOUT,
                DEFAULT_PUSH_WINDOW,
            );
            proof.aggregator_boost = boost.map(|(limit, until)| (limit, now + until));
            let mut all = Bitmap::default();
            (0..8).for_each(|i| all.set(i));
            let mut senders = BTreeMap::new();
            let mut receivers = Vec::new();
            for _ in 0..2 {
                let peer = PeerId::random();
                let (tx, rx) = async_channel::bounded(1024);
                receivers.push(rx);
                senders.insert(peer, tx);
                proof.peers.entry(peer).or_default().has = Some(all);
            }
            let mut rng = StdRng::seed_from_u64(9);
            assert_eq!(proof.first_request, None);
            proof.pull(&senders, now + at, Duration::from_millis(550), &mut rng);
            if proof.requests > 0 {
                assert_eq!(proof.first_request, Some(now + at));
            }
            proof.requests
        };
        let ms = Duration::from_millis;
        // No aggregator duty this round: one per peer.
        assert_eq!(pull(None, ms(0)), 2);
        // Before its own release: four per peer.
        assert_eq!(pull(Some((4, ms(600))), ms(0)), 8);
        assert_eq!(pull(Some((4, ms(600))), ms(599)), 8);
        // From its own release on: back to one.
        assert_eq!(pull(Some((4, ms(600))), ms(600)), 2);
    }

    #[test]
    fn aggregator_windows_apply_to_the_proofs_of_their_round() {
        let key = |subnet, producer| ProofKey { subnet, producer };
        let end = Instant::now() + Duration::from_millis(600);
        // The rule off, or no duty in any round: nothing changes.
        let off = |limit, windows| {
            ProofWaggle::new(1, 42, 8, 8 * 1024, b"t".to_vec(), Vec::new())
                .with_aggregator_windows(limit, windows)
                .aggregator_windows
                .is_none()
        };
        assert!(off(0, BTreeMap::from([(0, end)])));
        assert!(off(16, BTreeMap::new()));
        // A proof of a round with a window gets the limit and that round's end.
        let roster = [key(7, 3), key(7 + ROUND_SUBNETS, 3)];
        let mut waggle = ProofWaggle::new(1, 42, 8, 8 * 1024, b"t".to_vec(), roster)
            .with_aggregator_windows(16, BTreeMap::from([(1, end)]));
        assert_eq!(waggle.proof(roster[0]).unwrap().aggregator_boost, None);
        assert_eq!(
            waggle.proof(roster[1]).unwrap().aggregator_boost,
            Some((16, end))
        );
    }

    #[test]
    fn inventories_reject_values_outside_the_chunk_roster() {
        assert!(Bitmap::decode(&[4], 2).is_none());
        assert!(Bitmap::decode(&[0, 1], 2).is_none());
        assert!(Bitmap::decode(&[3], 2)
            .unwrap()
            .includes(Bitmap::decode(&[1], 2).unwrap()));
    }

    /// A relay of a 4-chunk proof that holds chunks 0 and 1, received from `from`, with the
    /// given wire options and one open stream to each of `peers`.
    fn relay_with(
        wire: WireOptions,
        peers: &[PeerId],
    ) -> (
        Proof,
        Senders,
        Vec<async_channel::Receiver<ObjectPieces>>,
        PeerId,
    ) {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (root, chunks) = pieces(key, &[7; 64], 4);
        let now = Instant::now();
        let mut proof = Proof::new(
            key,
            node_keypair(2).public(),
            4,
            now,
            false,
            DEFAULT_FANOUT,
            Duration::ZERO,
        );
        let mut senders = Senders::new();
        let mut receivers = Vec::new();
        for &peer in peers {
            let (tx, rx) = async_channel::bounded(1024);
            senders.insert(peer, tx);
            receivers.push(rx);
        }
        let from = PeerId::random();
        let mut rng = StdRng::seed_from_u64(9);
        proof.receive(
            from,
            chunk(Some(2), root, &chunks[0]),
            &senders,
            64,
            now,
            &mut rng,
        );
        proof.receive(
            from,
            chunk(None, root, &chunks[1]),
            &senders,
            64,
            now,
            &mut rng,
        );
        // Set after the chunks arrived: they were sent without the padding.
        proof.wire = wire;
        (proof, senders, receivers, from)
    }

    #[test]
    fn an_announcement_is_omitted_only_to_a_peer_known_to_hold_every_chunk() {
        let all = Bitmap::decode(&[0b1111], 4).unwrap();
        let same = Bitmap::decode(&[0b0011], 4).unwrap();
        for skip in [false, true] {
            let wire = WireOptions {
                skip_complete_peers: skip,
                stats: true,
                ..WireOptions::default()
            };
            let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
            let (mut proof, senders, receivers, _) = relay_with(wire, &peers);
            // Peer 0 announced every chunk; peer 1 announced only the chunks we hold, so it
            // still pushes to us; peer 2 holds every chunk by what it sent us and what we
            // sent it; peer 3 told us nothing.
            proof.peers.entry(peers[0]).or_default().has = Some(all);
            proof.peers.entry(peers[1]).or_default().has = Some(same);
            let state = proof.peers.entry(peers[2]).or_default();
            state.received = Bitmap::decode(&[0b0101], 4).unwrap();
            state.sent = Bitmap::decode(&[0b1010], 4).unwrap();
            proof.peers.entry(peers[3]).or_default();
            proof.announce(&senders, Instant::now(), &mut StdRng::seed_from_u64(1));
            let announced: Vec<bool> = receivers
                .iter()
                .map(|rx| {
                    let mut got = false;
                    while let Ok(message) = rx.try_recv() {
                        got |= message.pieces.is_none() && message.metadata.is_some();
                    }
                    got
                })
                .collect();
            assert_eq!(announced, vec![!skip, true, !skip, true], "skip {skip}");
            assert_eq!(proof.stats.announcements_skipped, if skip { 2 } else { 0 });
            assert_eq!(proof.stats.announcements, if skip { 2 } else { 4 });
            // Nothing changed since: a second round tells, and skips, nobody.
            proof.announce(&senders, Instant::now(), &mut StdRng::seed_from_u64(1));
            assert_eq!(proof.stats.announcements_skipped, if skip { 2 } else { 0 });
            assert!(receivers.iter().all(async_channel::Receiver::is_empty));
        }
    }

    /// Peers that got an announcement (a message with metadata and no chunk), drained.
    fn announced_to(receivers: &[async_channel::Receiver<ObjectPieces>]) -> Vec<bool> {
        receivers
            .iter()
            .map(|rx| {
                let mut got = false;
                while let Ok(message) = rx.try_recv() {
                    got |= message.pieces.is_none() && message.metadata.is_some();
                }
                got
            })
            .collect()
    }

    #[test]
    fn the_announce_interval_spaces_rounds_and_delays_a_relays_first_round() {
        assert_eq!(WireOptions::default().round_interval(), ANNOUNCE_INTERVAL);
        let interval = Duration::from_millis(200);
        let wire = WireOptions {
            announce: AnnounceMode::Stale(2),
            announce_interval: interval,
            ..WireOptions::default()
        };
        // We hold chunks 0 and 1 of 4; five peers have not been told.
        let peers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        let (mut proof, senders, _receivers, _) = relay_with(wire, &peers);
        let now = Instant::now();
        proof.announce(&senders, now, &mut StdRng::seed_from_u64(1));
        assert_eq!(proof.announce_at, Some(now + interval));
        // With no round pending, a new chunk starts the next round one interval later.
        proof.announce_at = None;
        let later = now + Duration::from_millis(30);
        proof.insert(2, vec![0; 8], later);
        assert_eq!(proof.announce_at, Some(later + interval));
    }

    #[test]
    fn stale_announcing_tells_at_most_n_untold_peers_per_round_in_turn() {
        for skip in [false, true] {
            let wire = WireOptions {
                announce: AnnounceMode::Stale(2),
                skip_complete_peers: skip,
                stats: true,
                ..WireOptions::default()
            };
            let peers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
            let (mut proof, senders, receivers, _) = relay_with(wire, &peers);
            let order: Vec<usize> = senders
                .keys()
                .map(|p| peers.iter().position(|q| q == p).unwrap())
                .collect();
            // The third peer in key order is complete: with the rule it is passed over.
            let complete = peers[order[2]];
            proof.peers.entry(complete).or_default().has =
                Some(Bitmap::decode(&[0b1111], 4).unwrap());
            let mut rng = StdRng::seed_from_u64(1);
            let now = Instant::now();
            let mut told = vec![0; 5];
            let mut rounds = 0;
            loop {
                proof.announce(&senders, now, &mut rng);
                rounds += 1;
                let got = announced_to(&receivers);
                assert!(got.iter().filter(|&&t| t).count() <= 2);
                for (i, t) in got.into_iter().enumerate() {
                    told[i] += usize::from(t);
                }
                if proof.announce_at.is_none() {
                    break;
                }
                assert_eq!(proof.announce_at, Some(now + ANNOUNCE_INTERVAL));
            }
            // Every stale peer is told exactly once, 2 per round, then rounds stop.
            let expected: Vec<usize> = (0..5)
                .map(|i| usize::from(!(skip && peers[i] == complete)))
                .collect();
            assert_eq!(told, expected, "skip {skip}");
            assert_eq!(rounds, if skip { 2 } else { 3 }, "skip {skip}");
            assert_eq!(proof.stats.announcements_skipped, u64::from(skip));
            // A new chunk makes every peer stale again; the next round resumes in turn.
            proof.have.set(2);
            proof.announce(&senders, now, &mut rng);
            assert_eq!(announced_to(&receivers).iter().filter(|&&t| t).count(), 2);
        }
    }

    #[test]
    fn stale_announcing_starts_each_proof_at_a_random_peer() {
        let wire = WireOptions {
            announce: AnnounceMode::Stale(1),
            ..WireOptions::default()
        };
        let peers: Vec<PeerId> = (0..8).map(|_| PeerId::random()).collect();
        let mut first = BTreeSet::new();
        for seed in 0..20 {
            let (mut proof, senders, receivers, _) = relay_with(wire, &peers);
            proof.announce(&senders, Instant::now(), &mut StdRng::seed_from_u64(seed));
            let told = announced_to(&receivers);
            assert_eq!(told.iter().filter(|&&t| t).count(), 1);
            first.insert(told.iter().position(|&t| t).unwrap());
        }
        assert!(first.len() > 3, "first peers told: {first:?}");
    }

    #[test]
    fn the_stricter_rule_omits_announcements_to_peers_known_to_hold_what_we_have() {
        // We hold chunks 0 and 1 of 4.
        let wire = WireOptions {
            skip_covering_peers: true,
            stats: true,
            ..WireOptions::default()
        };
        let peers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        let (mut proof, senders, receivers, _) = relay_with(wire, &peers);
        let bits = |b| Bitmap::decode(&[b], 4).unwrap();
        // Peer 0 announced exactly our chunks, peer 1 more, peer 2 only chunk 0; peer 3
        // sent us chunk 0 and announced chunk 1; peer 4 told us nothing.
        proof.peers.entry(peers[0]).or_default().has = Some(bits(0b0011));
        proof.peers.entry(peers[1]).or_default().has = Some(bits(0b0111));
        proof.peers.entry(peers[2]).or_default().has = Some(bits(0b0001));
        let state = proof.peers.entry(peers[3]).or_default();
        state.received = bits(0b0001);
        state.has = Some(bits(0b0010));
        proof.peers.entry(peers[4]).or_default();
        proof.announce(&senders, Instant::now(), &mut StdRng::seed_from_u64(1));
        assert_eq!(announced_to(&receivers), vec![false, false, true, false, true]);
        assert_eq!(proof.stats.announcements_skipped, 3);
        // A new chunk peer 1 lacks: now it is told too.
        proof.have.set(3);
        proof.announce(&senders, Instant::now(), &mut StdRng::seed_from_u64(1));
        assert_eq!(announced_to(&receivers), vec![true, true, true, true, true]);
    }

    #[test]
    fn a_request_goes_out_even_to_a_peer_known_to_hold_every_chunk() {
        let wire = WireOptions {
            skip_complete_peers: true,
            stats: true,
            ..WireOptions::default()
        };
        let peer = PeerId::random();
        let (mut proof, senders, receivers, _) = relay_with(wire, &[peer]);
        proof.peers.entry(peer).or_default().has = Some(Bitmap::decode(&[0b1111], 4).unwrap());
        proof.pull(
            &senders,
            Instant::now(),
            Duration::from_secs(1),
            &mut StdRng::seed_from_u64(1),
        );
        let message = receivers[0].try_recv().unwrap();
        assert_eq!(message.metadata.unwrap()[1].count_ones(), 1);
        assert_eq!(
            (proof.stats.requests, proof.stats.announcements_skipped),
            (1, 0)
        );
    }

    #[test]
    fn a_relay_pushes_a_chunk_back_to_its_sender_only_without_the_lighthouse_rule() {
        for skips in [false, true] {
            let wire = WireOptions {
                push_skips_received: skips,
                ..WireOptions::default()
            };
            // The sender is the only peer: without the rule it is pushed its own chunks.
            let key = ProofKey {
                subnet: 1,
                producer: 2,
            };
            let (root, chunks) = pieces(key, &[7; 64], 4);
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
            proof.wire = wire;
            let from = PeerId::random();
            let (tx, _rx) = async_channel::bounded(1024);
            let senders = BTreeMap::from([(from, tx)]);
            let mut rng = StdRng::seed_from_u64(9);
            proof.receive(
                from,
                chunk(Some(2), root, &chunks[0]),
                &senders,
                64,
                now,
                &mut rng,
            );
            assert_eq!(proof.slots[0].pushes, u8::from(!skips), "skips {skips}");
        }
    }

    #[test]
    fn wire_stats_split_messages_by_type_and_size() {
        // Object id 8, metadata 2: (1 + 1 + 8) + (1 + 1 + 2) = 14 bytes, and 1 of length.
        assert_eq!(message_len(8, Some(2), None), 15);
        // A 300-byte field needs a 2-byte length; the message is then 2 + 2 + 300 + 10.
        assert_eq!(message_len(8, None, Some(300)), 2 + 1 + 2 + 300 + 10);
        let wire = WireOptions {
            object_id_bytes: 48,
            header_padding: 207,
            stats: true,
            ..WireOptions::default()
        };
        let peer = PeerId::random();
        let (mut proof, senders, receivers, _) = relay_with(wire, &[peer]);
        proof.object_id.resize(48, 0);
        // A request from the peer for chunk 0 is served with the header.
        let mut asks = request(proof.key, 0);
        asks.object_id.resize(48, 0);
        proof.receive(
            peer,
            asks,
            &senders,
            64,
            Instant::now(),
            &mut StdRng::seed_from_u64(1),
        );
        let served = receivers[0].try_recv().unwrap();
        let header = COMMITMENT_SIGNATURE_BYTES + 207;
        let total = message_len(
            48,
            served.metadata.as_ref().map(Vec::len),
            served.pieces.as_ref().map(Vec::len),
        );
        let stats = &proof.stats;
        assert_eq!(
            (stats.served_chunks, stats.headers, stats.header_bytes),
            (1, 1, header as u64)
        );
        assert_eq!(
            stats.piggybacked_announcements,
            u64::from(served.metadata.is_some())
        );
        assert_eq!(
            stats.served_chunk_bytes + stats.header_bytes + stats.piggybacked_announcement_bytes,
            total as u64
        );
        // The series holds the same bytes.
        let series: u64 = proof.series.values().flatten().sum();
        assert_eq!(series, total as u64);
    }

    #[test]
    fn padded_ids_and_headers_are_read_back() {
        let key = ProofKey {
            subnet: 5,
            producer: 2,
        };
        let wire = WireOptions {
            object_id_bytes: 48,
            header_padding: 207,
            ..WireOptions::default()
        };
        let waggle =
            ProofWaggle::new(9, 1, 4, 64, b"t".to_vec(), [key]).with_wire(wire, Instant::now());
        let id = waggle.object_id(key);
        assert_eq!(id.len(), 48);
        assert_eq!(waggle.decode_object_id(&id), Some(key));
        assert_eq!(waggle.decode_object_id(&id[..8]), None);
        let mut bad = id.clone();
        bad[47] = 1;
        assert_eq!(waggle.decode_object_id(&bad), None);
        // Unpadded hosts read only unpadded ids, as before.
        let plain = ProofWaggle::new(9, 1, 4, 64, b"t".to_vec(), [key]);
        assert_eq!(plain.decode_object_id(&id[..8]), Some(key));
        assert_eq!(plain.decode_object_id(&id), None);
        // A padded header decodes to the signature; a wrong padding length does not.
        let (root, chunks) = pieces(key, &[7; 64], 4);
        let signature = sign_commitment(&node_keypair(2), key, root).unwrap();
        let body = codec().serialize(&chunks[0]).unwrap();
        let encoded = encode_chunk_padded(&body, Some(&signature), 207);
        assert_eq!(encoded.len(), body.len() + 2400 + 207);
        let (_, decoded_body, decoded) = decode_chunk(&encoded, 207).unwrap();
        assert_eq!((decoded_body, decoded), (&body[..], &signature[..]));
        assert!(decode_chunk(&encoded, 0).is_none());
        assert_eq!(encode_chunk_padded(&body, None, 207), body);
    }

    /// A 100-byte proof erasure coded into 8 chunks, any 4 of which rebuild it: the
    /// payload, the root and the chunks.
    fn coded_proof(key: ProofKey) -> (Vec<u8>, Root, Vec<Piece>) {
        let proof: Vec<u8> = (0..100u8).map(|b| b.wrapping_mul(37)).collect();
        let waggle = ProofWaggle::new(2, 1, 8, 8 * 25, b"t".to_vec(), [key]).with_erasure_coding(4);
        let payload = waggle.payload(proof);
        let (root, chunks) = pieces(key, &payload, 8);
        (payload, root, chunks)
    }

    fn coded_relay(key: ProofKey) -> Proof {
        let mut proof = Proof::new(
            key,
            node_keypair(2).public(),
            8,
            Instant::now(),
            false,
            DEFAULT_FANOUT,
            Duration::ZERO,
        );
        proof.code = Some(Arc::new(Code::new(4, 8)));
        proof
    }

    #[test]
    fn an_erasure_coded_proof_rebuilds_from_any_k_chunks_and_then_holds_every_chunk() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (payload, root, chunks) = coded_proof(key);
        assert_eq!(payload.len(), 8 * 25);
        for order in [[7, 2, 5, 6], [4, 5, 6, 7], [0, 1, 2, 3]] {
            let mut proof = coded_relay(key);
            let now = Instant::now();
            let mut rng = StdRng::seed_from_u64(9);
            let senders = BTreeMap::new();
            for (n, &i) in order.iter().enumerate() {
                let complete = proof.receive(
                    PeerId::random(),
                    chunk(Some(2), root, &chunks[i]),
                    &senders,
                    payload.len(),
                    now,
                    &mut rng,
                );
                assert_eq!(complete, n == 3, "{order:?} after {} chunks", n + 1);
            }
            // The chunks it computed are those the producer cut, byte for byte.
            assert_eq!(proof.received, 8);
            for (i, piece) in chunks.iter().enumerate() {
                assert!(proof.have.get(i));
                assert_eq!(
                    proof.slots[i].piece,
                    Some(codec().serialize(piece).unwrap())
                );
            }
            // A later copy of a computed chunk is a duplicate, not a conflict.
            let missing = (0..8).find(|i| !order.contains(i)).unwrap();
            assert!(!proof.receive(
                PeerId::random(),
                chunk(None, root, &chunks[missing]),
                &senders,
                payload.len(),
                now,
                &mut rng,
            ));
        }
    }

    #[test]
    fn with_erasure_coding_a_host_requests_only_the_chunks_it_still_needs() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (payload, root, chunks) = coded_proof(key);
        let mut proof = coded_relay(key);
        let now = Instant::now();
        let mut rng = StdRng::seed_from_u64(9);
        let mut all = Bitmap::default();
        (0..8).for_each(|i| all.set(i));
        let mut senders = BTreeMap::new();
        let mut receivers = Vec::new();
        for _ in 0..8 {
            let peer = PeerId::random();
            let (tx, rx) = async_channel::bounded(1024);
            receivers.push(rx);
            senders.insert(peer, tx);
            proof.peers.entry(peer).or_default().has = Some(all);
        }
        proof.receive(
            PeerId::random(),
            chunk(Some(2), root, &chunks[0]),
            &senders,
            payload.len(),
            now,
            &mut rng,
        );
        let timeout = Duration::from_millis(550);
        // Eight providers, one request each, but only 4 - 1 chunks are needed.
        proof.pull(&senders, now, timeout, &mut rng);
        assert_eq!(proof.requests, 3);
        // Nothing more while they are outstanding; after they time out, three again.
        proof.pull(
            &senders,
            now + Duration::from_millis(100),
            timeout,
            &mut rng,
        );
        assert_eq!(proof.requests, 3);
        proof.pull(&senders, now + timeout, timeout, &mut rng);
        assert_eq!((proof.requests, proof.request_timeouts), (6, 3));
    }

    #[test]
    fn with_erasure_coding_a_peer_known_to_hold_k_chunks_counts_as_complete() {
        let wire = WireOptions {
            skip_complete_peers: true,
            ..WireOptions::default()
        };
        let have = Bitmap::decode(&[0b0000_0011], 8).unwrap();
        let state = PeerProof {
            has: Bitmap::decode(&[0b1111_0000], 8),
            ..PeerProof::default()
        };
        // Four of eight chunks: complete with a 4-of-8 code, not without coding.
        assert!(omits(wire, &state, have, 8, 4));
        assert!(!omits(wire, &state, have, 8, 8));
        let three = PeerProof {
            has: Bitmap::decode(&[0b0111_0000], 8),
            ..PeerProof::default()
        };
        assert!(!omits(wire, &three, have, 8, 4));
    }

    #[test]
    fn with_erasure_coding_a_producer_does_not_push_to_a_peer_that_can_rebuild() {
        let key = ProofKey {
            subnet: 1,
            producer: 2,
        };
        let (payload, root, chunks) = coded_proof(key);
        let mut waggle =
            ProofWaggle::new(2, 42, 8, payload.len(), b"t".to_vec(), [key]).with_erasure_coding(4);
        let peers: Vec<PeerId> = (0..3).map(|_| PeerId::random()).collect();
        let receivers: Vec<_> = peers
            .iter()
            .map(|&peer| {
                let (tx, rx) = async_channel::bounded(1024);
                waggle.senders.insert(peer, tx);
                rx
            })
            .collect();
        // The first peer announced four chunks: it can rebuild the proof.
        waggle
            .proof(key)
            .unwrap()
            .peers
            .entry(peers[0])
            .or_default()
            .has = Bitmap::decode(&[0b0000_1111], 8);
        waggle.release(key, root, chunks).unwrap();
        assert_eq!(receivers[0].len(), 0);
        // The other two stop once sent the four chunks that rebuild it, as in Prysm, where a
        // chunk sent to a peer counts as held by it.
        assert_eq!((receivers[1].len(), receivers[2].len()), (4, 4));
    }
}
