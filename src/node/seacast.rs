//! SEACAST for committee proofs: gattaca-com/seacast-rs on its Waggle binding.
//!
//! The state machine is `seacast_core::SeacastNode`, the codec `seacast-codec` behind
//! `seacast_gossipsub::PayloadCodec`, the messages `seacast-waggle`. This file is the
//! host: links, timers, the claim a proof's chunks travel with, level 2.
//!
//! A proof is one group of the attached layout, as pq-silver and Lighthouse carry an
//! attestation aggregate: the codec compresses the body, cuts it at 16 KiB, Reed-Solomon
//! codes it at rate 1/2 and commits the chunks in a Merkle tree. `chunks` of the run's
//! settings is not used: the codec fixes the cut. There is no block to commit a proof's
//! group, so a chunk travels with a claim (`piecesMetadata` is `0x06 || claim`) while the
//! peer has not shown that it knows the group: the proof's key and its producer's
//! signature over the group key. A group is admitted on the first chunk whose claim
//! verifies, and a proof is held to the first group admitted for its key.
//!
//! A host keeps the first `K` chunks of a proof that reach it, rebuilds the proof from
//! them and forwards only those: it does not rebuild the other chunks, so it holds a
//! proof once and not twice (`Catalog::decode_at_k` is false, and level 2 is run here).
//! Any `K` chunks rebuild a proof, so one neighbour that holds it is enough. A producer
//! holds all `2K` of its own proof.
//!
//! Left out: pq-silver's ranking of the aggregates of one committee (it forwards one).
//! Every proof of the roster is forwarded, as the other arms forward it.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use libp2p::identity::PublicKey;
use libp2p::PeerId;
use seacast_codec::{build_group, snappy, ArcBufferPool, SnappyBlockCompressor};
use seacast_core::{
    Ask, Bitmap, BoundedDeferredStore, Bytes32, CapacityConfig, ChunkId, ChunkMsg, DecodeJob,
    DispatchOutcome, Domain, GroupId, GroupState, Have, InlineVec, Join, NodeConfig, NodeId,
    PeerId as Link, PenaltyReason, Policy, PreallocVec, QueueEntry, RuntimeEnv, SeacastNode, Shape,
    SourceOffers, SplitMix64, TimerEvent, TypeCodec, TypeId, TypeParams, ValidationResult,
    MAX_JOINED_TYPES,
};
use seacast_gossipsub::{Layout, PayloadCatalog, PayloadCodec, PayloadHost, TopicCatalogs};
use seacast_waggle::{write_entry, ControlMessage, FrameOut, Inbound, Message, WireTypes};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use waggle::handler::ObjectPieces;

use super::subnet_proofs::{
    sign_commitment, verify_commitment, ProofKey, COMMITMENT_SIGNATURE_BYTES,
};
use crate::network::swarm::node_keypair;

type Body = Arc<[u8]>;
type Chunk = ChunkMsg<Body>;
type Topics = TopicCatalogs<Host, PayloadCodec<ArcBufferPool, Body>>;

/// The topic's catalog, with one rule changed: at `K` chunks a group is complete as it
/// is. The node then neither claims the chunks it lacks nor asks the host to rebuild
/// them.
struct Catalog(Topics);

impl std::ops::Deref for Catalog {
    type Target = Topics;
    fn deref(&self) -> &Topics {
        &self.0
    }
}

impl std::ops::DerefMut for Catalog {
    fn deref_mut(&mut self) -> &mut Topics {
        &mut self.0
    }
}

impl TypeCodec<Body> for Catalog {
    fn shape(&self, chunk: &Chunk) -> Option<Shape> {
        self.0.shape(chunk)
    }
    fn check(&self, chunk: &Chunk) -> bool {
        TypeCodec::<Body>::check(&self.0, chunk)
    }
    fn check_proof(&mut self, chunk: &Chunk) -> ValidationResult {
        TypeCodec::<Body>::check_proof(&mut self.0, chunk)
    }
    fn header_id(&self, chunk: &Chunk) -> Bytes32 {
        self.0.header_id(chunk)
    }
    fn context<'a>(&self, chunk: &'a Chunk) -> &'a [u8] {
        self.0.context(chunk)
    }
    fn decode(
        &mut self,
        group: &GroupId,
        available: &[Chunk],
        shape: &Shape,
        out_rebuilt: &mut PreallocVec<Chunk>,
    ) -> Option<Body> {
        self.0.decode(group, available, shape, out_rebuilt)
    }
    fn wire_size(&self, chunk: &Chunk, first_of_group: bool) -> usize {
        self.0.wire_size(chunk, first_of_group)
    }
}

impl Domain for Catalog {
    fn authenticate(
        &mut self,
        group: &GroupId,
        header_id: &Bytes32,
        context: &[u8],
    ) -> ValidationResult {
        self.0.authenticate(group, header_id, context)
    }
    fn authenticable(&self, group: &GroupId) -> bool {
        self.0.authenticable(group)
    }
    fn deadline(&self, group: &GroupId, context: &[u8]) -> Option<f64> {
        self.0.deadline(group, context)
    }
}

impl Policy for Catalog {
    fn params(&self, t: TypeId) -> &TypeParams {
        self.0.params(t)
    }
    fn our_join(&self, t: TypeId) -> Join {
        self.0.our_join(t)
    }
    fn joined_types(&self) -> InlineVec<TypeId, MAX_JOINED_TYPES> {
        self.0.joined_types()
    }
    fn tiebreak(&self, chunk_id: &ChunkId, peer: Link) -> u64 {
        self.0.tiebreak(chunk_id, peer)
    }
    fn node_id(&self, peer: Link) -> NodeId {
        Policy::node_id(&self.0, peer)
    }
    fn decode_at_k(&self, _: &GroupId) -> bool {
        false
    }
}

const PROOF: TypeId = TypeId(0);
const WIRE: WireTypes = WireTypes::identity();
const LAYOUT: Layout = Layout::Attached;
/// `version || subnet || producer || signature`.
const CLAIM_VERSION: u8 = 1;
const CLAIM_BYTES: usize = 1 + 4 + 4 + COMMITMENT_SIGNATURE_BYTES;
/// Links a host keeps. The node's tables are sized by it once, so a link past it is
/// refused: the host logs an error and counts it (`Stats::links_refused`), and the
/// campaign's summary fails on a count that is not zero.
pub const MAX_LINKS: usize = 128;
/// Entries of one link's send queue. With `MAX_LINKS` it sets most of a host's memory,
/// which a run pays for every simulated host.
const QUEUE_ENTRIES: usize = 32;
/// One-chunk groups owed to one link. The node keeps room for them on every link.
const OWED_SINGLE: usize = 16;
/// `NodeConfig::iwant_window`, in seconds, where the core's default is 0.2. The core
/// scales it by 50 Mbit/s over the host's uplink where that is slower.
const ASK_WAIT: f64 = 1.0;
/// `NodeConfig::window_timeout`, in seconds, where the core's default is 0.5.
const WINDOW_TIMEOUT: f64 = 0.1;
/// `NodeConfig::r`, where the core's default is 2: the peers a source pushes a chunk
/// to, and a host not of the fast class as it relays. At 0 those push nothing: they
/// offer what they hold and are asked. A host whose uplink is busy with answers does
/// not also push.
const R: usize = 0;
/// `NodeConfig::r_fast`, where the core's default is 6: the peers a host of the fast
/// class pushes a chunk to as it relays. Wider, a chunk reaches a host from several
/// fast hosts at once and most copies come after the proof is complete.
const R_FAST: usize = 2;
/// The asks a host keeps open with one peer (`NodeConfig::max_asks_per_peer`, the core's
/// default being its largest group) are what that peer can send it before the host
/// would ask another: the peer's uplink over `ASK_WAIT`, in chunks, shared among the
/// peers it serves. The peer is taken to be of the slowest class and to serve 16 peers
/// at once, of the 26 links a host has here; a chunk is taken at the codec's cut,
/// without its path and frame head.
const ASK_PEER_UPLINK_BPS: f64 = 12e6;
const ASK_PEER_SERVES: f64 = 16.0;
const CHUNK_BYTES: f64 = 16.0 * 1024.0;

fn asks_per_peer() -> usize {
    let chunks = ASK_PEER_UPLINK_BPS * ASK_WAIT / (8.0 * CHUNK_BYTES);
    (chunks / ASK_PEER_SERVES).ceil().max(1.0) as usize
}
/// Messages of a peer kept from before its link is up, and the peers they are kept of.
const EARLY_MESSAGES: usize = 8;
const EARLY_PEERS: usize = 256;

fn claim_of(key: ProofKey, signature: &[u8]) -> Vec<u8> {
    let mut claim = Vec::with_capacity(CLAIM_BYTES);
    claim.push(CLAIM_VERSION);
    claim.extend_from_slice(&key.subnet.to_le_bytes());
    claim.extend_from_slice(&key.producer.to_le_bytes());
    claim.extend_from_slice(signature);
    claim
}

fn read_claim(claim: &[u8]) -> Option<(ProofKey, &[u8])> {
    if claim.len() != CLAIM_BYTES || claim[0] != CLAIM_VERSION {
        return None;
    }
    let key = ProofKey {
        subnet: u32::from_le_bytes(claim[1..5].try_into().ok()?),
        producer: u32::from_le_bytes(claim[5..9].try_into().ok()?),
    };
    Some((key, &claim[9..]))
}

struct Group {
    key: ProofKey,
    claim: Vec<u8>,
    /// Peers that sent a chunk or a holding of the group: they need no claim.
    told: HashSet<PeerId>,
    done: bool,
    shape: Option<Shape>,
}

struct Host {
    groups: HashMap<GroupId, Group>,
    ids: HashMap<Link, NodeId>,
}

// A group is authentic once a claim its producer signed admitted it.
impl PayloadHost for Host {
    fn authenticate(&mut self, group: &GroupId, _: &Bytes32, _: &[u8]) -> ValidationResult {
        if self.groups.contains_key(group) {
            ValidationResult::Accept
        } else {
            ValidationResult::Ignore
        }
    }
    // `authenticable` is the binding's default: a group may be asked for on an offer
    // alone. A host is pushed few chunks, or none of a proof, and one it holds no
    // chunk of it knows only from offers. The chunk that answers carries the claim, and
    // the group is admitted on that.
    fn node_id(&self, peer: Link) -> NodeId {
        self.ids.get(&peer).copied().unwrap_or_default()
    }
}

struct Env {
    start: Instant,
    now: f64,
    timers: BinaryHeap<Reverse<(Instant, u64, TimerEvent)>>,
    sequence: u64,
    penalties: u64,
}

impl RuntimeEnv<Body> for Env {
    fn now(&self) -> f64 {
        self.now
    }
    fn schedule_after(&mut self, delay: f64, event: TimerEvent) {
        let Ok(after) = Duration::try_from_secs_f64((self.now + delay).max(0.0)) else {
            return;
        };
        self.sequence = self.sequence.wrapping_add(1);
        self.timers
            .push(Reverse((self.start + after, self.sequence, event)));
    }
    // Not called: no group decodes at `K` in the node (`Catalog::decode_at_k`).
    fn start_decode(&mut self, _: GroupId, _: DecodeJob<'_, Body>) {}
    // A proof is counted at its decode, before the node is told of it.
    fn deliver(&mut self, _: GroupId, _: Body) {}
    fn penalise(&mut self, _: Link, _: PenaltyReason) {
        self.penalties += 1;
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Stats {
    pub chunks_received: u64,
    pub chunks_duplicate: u64,
    /// Chunks of a proof already complete here, not read.
    pub chunks_late: u64,
    pub chunks_invalid: u64,
    pub chunks_unverifiable: u64,
    pub pushes: u64,
    pub answers: u64,
    pub headers_sent: u64,
    pub holdings_sent: u64,
    pub offers_sent: u64,
    pub wants_sent: u64,
    pub decodes: u64,
    /// Chunks held of the proofs rebuilt, at their rebuild.
    pub chunks_kept: u64,
    pub decode_failures: u64,
    pub penalties: u64,
    pub links_refused: u64,
    /// Times a writer found the node's send window full.
    pub window_waits: u64,
    /// Links by the peer's class, the time their send queues were full, and the links
    /// whose queue was full a quarter second or more in all. Where classes are known.
    pub fast_links: u64,
    pub fast_busy_ms: u64,
    pub fast_links_busy_250ms: u64,
    pub other_links: u64,
    pub other_busy_ms: u64,
    pub other_links_busy_250ms: u64,
    pub holdings_received: u64,
    pub offers_received: u64,
    pub max_mesh: usize,
    pub min_mesh_at_release: Option<usize>,
}

pub struct Seacast {
    node: SeacastNode<Body>,
    catalog: Catalog,
    env: Env,
    rng: SplitMix64,
    deferred: BoundedDeferredStore,
    node_id: u32,
    proof_bytes: usize,
    roster: BTreeMap<ProofKey, PublicKey>,
    /// The group a proof is held to.
    by_key: BTreeMap<ProofKey, GroupId>,
    links: BTreeMap<PeerId, Link>,
    peers: HashMap<Link, PeerId>,
    /// Peers whose transport takes a message now.
    ready: BTreeSet<PeerId>,
    /// What a peer sent before its link was up here: its stream to this host can open,
    /// and carry its JOIN, before this host's stream to it does.
    early: HashMap<PeerId, Vec<ObjectPieces>>,
    /// The peers of the fast class, where the host is told them.
    fast_peers: Option<HashSet<PeerId>>,
    /// The node is told a link to a peer not of the fast class is slow.
    adapt: bool,
    /// The host takes only the chunks it asks for (`NodeConfig::pull_only`).
    pull_only: bool,
    writes: Vec<(PeerId, ObjectPieces)>,
    heartbeat: f64,
    pub stats: Stats,
}

impl Seacast {
    /// `_chunks` is the run's piece count, which the other arms cut a proof by: the
    /// codec cuts this one.
    pub fn new(
        node_id: u32,
        seed: u64,
        chunks: usize,
        proof_bytes: usize,
        uplink_mbps: u64,
        roster: impl IntoIterator<Item = ProofKey>,
    ) -> Self {
        Self::with_classes(
            node_id,
            seed,
            chunks,
            proof_bytes,
            uplink_mbps,
            roster,
            None,
            false,
            false,
        )
    }

    /// As `new`, the host knowing which peers are of the fast class where `fast_peers`
    /// is given: a link to any other peer is slow to the node from the start
    /// (`SeacastNode::set_link_slow`). It stands for a host that could tell, which a
    /// real one does from its send queues: here it is told.
    #[allow(clippy::too_many_arguments)]
    pub fn with_classes(
        node_id: u32,
        seed: u64,
        _chunks: usize,
        proof_bytes: usize,
        uplink_mbps: u64,
        roster: impl IntoIterator<Item = ProofKey>,
        fast_peers: Option<HashSet<PeerId>>,
        adapt: bool,
        pull_only: bool,
    ) -> Self {
        // Without `adapt` the classes are kept for the report only.
        let adapt = adapt && fast_peers.is_some();
        let roster: BTreeMap<ProofKey, PublicKey> = roster
            .into_iter()
            .map(|key| (key, node_keypair(key.producer).public()))
            .collect();
        let mut order = Sha256::new();
        order.update(b"leansim-seacast-order");
        order.update(seed.to_le_bytes());
        order.update(node_id.to_le_bytes());
        // Tables for the roster's groups, not for a beacon node's slot.
        let groups = roster.len() + 16;
        let per_group = 2 * proof_bytes.div_ceil(16 * 1024) + 2;
        let defaults = CapacityConfig::default();
        let capacities = CapacityConfig {
            max_peers: MAX_LINKS,
            max_types: 2,
            max_groups: groups.max(32),
            max_pairs: (MAX_LINKS * groups).min(defaults.max_pairs).max(1024),
            max_stored_chunks: (groups * per_group).max(256),
            // A queue past this refuses, and what it refuses is owed or offered.
            max_queue_entries_per_peer: QUEUE_ENTRIES,
            // Proofs are groups of several chunks: few one-chunk groups are owed.
            max_owed_single_per_peer: OWED_SINGLE,
            ..defaults
        };
        let config = NodeConfig {
            uplink_bps: uplink_mbps as f64 * 1e6,
            source_offers: SourceOffers::Publish,
            // Hosts hold different halves of a proof and answer every ask: one asks for
            // what it lacks to `K`, not for every chunk offered.
            cap_asks: true,
            // Before a chunk asked of one peer is asked of another. A host here sends
            // for seconds at its uplink's rate, so an answer waits in its peer's queue
            // far longer than a beacon node's does: at the core's default a second
            // peer is asked while the first is still to answer, and both send.
            iwant_window: ASK_WAIT,
            // How long a chunk not acknowledged holds room in the send window. Here the
            // window is emptied by this more than by acknowledgements, so it sets the
            // rate a host sends at: the core's default holds a host well under its
            // uplink, and a long one stops delivery.
            window_timeout: WINDOW_TIMEOUT,
            // Asks open to one peer. The core's bound is a guard, far above what a
            // peer answers in the time a proof takes: here it holds a host from
            // queueing more at a peer than the peer will send before the proof is whole.
            max_asks_per_peer: asks_per_peer(),
            // An ask that bound holds back goes out as a chunk arrives and frees its
            // place, not at the next heartbeat.
            refill_asks: true,
            r_fast: R_FAST,
            r: R,
            // The links to peers not of the fast class are told to the node as slow.
            link_adaptive: adapt,
            // The host pushes nothing and tells its peers, which push it nothing.
            pull_only,
            order_key: order.finalize().into(),
            capacities,
            ..NodeConfig::default()
        };
        let host = Host {
            groups: HashMap::new(),
            ids: HashMap::new(),
        };
        let codec = PayloadCodec::with_layout(PROOF, LAYOUT, ArcBufferPool, b"leansim-proof");
        let mut catalog = PayloadCatalog::of(PROOF, host, codec, [0; 4]);
        // No mesh here: the node keeps its own relations.
        catalog.params.host_relations = false;
        let start = Instant::now();
        let mut env = Env {
            start,
            now: 0.0,
            timers: BinaryHeap::new(),
            sequence: 0,
            penalties: 0,
        };
        let heartbeat = config.heartbeat;
        env.schedule_after(heartbeat, TimerEvent::Heartbeat);
        Self {
            node: SeacastNode::new(config),
            catalog: Catalog(TopicCatalogs::new(vec![catalog])),
            env,
            rng: SplitMix64::new(seed ^ (u64::from(node_id) << 1) ^ 0x5eac),
            deferred: BoundedDeferredStore::default(),
            node_id,
            proof_bytes,
            roster,
            by_key: BTreeMap::new(),
            links: BTreeMap::new(),
            peers: HashMap::new(),
            ready: BTreeSet::new(),
            early: HashMap::new(),
            fast_peers,
            adapt,
            pull_only,
            writes: Vec::new(),
            heartbeat,
            stats: Stats::default(),
        }
    }

    /// Bound on one message: a chunk's frame compressed, its claim and the framing.
    pub fn max_message_bytes(&self) -> usize {
        let frame = LAYOUT.max_frame();
        32 + frame + frame / 6 + CLAIM_BYTES + 1024
    }

    pub fn proof_bytes(&self) -> usize {
        self.proof_bytes
    }

    fn at(&mut self, now: Instant) {
        self.env.now = now.saturating_duration_since(self.env.start).as_secs_f64();
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.env.timers.peek().map(|Reverse((due, ..))| *due)
    }

    pub fn take_writes(&mut self) -> Vec<(PeerId, ObjectPieces)> {
        std::mem::take(&mut self.writes)
    }

    /// Whether `p` is of the fast class, where the host is told the classes.
    pub fn is_fast(&self, p: &PeerId) -> Option<bool> {
        self.fast_peers.as_ref().map(|fast| fast.contains(p))
    }

    /// Links joined for the proof type.
    pub fn mesh_size(&self) -> usize {
        self.peers
            .keys()
            .filter(|&&link| self.node.is_linked(link, PROOF))
            .count()
    }

    /// Proofs known and not rebuilt, for the end-of-run report.
    pub fn pending(&self) -> usize {
        self.groups().values().filter(|g| !g.done).count()
    }

    pub fn note_release_mesh(&mut self) {
        let m = self.mesh_size();
        self.stats.min_mesh_at_release =
            Some(self.stats.min_mesh_at_release.map_or(m, |x| x.min(m)));
    }

    fn groups(&self) -> &HashMap<GroupId, Group> {
        &self.catalog.types[0].host.groups
    }

    /// One queue entry to each peer whose transport takes a message.
    pub fn flush(&mut self, _now: Instant) {
        let ready: Vec<PeerId> = self.ready.iter().copied().collect();
        for peer in ready {
            let Some(&link) = self.links.get(&peer) else {
                continue;
            };
            let entry = match self.node.next_to_send(link, &mut self.env, &self.catalog) {
                DispatchOutcome::Send(entry) => entry,
                DispatchOutcome::Wait => {
                    self.stats.window_waits += 1;
                    continue;
                }
                DispatchOutcome::Empty => continue,
            };
            let mut out = Out {
                peer,
                solicited: entry.solicited,
                host: &mut self.catalog.types[0].host,
                stats: &mut self.stats,
                frames: Vec::new(),
            };
            write_entry(&entry, &WIRE, &mut out);
            let frames = out.frames;
            if !frames.is_empty() {
                self.ready.remove(&peer);
            }
            self.writes.extend(frames.into_iter().map(|m| (peer, m)));
        }
        self.stats.penalties = self.env.penalties;
        self.stats.max_mesh = self.stats.max_mesh.max(self.mesh_size());
    }

    /// The transport took `p`'s last message.
    pub fn write_done(&mut self, p: PeerId, now: Instant) {
        if self.links.contains_key(&p) {
            self.at(now);
            self.ready.insert(p);
            self.flush(now);
        }
    }

    pub fn link_up(&mut self, p: PeerId, now: Instant) {
        self.at(now);
        if self.links.contains_key(&p) {
            return;
        }
        let Some(link) = (0..MAX_LINKS as Link).find(|link| !self.peers.contains_key(link)) else {
            self.stats.links_refused += 1;
            tracing::error!(
                node = self.node_id,
                peer = %p,
                limit = MAX_LINKS,
                refused = self.stats.links_refused,
                "SEACAST link refused: the host has more links than its tables hold; \
                 raise MAX_LINKS in src/node/seacast.rs"
            );
            return;
        };
        let id: NodeId = Sha256::digest(p.to_bytes()).into();
        self.catalog.types[0].host.ids.insert(link, id);
        self.links.insert(p, link);
        self.peers.insert(link, p);
        self.ready.insert(p);
        self.node
            .connect_peer(link, true, &mut self.env, &self.catalog);
        if let Some(fast) = self.fast_peers.as_ref().filter(|_| self.adapt) {
            self.node.set_link_slow(link, !fast.contains(&p));
        }
        for m in self.early.remove(&p).unwrap_or_default() {
            self.receive(p, &m, now);
        }
        self.flush(now);
        if self.pull_only {
            // After the JOIN, which the flush wrote.
            let mut frame = [0; seacast_waggle::MAX_CONTROL_FRAME];
            let n = seacast_waggle::write_mode(PROOF, &WIRE, true, &mut frame);
            if let Some(m) = message_of(&frame[..n]) {
                self.writes.push((p, m));
            }
        }
    }

    pub fn link_down(&mut self, p: PeerId, now: Instant) {
        self.at(now);
        self.early.remove(&p);
        let Some(link) = self.links.remove(&p) else {
            return;
        };
        self.peers.remove(&link);
        self.ready.remove(&p);
        self.node
            .disconnect_peer(link, &mut self.env, &mut self.deferred);
        let host = &mut self.catalog.types[0].host;
        host.ids.remove(&link);
        for g in host.groups.values_mut() {
            g.told.remove(&p);
        }
        self.flush(now);
    }

    /// Publishes `data` as the proof `key`, which this host produces.
    pub fn release(&mut self, key: ProofKey, data: &[u8], now: Instant) -> anyhow::Result<()> {
        self.at(now);
        anyhow::ensure!(
            key.producer == self.node_id && self.roster.contains_key(&key),
            "not this host's proof"
        );
        anyhow::ensure!(!data.is_empty(), "empty proof");
        let of = &mut self.catalog.types[0];
        let (descriptor, shards) = build_group(data, &mut ArcBufferPool, &SnappyBlockCompressor);
        let chunks = of.codec.build_chunks(&[], &descriptor, &shards);
        let group = chunks
            .first()
            .ok_or_else(|| anyhow::anyhow!("no chunks"))?
            .group;
        let signature = sign_commitment(&node_keypair(self.node_id), key, group.key)?;
        of.host.groups.insert(
            group,
            Group {
                key,
                claim: claim_of(key, &signature),
                told: HashSet::new(),
                done: true,
                shape: Some(Shape {
                    n: descriptor.n(),
                    k: descriptor.k(),
                }),
            },
        );
        self.by_key.insert(key, group);
        self.node.publish(
            group,
            Shape {
                n: descriptor.n(),
                k: descriptor.k(),
            },
            &chunks,
            &mut self.env,
            &self.catalog,
            &mut self.rng,
        );
        self.flush(now);
        Ok(())
    }

    /// `Ok(None)`: a chunk the host does not take, with no fault of its sender.
    fn read_chunk(
        &mut self,
        peer: PeerId,
        expected: GroupId,
        claim: &[u8],
        wire: &[u8],
    ) -> Result<Option<Chunk>, ()> {
        let bytes = snappy::decompress(wire, LAYOUT.max_frame()).ok_or(())?;
        let of = &mut self.catalog.types[0];
        let chunk = of
            .codec
            .read_frame(Arc::from(bytes.as_slice()), wire.len() as u32)
            .ok_or(())?;
        if chunk.group != expected || !TypeCodec::<Body>::check(&of.codec, &chunk) {
            return Err(());
        }
        if PayloadCodec::check_proof(&of.codec, &chunk) != ValidationResult::Accept {
            return Err(());
        }
        if !of.host.groups.contains_key(&chunk.group) {
            let Some((key, signature)) = read_claim(claim) else {
                self.stats.chunks_unverifiable += 1;
                return Ok(None);
            };
            let Some(public) = self.roster.get(&key) else {
                return Err(());
            };
            if !verify_commitment(public, key, chunk.group.key, signature) {
                return Err(());
            }
            // The proof is held to the first group its producer signed.
            if self.by_key.contains_key(&key) {
                return Ok(None);
            }
            self.by_key.insert(key, chunk.group);
            of.host.groups.insert(
                chunk.group,
                Group {
                    key,
                    claim: claim.to_vec(),
                    told: HashSet::new(),
                    done: false,
                    shape: TypeCodec::<Body>::shape(&of.codec, &chunk),
                },
            );
        }
        if let Some(group) = of.host.groups.get_mut(&chunk.group) {
            group.told.insert(peer);
        }
        Ok(Some(chunk))
    }

    /// Writes `p` a holding of the chunk in `wire`, of a group complete here.
    fn acknowledge(&mut self, p: PeerId, group: GroupId, wire: &[u8]) {
        let Some(bytes) = snappy::decompress(wire, LAYOUT.max_frame()) else {
            return;
        };
        let of = &mut self.catalog.types[0];
        let Some(chunk) = of
            .codec
            .read_frame(Arc::from(bytes.as_slice()), wire.len() as u32)
            .filter(|chunk| chunk.group == group)
        else {
            return;
        };
        let mut entry = QueueEntry::<Body>::empty();
        let _ = entry.haves.push(Have::holding(
            group,
            Bitmap::singleton(chunk.index),
            false,
            true,
        ));
        let mut out = Out {
            peer: p,
            solicited: false,
            host: &mut of.host,
            stats: &mut self.stats,
            frames: Vec::new(),
        };
        write_entry(&entry, &WIRE, &mut out);
        let frames = out.frames;
        self.writes.extend(frames.into_iter().map(|m| (p, m)));
    }

    /// A message of `p`. The proof it completed, if any.
    pub fn receive(&mut self, p: PeerId, m: &ObjectPieces, now: Instant) -> Option<ProofKey> {
        self.at(now);
        let Some(&link) = self.links.get(&p) else {
            if self.early.len() < EARLY_PEERS || self.early.contains_key(&p) {
                let kept = self.early.entry(p).or_default();
                if kept.len() < EARLY_MESSAGES {
                    kept.push(m.clone());
                }
            }
            return None;
        };
        let view = seacast_waggle::ObjectPieces {
            object_id: &m.object_id,
            metadata: m.metadata.as_deref().unwrap_or(&[]),
            pieces: m.pieces.as_deref().unwrap_or(&[]),
        };
        let mut inbound = Inbound::new();
        let mut admitted = None;
        let mut touched = None;
        macro_rules! sink {
            () => {
                |rpc, offered| {
                    self.node.on_frame_part(
                        link,
                        rpc,
                        offered,
                        &mut self.env,
                        &mut self.catalog,
                        &mut self.rng,
                        &mut self.deferred,
                    )
                }
            };
        }
        match seacast_waggle::decode(view, &WIRE) {
            Ok(Message::Skipped) => return None,
            Ok(Message::Chunk {
                group,
                attachment,
                body,
            }) if group.type_id == PROOF => {
                let known = self.groups().contains_key(&group);
                // A proof complete here keeps the chunks it has: one that comes later,
                // already on its way when the holding went out, is not kept. Its sender
                // is told it arrived, as a chunk kept would tell it, or the chunk stays
                // in the sender's window until that times out.
                if known && self.node.group_state(&group) == Some(GroupState::Complete) {
                    self.stats.chunks_late += 1;
                    if let Some(g) = self.catalog.types[0].host.groups.get_mut(&group) {
                        g.told.insert(p);
                    }
                    self.acknowledge(p, group, body);
                    return None;
                }
                match self.read_chunk(p, group, attachment, body) {
                    Ok(Some(chunk)) => {
                        self.stats.chunks_received += 1;
                        if self.node.held(Ask::new(chunk.group, chunk.index)) {
                            self.stats.chunks_duplicate += 1;
                        }
                        admitted = (!known).then_some(group);
                        touched = Some(group);
                        inbound.chunk(chunk, &mut sink!());
                    }
                    Ok(None) => return None,
                    Err(()) => {
                        self.stats.chunks_invalid += 1;
                        return None;
                    }
                }
            }
            Ok(Message::Mode {
                object_type,
                pull_only,
            }) if object_type == PROOF => {
                self.node.set_peer_pull_only(link, pull_only);
                return None;
            }
            Ok(Message::Control(c)) if c.object_type() == PROOF => {
                if let ControlMessage::Have(h) = &c {
                    if h.offer {
                        self.stats.offers_received += 1;
                    } else {
                        self.stats.holdings_received += 1;
                        if let Some(g) = self.catalog.types[0].host.groups.get_mut(&h.group) {
                            g.told.insert(p);
                        }
                    }
                }
                inbound.control(c, &mut sink!());
            }
            _ => {
                self.stats.chunks_invalid += 1;
                return None;
            }
        }
        inbound.finish(&mut sink!());
        if let Some(group) = admitted {
            // Offers of the group may have come before the chunk that admitted it.
            self.node.on_groups_authenticated(
                &[group],
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
        }
        let done = self.validate(touched);
        self.flush(now);
        done
    }

    /// Levels 1 and 2 of what arrived, `group` being the group of a chunk among it. A
    /// chunk's proof was checked at its receipt. The node holds a group complete at `K`
    /// chunks and rebuilds nothing: the proof is rebuilt here from those `K`, and what
    /// the rebuild makes of the other chunks is not kept.
    fn validate(&mut self, group: Option<GroupId>) -> Option<ProofKey> {
        while let Some((link, chunk)) = self.node.pop_unverified() {
            self.node.on_validated(
                link,
                chunk,
                ValidationResult::Accept,
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
        }
        let group = group?;
        let shape = self.groups().get(&group).filter(|g| !g.done)?.shape?;
        if self.node.group_state(&group) != Some(GroupState::Complete) {
            return None;
        }
        let held: Vec<Chunk> = (0..shape.n)
            .filter_map(|i| self.node.resolve_chunk(&group, i))
            .collect();
        let mut rebuilt = PreallocVec::with_capacity(shape.n as usize);
        let passed = self
            .catalog
            .decode(&group, &held, &shape, &mut rebuilt)
            .is_some();
        let g = self.catalog.types[0].host.groups.get_mut(&group)?;
        if !passed {
            // Not tried again: the chunks held do not change.
            g.shape = None;
            self.stats.decode_failures += 1;
            return None;
        }
        g.done = true;
        self.stats.decodes += 1;
        self.stats.chunks_kept += held.len() as u64;
        Some(g.key)
    }

    pub fn on_timer(&mut self, now: Instant) {
        self.at(now);
        while self
            .env
            .timers
            .peek()
            .is_some_and(|Reverse((due, ..))| *due <= now)
        {
            let Some(Reverse((_, _, event))) = self.env.timers.pop() else {
                break;
            };
            if event == TimerEvent::Heartbeat {
                self.env
                    .schedule_after(self.heartbeat, TimerEvent::Heartbeat);
            }
            self.node.on_timer(
                event,
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
        }
        self.flush(now);
    }
}

/// The frames of one queue entry, as Waggle messages.
struct Out<'a> {
    peer: PeerId,
    solicited: bool,
    host: &'a mut Host,
    stats: &'a mut Stats,
    frames: Vec<ObjectPieces>,
}

impl Out<'_> {
    fn push(&mut self, frame: &[u8]) {
        self.frames.extend(message_of(frame));
    }
}

/// The Waggle message of `frame`, an `ObjectPieces` behind its length as
/// seacast-waggle writes one.
fn message_of(frame: &[u8]) -> Option<ObjectPieces> {
    let (message, _) = seacast_waggle::split_frame(frame, frame.len()).ok()??;
    let v = seacast_waggle::decode_object_pieces(message).ok()?;
    Some(ObjectPieces {
        object_id: v.object_id.to_vec(),
        metadata: (!v.metadata.is_empty()).then(|| v.metadata.to_vec()),
        pieces: (!v.pieces.is_empty()).then(|| v.pieces.to_vec()),
    })
}

impl FrameOut<Body> for Out<'_> {
    fn control(&mut self, msg: &ControlMessage, frame: &[u8]) {
        match msg {
            ControlMessage::Have(h) if h.offer => self.stats.offers_sent += 1,
            ControlMessage::Have(_) => self.stats.holdings_sent += 1,
            ControlMessage::Want(_) => self.stats.wants_sent += 1,
            _ => {}
        }
        self.push(frame);
    }
    fn chunk(&mut self, chunk: &Chunk) {
        let Some(g) = self.host.groups.get(&chunk.group) else {
            return;
        };
        let claim: &[u8] = if g.told.contains(&self.peer) {
            &[]
        } else {
            &g.claim
        };
        let data = snappy::compress(chunk.frame.as_ref());
        let mut buf = vec![0; seacast_waggle::chunk_frame_len(claim.len(), data.len())];
        let n = seacast_waggle::write_chunk(&chunk.group, &WIRE, claim, &data, &mut buf);
        if self.solicited {
            self.stats.answers += 1;
        } else {
            self.stats.pushes += 1;
        }
        self.stats.headers_sent += u64::from(!claim.is_empty());
        let frame = buf[..n].to_vec();
        self.push(&frame);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u32) -> PeerId {
        node_keypair(id).public().to_peer_id()
    }

    fn proof(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// Carries every queued message to its peer until none is left and no timer is
    /// due within 20 s. `drop` loses a chunk message it returns true for.
    fn run(
        hosts: &mut [Seacast],
        now: &mut Instant,
        mut drop: impl FnMut(usize, usize) -> bool,
    ) -> Vec<(u32, ProofKey)> {
        let mut done = Vec::new();
        let end = *now + Duration::from_secs(20);
        for _ in 0..20_000 {
            let mut moved = false;
            for from in 0..hosts.len() {
                let writes = hosts[from].take_writes();
                let from_peer = peer(hosts[from].node_id);
                for (to_peer, m) in writes {
                    moved = true;
                    hosts[from].write_done(to_peer, *now);
                    let to = hosts
                        .iter()
                        .position(|h| peer(h.node_id) == to_peer)
                        .expect("a host of the test");
                    if m.pieces.is_some() && drop(from, to) {
                        continue;
                    }
                    if let Some(key) = hosts[to].receive(from_peer, &m, *now) {
                        done.push((hosts[to].node_id, key));
                    }
                }
            }
            if moved {
                continue;
            }
            // Nothing in flight: let the timers run.
            let Some(due) = hosts.iter().filter_map(Seacast::next_due).min() else {
                break;
            };
            if due > end {
                break;
            }
            *now = (*now).max(due);
            for h in hosts.iter_mut() {
                h.on_timer(*now);
            }
        }
        done
    }

    fn network(n: u32, key: ProofKey) -> (Vec<Seacast>, Instant) {
        let now = Instant::now();
        let mut hosts: Vec<Seacast> = (0..n)
            .map(|id| Seacast::new(id, 42, 16, 200_000, 50, [key]))
            .collect();
        for a in 0..n {
            for b in 0..n {
                if a != b {
                    hosts[a as usize].link_up(peer(b), now);
                }
            }
        }
        (hosts, now)
    }

    #[test]
    fn a_proof_reaches_every_host() {
        let key = ProofKey {
            subnet: 3,
            producer: 0,
        };
        let (mut hosts, mut now) = network(4, key);
        run(&mut hosts, &mut now, |_, _| false);
        assert!(hosts.iter().all(|h| h.mesh_size() == 3), "links joined");
        let data = proof(200_000);
        hosts[0].release(key, &data, now).unwrap();
        let done = run(&mut hosts, &mut now, |_, _| false);
        let mut got: Vec<u32> = done.iter().map(|(id, _)| *id).collect();
        got.sort_unstable();
        assert_eq!(got, vec![1, 2, 3]);
        assert!(done.iter().all(|(_, k)| *k == key));
        for h in &hosts {
            assert_eq!(h.stats.decode_failures, 0);
            assert_eq!(h.stats.chunks_invalid, 0);
            assert_eq!(h.stats.penalties, 0);
            assert_eq!(h.pending(), 0);
        }
        assert!(hosts[0].stats.headers_sent > 0, "the claim travels");
        // Several peers push to a host at once: what comes after the K-th is not kept.
        for h in &hosts[1..] {
            let (kept, _, k) = held(h, key);
            assert_eq!(kept as u32, k, "host {} holds K", h.node_id);
        }
    }

    /// Chunks of `key`'s group held by `host`, and the group's `(n, k)`.
    fn held(host: &Seacast, key: ProofKey) -> (usize, u32, u32) {
        let group = host.by_key[&key];
        let shape = host.groups()[&group].shape.unwrap();
        let held = (0..shape.n)
            .filter(|&i| host.node.resolve_chunk(&group, i).is_some())
            .count();
        (held, shape.n, shape.k)
    }

    #[test]
    fn a_host_keeps_the_first_k_chunks_and_serves_them() {
        let key = ProofKey {
            subnet: 2,
            producer: 0,
        };
        // A line: host 2 can only have the proof from host 1, which holds K of 2K.
        let now0 = Instant::now();
        let mut hosts: Vec<Seacast> = (0..3)
            .map(|id| Seacast::new(id, 42, 16, 200_000, 50, [key]))
            .collect();
        for (a, b) in [(0u32, 1u32), (1, 2)] {
            hosts[a as usize].link_up(peer(b), now0);
            hosts[b as usize].link_up(peer(a), now0);
        }
        let mut now = now0;
        run(&mut hosts, &mut now, |_, _| false);
        hosts[0].release(key, &proof(200_000), now).unwrap();
        let done = run(&mut hosts, &mut now, |_, _| false);
        let mut got: Vec<u32> = done.iter().map(|(id, _)| *id).collect();
        got.sort_unstable();
        assert_eq!(
            got,
            vec![1, 2],
            "the proof passes through a host that holds K"
        );
        let (all, n, k) = held(&hosts[0], key);
        assert_eq!(all as u32, n, "the producer holds every chunk");
        assert_eq!(n, 2 * k);
        for h in &hosts[1..] {
            assert_eq!(held(h, key).0 as u32, k, "host {} holds K", h.node_id);
            assert_eq!(h.stats.decodes, 1);
            assert_eq!(h.stats.chunks_kept, u64::from(k));
            assert_eq!(h.stats.decode_failures, 0);
        }
    }

    #[test]
    fn a_proof_is_rebuilt_from_part_of_its_chunks() {
        let key = ProofKey {
            subnet: 1,
            producer: 0,
        };
        let (mut hosts, mut now) = network(3, key);
        run(&mut hosts, &mut now, |_, _| false);
        hosts[0].release(key, &proof(200_000), now).unwrap();
        // Host 0's link to host 2 loses every third chunk.
        let mut count = 0;
        let done = run(&mut hosts, &mut now, |from, to| {
            count += usize::from(from == 0 && to == 2);
            from == 0 && to == 2 && count % 3 == 0
        });
        assert_eq!(done.len(), 2, "both other hosts hold the proof");
        assert!(hosts.iter().all(|h| h.stats.decode_failures == 0));
    }

    #[test]
    fn a_join_before_the_link_is_up_is_kept() {
        let key = ProofKey {
            subnet: 1,
            producer: 0,
        };
        let now = Instant::now();
        let mut hosts: Vec<Seacast> = (0..2)
            .map(|id| Seacast::new(id, 42, 16, 200_000, 50, [key]))
            .collect();
        // Host 0's link is up first: its JOIN reaches host 1 before host 1's link is.
        hosts[0].link_up(peer(1), now);
        for (_, m) in hosts[0].take_writes() {
            assert!(hosts[1].receive(peer(0), &m, now).is_none());
        }
        assert_eq!(hosts[1].mesh_size(), 0);
        hosts[1].link_up(peer(0), now);
        assert_eq!(hosts[1].mesh_size(), 1, "the JOIN kept is read at link up");
        for (_, m) in hosts[1].take_writes() {
            hosts[0].receive(peer(1), &m, now);
        }
        assert_eq!(hosts[0].mesh_size(), 1);
    }

    #[test]
    fn a_link_past_the_table_is_refused_and_counted() {
        let key = ProofKey {
            subnet: 1,
            producer: 0,
        };
        let now = Instant::now();
        let mut host = Seacast::new(0, 42, 16, 200_000, 50, [key]);
        for id in 1..=MAX_LINKS as u32 {
            host.link_up(peer(id), now);
        }
        assert_eq!(host.stats.links_refused, 0);
        let past = peer(MAX_LINKS as u32 + 1);
        host.link_up(past, now);
        assert_eq!(host.stats.links_refused, 1);
        assert!(!host.links.contains_key(&past));
        // A link freed is a place for the next.
        host.link_down(peer(1), now);
        host.link_up(past, now);
        assert_eq!(host.stats.links_refused, 1);
        assert!(host.links.contains_key(&past));
    }

    #[test]
    fn a_host_told_its_peers_classes_pushes_to_the_fast_ones() {
        let key = ProofKey {
            subnet: 1,
            producer: 0,
        };
        let now = Instant::now();
        // Host 0 has four peers, of which 1 and 2 are fast.
        let fast: HashSet<PeerId> = [peer(1), peer(2)].into_iter().collect();
        let mut hosts: Vec<Seacast> = (0..5)
            .map(|id| {
                // Host 0 is of the fast class: the others push nothing here.
                let uplink = if id == 0 { 1000 } else { 50 };
                Seacast::with_classes(
                    id,
                    42,
                    16,
                    200_000,
                    uplink,
                    [key],
                    Some(fast.clone()),
                    true,
                    false,
                )
            })
            .collect();
        for b in 1..5u32 {
            hosts[0].link_up(peer(b), now);
            hosts[b as usize].link_up(peer(0), now);
        }
        // The joins, both ways.
        for _ in 0..4 {
            for from in 0..5 {
                for (to_peer, m) in hosts[from].take_writes() {
                    hosts[from].write_done(to_peer, now);
                    let to = (0..5).find(|&i| peer(i) == to_peer).unwrap() as usize;
                    hosts[to].receive(peer(from as u32), &m, now);
                }
            }
        }
        hosts[0].release(key, &proof(200_000), now).unwrap();
        let mut pushed: HashMap<PeerId, usize> = HashMap::new();
        for _ in 0..400 {
            let writes = hosts[0].take_writes();
            if writes.is_empty() {
                break;
            }
            for (to_peer, m) in writes {
                hosts[0].write_done(to_peer, now);
                *pushed.entry(to_peer).or_default() += usize::from(m.pieces.is_some());
            }
        }
        let to = |id: u32| pushed.get(&peer(id)).copied().unwrap_or(0);
        // A source pushes each chunk to `R` peers, the core's rule for a source of
        // either class: with `R` at 0 it pushes nothing and is asked for all.
        if R == 0 {
            assert_eq!(to(1) + to(2) + to(3) + to(4), 0, "{pushed:?}");
            return;
        }
        assert!(to(1) > 0 && to(2) > 0, "{pushed:?}");
        assert_eq!(
            to(3) + to(4),
            0,
            "nothing is pushed on a slow link while fast ones take it"
        );
    }

    #[test]
    fn pull_only_hosts_push_nothing_and_still_get_the_proof() {
        let key = ProofKey {
            subnet: 4,
            producer: 0,
        };
        let mut now = Instant::now();
        let mut hosts: Vec<Seacast> = (0..4)
            .map(|id| Seacast::with_classes(id, 42, 16, 200_000, 50, [key], None, false, true))
            .collect();
        for a in 0..4u32 {
            for b in 0..4u32 {
                if a != b {
                    hosts[a as usize].link_up(peer(b), now);
                }
            }
        }
        run(&mut hosts, &mut now, |_, _| false);
        hosts[0].release(key, &proof(200_000), now).unwrap();
        let done = run(&mut hosts, &mut now, |_, _| false);
        assert_eq!(done.len(), 3, "every other host holds the proof");
        for h in &hosts {
            assert_eq!(h.stats.pushes, 0, "host {} pushed", h.node_id);
            assert_eq!(h.stats.decode_failures, 0);
            assert_eq!(h.stats.penalties, 0);
        }
        assert!(hosts[0].stats.answers > 0);
    }

    #[test]
    fn the_ask_bound_follows_the_slow_uplink() {
        // 12 Mbit/s for 1 s is 91 chunks of 16 KiB, among 16 peers.
        assert_eq!(asks_per_peer(), 6);
    }

    #[test]
    fn a_chunk_without_a_valid_claim_admits_nothing() {
        let key = ProofKey {
            subnet: 1,
            producer: 0,
        };
        let (mut hosts, mut now) = network(2, key);
        run(&mut hosts, &mut now, |_, _| false);
        hosts[0].release(key, &proof(40_000), now).unwrap();
        let (from, to) = (peer(0), peer(1));
        let mut chunks = 0;
        for _ in 0..200 {
            for (_, mut m) in hosts[0].take_writes() {
                hosts[0].write_done(to, now);
                if m.pieces.is_some() {
                    chunks += 1;
                    // The claim's signature is another key's.
                    let metadata = m.metadata.as_mut().unwrap();
                    let forged = sign_commitment(&node_keypair(7), key, [0; 32]).unwrap();
                    metadata.truncate(1 + 9);
                    metadata.extend_from_slice(&forged);
                }
                assert!(hosts[1].receive(from, &m, now).is_none());
            }
            for (_, m) in hosts[1].take_writes() {
                hosts[1].write_done(from, now);
                hosts[0].receive(to, &m, now);
            }
        }
        assert!(chunks > 0);
        assert_eq!(hosts[1].pending(), 0, "no group admitted");
        assert_eq!(hosts[1].stats.chunks_invalid, chunks);
    }
}
