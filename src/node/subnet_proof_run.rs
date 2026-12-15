//! Subnet proof transport benchmark, one or more rounds a slot apart. No signature
//! traffic or proving.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use bincode::Options;
use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance};
use libp2p::request_response::{self as rr, Message};
use libp2p::swarm::{behaviour::toggle::Toggle, NetworkBehaviour, SwarmEvent};
use libp2p::{identity::PublicKey, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::{interval_at, sleep_until, Instant, MissedTickBehavior};

use super::subnet_proof_waggle::{
    AnnounceMode, ProofWaggle, RequestCaps, WireOptions, DEFAULT_FANOUT, DEFAULT_PUSH_WINDOW,
    DEFAULT_REQUEST_DELAY, DRIVE_INTERVAL, SERIES_BUCKET,
};
use super::subnet_proof_waggle_pull::{ProofWagglePull, FETCH_TIMEOUT, SEND_QUEUE};
use super::subnet_proofs::{
    pieces, sign_commitment, Admission, Assembly, Piece, ProofKey, Pulls,
    COMMITMENT_SIGNATURE_BYTES,
};
use crate::config::experiment::{ExperimentConfig, NodeConfig};
use crate::network::swarm::{gossipsub_config, node_keypair, peer_id_for};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    AnnouncePull,
    Gossipsub,
    Eip8411,
    Waggle,
    /// Announce and pull of the whole proof as frames on one Waggle topic, instead of a
    /// request-response stream (and its protocol negotiation) per message.
    AnnouncePullWaggle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    mode: Mode,
    release_ms: u64,
    stagger_ms: u64,
    /// No arm sends a commitment ahead any more: the piece arms carry it in every
    /// piece message. This only sets how long before the release the traffic count starts.
    commitment_lead_ms: u64,
    chunks: usize,
    producers: Vec<ProofKey>,
    /// Proof rounds: the same producers release new proofs every `slot_ms`, round `r`
    /// at `release_ms + r * slot_ms`. Round `r` names its proofs `subnet + r * ROUND_SUBNETS`,
    /// so each round's proofs are new objects with their own data and root.
    #[serde(default = "one_round")]
    rounds: u32,
    #[serde(default)]
    slot_ms: u64,
    /// Staggered aggregators (consensus-specs `pq`, `get_aggregate_due_ms`): the
    /// producer at position `p` of its subnet, in roster order, releases
    /// `p * aggregator_delay_ms` after the round's release. 0 releases them together.
    #[serde(default)]
    aggregator_delay_ms: u64,
    /// WOOF only: peers each piece is pushed to. Settings written before this existed
    /// used the default.
    #[serde(default = "default_fanout")]
    waggle_fanout: u8,
    /// WOOF only: how long a relay pushes after its first piece of a proof, in ms.
    #[serde(default = "default_push_window_ms")]
    waggle_push_window_ms: u64,
    /// WOOF only: per committee, request pieces only for the earliest unfinished proof.
    #[serde(default)]
    waggle_oldest_first: bool,
    /// WOOF only: per committee, relays push on only pieces of the earliest unfinished proof.
    #[serde(default)]
    waggle_ordered_pushes: bool,
    /// WOOF only: how long a host waits after first hearing of a proof before requesting
    /// its pieces, in ms.
    #[serde(default = "default_request_delay_ms")]
    waggle_request_delay_ms: u64,
    /// Waggle arms only: hosts that hold proofs back. They receive, advertise and
    /// request as any host does but never send a piece or a proof to a peer.
    #[serde(default)]
    withholders: Vec<u32>,
    /// Hosts that crash `crash_ms` after their start: they stop without a word, as a
    /// churny host of the signature runs does, and stay gone.
    #[serde(default)]
    crashing: Vec<u32>,
    #[serde(default)]
    crash_ms: u64,
    /// Producers per round, when they change from round to round; empty means
    /// `producers` in every round.
    #[serde(default)]
    round_producers: Vec<Vec<ProofKey>>,
    /// WOOF only: object ids padded with zeros to this length (0: unpadded, 8 bytes).
    #[serde(default)]
    waggle_object_id_bytes: usize,
    /// WOOF only: bytes of the header a chunk carries to a peer that may lack it, at
    /// least the root signature's (0: the signature alone).
    #[serde(default)]
    waggle_header_bytes: usize,
    /// WOOF only: messages queued per peer stream (0: Waggle's default).
    #[serde(default)]
    waggle_send_queue: usize,
    /// WOOF only: omit an announcement to a peer known to hold every chunk (EIP-8529).
    #[serde(default)]
    waggle_skip_complete_peers: bool,
    /// WOOF only: omit an announcement to a peer known to hold every chunk we hold (the
    /// stricter rule of the reverted EIP-8529 draft, bb18399).
    #[serde(default)]
    waggle_skip_covering_peers: bool,
    /// WOOF only: never push a chunk to a peer that sent it to us.
    #[serde(default)]
    waggle_push_skips_received: bool,
    /// WOOF only: log messages and bytes by type per round, and a byte series.
    #[serde(default)]
    woof_wire_stats: bool,
    /// WOOF only: which peers an announcement round goes to.
    #[serde(default)]
    waggle_announce_mode: AnnounceSetting,
    /// WOOF only: peers per announcement round in the `stale` mode.
    #[serde(default)]
    waggle_announce_peers: usize,
    /// QUIC idle timeout in ms (0: libp2p-quic's default, 10 s).
    #[serde(default)]
    quic_idle_timeout_ms: u32,
    /// WOOF only: ms between announcement rounds, also a relay's wait from its first new
    /// chunk to its first round (0: 50 ms).
    #[serde(default)]
    waggle_announce_interval_ms: u64,
    /// WOOF only: hosts that announce to every peer whatever `waggle_announce_mode` says
    /// (e.g. the supernodes while the others announce stale-N).
    #[serde(default)]
    waggle_announce_all_hosts: Vec<u32>,
    /// WOOF only: cap on a host's outstanding chunk requests in total (0: none).
    #[serde(default)]
    waggle_max_outstanding: usize,
    /// WOOF only: cap on a host's outstanding chunk requests to one peer, across proofs
    /// (0: none).
    #[serde(default)]
    waggle_max_outstanding_per_peer: usize,
    /// WOOF only: the hosts the two caps apply to; empty: every host.
    #[serde(default)]
    waggle_request_cap_hosts: Vec<u32>,
    /// WOOF only: log each host's outstanding requests per 100 ms in `woof_series`.
    #[serde(default)]
    waggle_outstanding_series: bool,
    /// WOOF only: chunks of a proof requested from one peer at a time (EIP-8529
    /// `MAX_REQUESTS_PER_PEER`); 0 or absent: 1.
    #[serde(default)]
    waggle_max_requests_per_peer: usize,
    /// WOOF only: the hosts `waggle_max_requests_per_peer` applies to; the others request
    /// one chunk per peer per proof. Empty: every host.
    #[serde(default)]
    waggle_max_requests_per_peer_hosts: Vec<u32>,
    /// WOOF only: erasure coding, the `chunks` chunks of a proof are Reed-Solomon shards
    /// of which any this many rebuild it (0 or absent: no coding, every chunk needed).
    #[serde(default)]
    waggle_ec_data_chunks: usize,
    /// WOOF only: chunks of a proof an aggregator requests from one peer at a time, for
    /// the proofs of a round in which it releases one, until its own (last) release of
    /// that round. Other proofs, other hosts and later times keep
    /// `waggle_max_requests_per_peer` (0 or absent: no aggregator rule).
    #[serde(default)]
    waggle_aggregator_requests_per_peer: usize,
    /// WOOF only: log, per proof, when this host first heard of it and when it sent its
    /// first chunk request (`proof_timeline`, at the end of the run).
    #[serde(default)]
    woof_proof_timeline: bool,
}

/// `AnnounceMode` as written in the settings file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum AnnounceSetting {
    #[default]
    All,
    Stale,
}

impl Settings {
    /// Bytes a WOOF producer cuts into `chunks` chunks for a proof of `proof_bytes`: the
    /// proof, or with erasure coding `chunks` shards of `proof_bytes / k` rounded up.
    fn chunked_bytes(&self, proof_bytes: usize) -> usize {
        match self.waggle_ec_data_chunks {
            0 => proof_bytes,
            k => self.chunks * proof_bytes.div_ceil(k),
        }
    }

    /// `node_id`'s caps on outstanding requests.
    fn request_caps(&self, node_id: u32) -> RequestCaps {
        let listed = self.waggle_request_cap_hosts.is_empty()
            || self.waggle_request_cap_hosts.contains(&node_id);
        let cap = |n: usize| (listed && n > 0).then_some(n);
        RequestCaps {
            total: cap(self.waggle_max_outstanding),
            per_peer: cap(self.waggle_max_outstanding_per_peer),
        }
    }

    /// `node_id`'s chunks of a proof requested from one peer at a time.
    fn max_requests_per_peer(&self, node_id: u32) -> usize {
        let listed = self.waggle_max_requests_per_peer_hosts.is_empty()
            || self.waggle_max_requests_per_peer_hosts.contains(&node_id);
        if listed {
            self.waggle_max_requests_per_peer.max(1)
        } else {
            1
        }
    }

    /// Per round in which `node_id` releases a proof, the ms of its last release that
    /// round: until then it requests the round's proofs at
    /// `waggle_aggregator_requests_per_peer`. Empty when that rule is off.
    fn aggregator_windows(&self, node_id: u32) -> BTreeMap<u32, u64> {
        let mut windows = BTreeMap::new();
        if self.waggle_aggregator_requests_per_peer == 0 {
            return windows;
        }
        for (ms, key) in release_schedule(self, node_id) {
            let until = windows.entry(key.subnet / ROUND_SUBNETS).or_insert(ms);
            *until = (*until).max(ms);
        }
        windows
    }

    /// `node_id`'s announce rule: all peers when listed in `waggle_announce_all_hosts`,
    /// else `waggle_announce_mode`.
    fn announce_mode(&self, node_id: u32) -> anyhow::Result<AnnounceMode> {
        let n = self.waggle_announce_peers;
        if self.waggle_announce_all_hosts.contains(&node_id) {
            return Ok(AnnounceMode::All);
        }
        match self.waggle_announce_mode {
            AnnounceSetting::All => Ok(AnnounceMode::All),
            _ if n == 0 => anyhow::bail!("waggle_announce_peers must be at least 1"),
            AnnounceSetting::Stale => Ok(AnnounceMode::Stale(n)),
        }
    }
}

fn default_fanout() -> u8 {
    DEFAULT_FANOUT
}

fn default_request_delay_ms() -> u64 {
    u64::try_from(DEFAULT_REQUEST_DELAY.as_millis()).expect("small")
}

fn default_push_window_ms() -> u64 {
    u64::try_from(DEFAULT_PUSH_WINDOW.as_millis()).expect("small")
}

/// Subnet numbers of round `r` start at `r * ROUND_SUBNETS`.
pub const ROUND_SUBNETS: u32 = 1 << 16;

fn one_round() -> u32 {
    1
}

impl Settings {
    fn round_start(&self, round: u32) -> u64 {
        self.release_ms + u64::from(round) * self.slot_ms
    }

    /// Position of each producer within its subnet, in roster order.
    fn positions(&self) -> Vec<u64> {
        positions(&self.producers)
    }

    /// The producers of `round`.
    fn producers_of(&self, round: u32) -> &[ProofKey] {
        if self.round_producers.is_empty() {
            &self.producers
        } else {
            &self.round_producers[round as usize]
        }
    }

    /// The producers of every round, each once per round.
    fn all_producers(&self) -> impl Iterator<Item = &ProofKey> {
        (0..self.rounds).flat_map(|round| self.producers_of(round))
    }

    /// The latest release offset within a round: the last aggregator's delay plus jitter.
    fn latest_offset(&self) -> u64 {
        (0..self.rounds)
            .flat_map(|round| positions(self.producers_of(round)))
            .chain(self.positions())
            .max()
            .unwrap_or(0)
            * self.aggregator_delay_ms
            + self.stagger_ms
    }

    /// Every proof of every round, with its round.
    fn roster(&self) -> Vec<(u32, ProofKey)> {
        (0..self.rounds)
            .flat_map(|round| {
                self.producers_of(round).iter().map(move |p| {
                    (
                        round,
                        ProofKey {
                            subnet: p.subnet + round * ROUND_SUBNETS,
                            producer: p.producer,
                        },
                    )
                })
            })
            .collect()
    }

    /// When each round's traffic count starts.
    fn marks(&self) -> Vec<u64> {
        (0..self.rounds)
            .map(|round| self.round_start(round) - self.commitment_lead_ms)
            .collect()
    }

    /// When `node_id` crashes, if it does.
    fn crash_at(&self, node_id: u32) -> Option<u64> {
        self.crashing.contains(&node_id).then_some(self.crash_ms)
    }

    /// Faulty hosts produce no proof, so every proof of the roster is released, and
    /// only the Waggle arms know how to hold a proof back.
    fn check_faults(&self, run_ms: u64) -> Result<()> {
        ensure!(
            self.withholders.is_empty()
                || matches!(self.mode, Mode::Waggle | Mode::AnnouncePullWaggle),
            "only the Waggle arms have withholders"
        );
        ensure!(
            self.all_producers().all(|p| {
                !self.withholders.contains(&p.producer) && !self.crashing.contains(&p.producer)
            }),
            "a producer cannot withhold or crash"
        );
        ensure!(
            self.crashing.is_empty() || (0 < self.crash_ms && self.crash_ms < run_ms),
            "hosts must crash during the run"
        );
        Ok(())
    }
}

/// Position of each producer within its subnet, in roster order.
fn positions(producers: &[ProofKey]) -> Vec<u64> {
    let mut seen: BTreeMap<u32, u64> = BTreeMap::new();
    producers
        .iter()
        .map(|p| {
            let next = seen.entry(p.subnet).or_default();
            *next += 1;
            *next - 1
        })
        .collect()
}

fn release_schedule(settings: &Settings, node_id: u32) -> BTreeSet<(u64, ProofKey)> {
    let position: Vec<BTreeMap<ProofKey, u64>> = (0..settings.rounds)
        .map(|round| {
            let producers = settings.producers_of(round);
            producers
                .iter()
                .copied()
                .zip(positions(producers))
                .collect()
        })
        .collect();
    settings
        .roster()
        .into_iter()
        .filter(|(_, p)| p.producer == node_id)
        .map(|(round, key)| {
            let stagger = (u64::from(key.producer).wrapping_mul(2654435761)
                ^ u64::from(key.subnet % ROUND_SUBNETS))
                % (settings.stagger_ms + 1);
            let own = ProofKey {
                subnet: key.subnet % ROUND_SUBNETS,
                producer: key.producer,
            };
            let delay = position[round as usize][&own] * settings.aggregator_delay_ms;
            (settings.round_start(round) + delay + stagger, key)
        })
        .collect()
}

/// Bytes written and chunk counters so far; a round's traffic is the difference
/// between two of these.
fn counters(run: &Run<'_>) -> Result<serde_json::Value> {
    let bytes = zero_copy_write::stats();
    let signatures = run.waggle.as_ref().map_or([0; 2], ProofWaggle::signatures);
    let mut out = serde_json::json!({"bytes": bytes.shared_bytes + bytes.copied_bytes,
        "chunks_unsigned": signatures[0], "chunks_signed": signatures[1]});
    // Only the Waggle announce-and-pull arm writes this key, so other arms' output is unchanged.
    if let Some(pull) = &run.waggle_pull {
        out["waggle_pull"] = serde_json::to_value(&pull.stats)?;
    }
    Ok(out)
}

/// `after - before` for counters, nested objects included.
fn difference(after: &serde_json::Value, before: &serde_json::Value) -> serde_json::Value {
    match (after, before) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => a
            .iter()
            .map(|(k, v)| {
                let d = match (v, b.get(k)) {
                    (serde_json::Value::Number(x), Some(serde_json::Value::Number(y))) => {
                        match (x.as_u64(), y.as_u64()) {
                            (Some(x), Some(y)) => {
                                x.checked_sub(y).expect("counter decreased").into()
                            }
                            _ => v.clone(),
                        }
                    }
                    (_, Some(y)) => difference(v, y),
                    (_, None) => v.clone(),
                };
                (k.clone(), d)
            })
            .collect(),
        _ => after.clone(),
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum Gossip {
    Proof(ProofKey, Vec<u8>),
    /// A piece with its Merkle path and its producer's signature over the root.
    Piece(#[serde(with = "serde_bytes")] Vec<u8>, Piece),
}

#[derive(Debug, Serialize, Deserialize)]
enum Request {
    Announce(ProofKey, u32),
    Fetch(ProofKey),
}

#[derive(Debug, Serialize, Deserialize)]
enum Response {
    Ack,
    Missing,
    Proof(#[serde(with = "serde_bytes")] Vec<u8>),
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    gossip: gossipsub::Behaviour,
    pull: rr::cbor::Behaviour<Request, Response>,
    waggle: Toggle<waggle::behaviour::Behaviour>,
}

type ProofSwarm = Swarm<Behaviour>;

pub(super) fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(2 * 1024 * 1024)
        .reject_trailing_bytes()
}

fn log(event: serde_json::Value) {
    println!("{event}");
}

struct Run<'a> {
    cfg: &'a NodeConfig,
    settings: &'a Settings,
    start: Instant,
    topic: IdentTopic,

    assembly: Assembly,
    pulls: Pulls,
    whole: BTreeMap<ProofKey, Vec<u8>>,
    pending: HashMap<rr::OutboundRequestId, (ProofKey, u32)>,
    allowed: BTreeMap<ProofKey, PeerId>,
    keys: BTreeMap<ProofKey, PublicKey>,
    waggle: Option<ProofWaggle>,
    waggle_pull: Option<ProofWagglePull>,
}

impl Run<'_> {
    fn bytes(&self) -> usize {
        self.cfg.experiment.aggregate_proof_bytes
    }

    fn announce(&mut self, swarm: &mut ProofSwarm, key: ProofKey) {
        for peer in swarm.connected_peers().copied().collect::<Vec<_>>() {
            swarm
                .behaviour_mut()
                .pull
                .send_request(&peer, Request::Announce(key, self.cfg.node_id));
        }
    }

    fn complete(&self, key: ProofKey) {
        log(
            serde_json::json!({"event":"proof_complete", "node_id":self.cfg.node_id,
            "subnet":key.subnet, "producer":key.producer, "ms":self.start.elapsed().as_millis()}),
        );
    }

    fn hold(&mut self, swarm: &mut ProofSwarm, key: ProofKey, data: Vec<u8>) {
        if self.pulls.finish(key) {
            self.whole.insert(key, data);
            self.complete(key);
            self.announce(swarm, key);
        }
    }

    fn fetch(&mut self, swarm: &mut ProofSwarm, key: ProofKey, provider: Option<u32>) {
        if let Some(id) = provider {
            let request_id = swarm
                .behaviour_mut()
                .pull
                .send_request(&peer_id_for(id), Request::Fetch(key));
            self.pending.insert(request_id, (key, id));
        }
    }

    fn on_pull(&mut self, swarm: &mut ProofSwarm, event: rr::Event<Request, Response>) {
        match event {
            rr::Event::Message { peer, message } => match message {
                Message::Request {
                    request, channel, ..
                } => {
                    let response = match request {
                        Request::Announce(key, id) => {
                            if self.allowed.contains_key(&key)
                                && !self.pulls.holds(key)
                                && peer_id_for(id) == peer
                            {
                                let provider = self.pulls.announce(key, id);
                                self.fetch(swarm, key, provider);
                            }
                            Response::Ack
                        }
                        Request::Fetch(key) => self
                            .whole
                            .get(&key)
                            .cloned()
                            .map_or(Response::Missing, Response::Proof),
                    };
                    let _ = swarm.behaviour_mut().pull.send_response(channel, response);
                }
                Message::Response {
                    request_id,
                    response,
                } => {
                    if let Some((key, id)) = self.pending.remove(&request_id) {
                        match response {
                            Response::Proof(data) if data.len() == self.bytes() => {
                                self.hold(swarm, key, data)
                            }
                            _ => {
                                let next = self.pulls.failed(key, id);
                                self.fetch(swarm, key, next);
                            }
                        }
                    }
                }
            },
            rr::Event::OutboundFailure { request_id, .. } => {
                if let Some((key, id)) = self.pending.remove(&request_id) {
                    let next = self.pulls.failed(key, id);
                    self.fetch(swarm, key, next);
                }
            }
            _ => {}
        }
    }

    fn publish(&self, swarm: &mut ProofSwarm, topic: &IdentTopic, message: Gossip) -> Result<()> {
        swarm
            .behaviour_mut()
            .gossip
            .publish(topic.clone(), codec().serialize(&message)?)
            .with_context(|| format!("node {} publishing {topic}", self.cfg.node_id))?;
        Ok(())
    }

    fn accept_piece(&mut self, signature: &[u8], piece: &Piece) -> MessageAcceptance {
        let Some(producer) = self.keys.get(&piece.key) else {
            return MessageAcceptance::Reject;
        };
        match self.assembly.admit(
            producer,
            signature,
            piece,
            self.settings.chunks,
            self.cfg.experiment.aggregate_proof_bytes,
        ) {
            Admission::Invalid => MessageAcceptance::Reject,
            // The relaying peer may hold the proof to the other signed root in good faith.
            Admission::Conflict => MessageAcceptance::Ignore,
            Admission::Held { complete } => {
                if complete {
                    self.complete(piece.key);
                }
                MessageAcceptance::Accept
            }
        }
    }

    fn on_gossip(
        &mut self,
        swarm: &mut ProofSwarm,
        peer: PeerId,
        id: gossipsub::MessageId,
        message: gossipsub::Message,
    ) {
        use MessageAcceptance::{Accept, Reject};
        let result = match codec().deserialize(&message.data) {
            Ok(Gossip::Proof(key, bytes))
                if self.settings.mode == Mode::Gossipsub
                    && message.topic == self.topic.hash()
                    && self.allowed.get(&key) == message.source.as_ref()
                    && message.source.is_some()
                    && bytes.len() == self.bytes() =>
            {
                self.complete(key);
                Accept
            }
            // Every piece message carries the root signature: a publisher cannot know
            // which receivers already hold it.
            Ok(Gossip::Piece(signature, piece))
                if self.settings.mode == Mode::Eip8411
                    && message.topic == self.topic.hash()
                    && self.allowed.get(&piece.key) == message.source.as_ref()
                    && message.source.is_some() =>
            {
                self.accept_piece(&signature, &piece)
            }
            _ => Reject,
        };
        report_validation(swarm, id, peer, result);
    }
}

fn report_validation(
    swarm: &mut ProofSwarm,
    id: gossipsub::MessageId,
    peer: PeerId,
    result: MessageAcceptance,
) {
    if let Err(err) = swarm
        .behaviour_mut()
        .gossip
        .report_message_validation_result(&id, &peer, result)
    {
        tracing::warn!(%err, "could not forward validated gossip");
    }
}

pub fn run(cfg: &NodeConfig, settings: &Settings) -> Result<()> {
    let experiment = &cfg.experiment;
    ensure!(
        (1..=256).contains(&settings.chunks) && settings.chunks.is_power_of_two(),
        "invalid proof chunk count"
    );
    ensure!(
        experiment.aggregate_proof_bytes <= 2 * 1024 * 1024 - 1024,
        "proof exceeds the experiment GossipSub bound"
    );
    ensure!(
        settings.commitment_lead_ms < settings.release_ms,
        "commitment must be sent after startup"
    );
    ensure!(
        settings.waggle_fanout >= 1,
        "WOOF must push each piece to at least one peer"
    );
    ensure!(
        settings.waggle_ec_data_chunks == 0
            || (settings.mode == Mode::Waggle && settings.waggle_ec_data_chunks < settings.chunks),
        "erasure coding needs WOOF and fewer data chunks than chunks"
    );
    ensure!(
        settings.round_producers.is_empty()
            || settings.round_producers.len() == settings.rounds as usize,
        "one producer list per round"
    );
    ensure!(
        settings.rounds >= 1
            && (settings.rounds == 1
                || settings.slot_ms > settings.latest_offset() + settings.commitment_lead_ms)
            && settings.producers.iter().all(|p| p.subnet < ROUND_SUBNETS)
            && settings.all_producers().all(|p| p.subnet < ROUND_SUBNETS),
        "invalid proof rounds"
    );
    ensure!(
        settings.waggle_header_bytes == 0
            || settings.waggle_header_bytes >= COMMITMENT_SIGNATURE_BYTES,
        "a header holds at least the root signature"
    );
    ensure!(
        settings
            .round_start(settings.rounds - 1)
            .saturating_add(settings.latest_offset())
            < experiment.run_timeout_secs.saturating_mul(1000),
        "proof release exceeds run duration"
    );
    settings.check_faults(experiment.run_timeout_secs.saturating_mul(1000))?;
    // A host that crashes returns early: the runtime goes with every socket and task,
    // so nothing more is sent, not even a connection close.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run_async(cfg, settings))
}

pub(super) fn prepare(key: ProofKey, config: &ExperimentConfig) -> Vec<u8> {
    let mut data = vec![0; config.aggregate_proof_bytes];
    let mut seed = Sha256::new();
    seed.update(config.geo_seed.to_le_bytes());
    seed.update(key.subnet.to_le_bytes());
    seed.update(key.producer.to_le_bytes());
    StdRng::from_seed(seed.finalize().into()).fill_bytes(&mut data);
    data
}

async fn run_async(cfg: &NodeConfig, settings: &Settings) -> Result<()> {
    let announce_mode = settings.announce_mode(cfg.node_id)?;
    let start = Instant::now();
    let experiment = &cfg.experiment;
    let key = node_keypair(cfg.node_id);
    let waggle_topic = format!("/leansim/{}/subnet-proof-waggle/1", experiment.run_id).into_bytes();
    let roster: Vec<ProofKey> = settings.roster().into_iter().map(|(_, key)| key).collect();
    let uses_waggle = matches!(settings.mode, Mode::Waggle | Mode::AnnouncePullWaggle);
    let waggle = uses_waggle.then(|| {
        let config = waggle::config::Config::default()
            .set_max_topic_subscription(1)
            .set_topic_whitelist(Some([waggle_topic.clone()].into()));
        if settings.mode == Mode::AnnouncePullWaggle {
            // Whole proofs, and every announce of a round may wait behind one.
            return waggle::behaviour::Behaviour::new(
                config
                    .set_max_protobuf_size(ProofWagglePull::max_message_bytes(
                        experiment.aggregate_proof_bytes,
                    ))
                    .set_max_send_queue_limit(
                        std::num::NonZeroUsize::new(SEND_QUEUE).expect("nonzero"),
                    ),
            );
        }
        let config = if settings.waggle_send_queue > 0 {
            config.set_max_send_queue_limit(
                std::num::NonZeroUsize::new(settings.waggle_send_queue).expect("nonzero"),
            )
        } else {
            config
        };
        waggle::behaviour::Behaviour::new(
            config.set_max_protobuf_size(
                settings
                    .chunked_bytes(experiment.aggregate_proof_bytes)
                    .div_ceil(settings.chunks)
                    + settings.waggle_header_bytes.max(COMMITMENT_SIGNATURE_BYTES)
                    + settings.waggle_object_id_bytes
                    + 1024,
            ),
        )
    });
    // LeanSim signs all pubsub messages at the transport layer. At the application layer
    // a piece is accepted only if its Merkle path leads to a root its producer signed. On
    // GossipSub every piece carries that signature; on Waggle only a peer's first chunk does.
    let gossip = gossipsub::Behaviour::new(
        gossipsub::MessageAuthenticity::Signed(key.clone()),
        gossipsub_config(experiment)?,
    )
    .map_err(anyhow::Error::msg)?;
    let pull = rr::cbor::Behaviour::new(
        [(
            StreamProtocol::new("/leansim/subnet-proof-bench/1"),
            rr::ProtocolSupport::Full,
        )],
        rr::Config::default().with_request_timeout(FETCH_TIMEOUT),
    );
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic_config(|mut quic| {
            if settings.quic_idle_timeout_ms > 0 {
                quic.max_idle_timeout = settings.quic_idle_timeout_ms;
            }
            quic
        })
        .with_behaviour(|_| Behaviour {
            gossip,
            pull,
            waggle: waggle.into(),
        })?
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(Duration::from_secs(experiment.run_timeout_secs + 10))
        })
        .build();
    let mut run = Run {
        cfg,
        settings,
        start,
        topic: IdentTopic::new(format!("/leansim/{}/subnet-proof", experiment.run_id)),
        assembly: Assembly::default(),
        pulls: Pulls::default(),
        whole: BTreeMap::new(),
        pending: HashMap::new(),
        allowed: roster
            .iter()
            .map(|&key| (key, peer_id_for(key.producer)))
            .collect(),
        keys: roster
            .iter()
            .map(|&key| (key, node_keypair(key.producer).public()))
            .collect(),
        waggle: (settings.mode == Mode::Waggle).then(|| {
            ProofWaggle::new(
                cfg.node_id,
                experiment.geo_seed,
                settings.chunks,
                settings.chunked_bytes(experiment.aggregate_proof_bytes),
                waggle_topic.clone(),
                roster.iter().copied(),
            )
            .with_erasure_coding(settings.waggle_ec_data_chunks)
            .with_fanout(settings.waggle_fanout)
            .with_push_window(Duration::from_millis(settings.waggle_push_window_ms))
            .with_oldest_first(settings.waggle_oldest_first)
            .with_ordered_pushes(settings.waggle_ordered_pushes)
            .with_request_delay(Duration::from_millis(settings.waggle_request_delay_ms))
            .with_withholding(settings.withholders.contains(&cfg.node_id))
            .with_request_caps(settings.request_caps(cfg.node_id))
            .with_outstanding_series(settings.waggle_outstanding_series)
            .with_max_requests_per_peer(settings.max_requests_per_peer(cfg.node_id))
            .with_aggregator_windows(
                settings.waggle_aggregator_requests_per_peer,
                settings
                    .aggregator_windows(cfg.node_id)
                    .into_iter()
                    .map(|(round, ms)| (round, start + Duration::from_millis(ms)))
                    .collect(),
            )
            .with_wire(
                WireOptions {
                    object_id_bytes: settings.waggle_object_id_bytes,
                    header_padding: settings
                        .waggle_header_bytes
                        .saturating_sub(COMMITMENT_SIGNATURE_BYTES),
                    skip_complete_peers: settings.waggle_skip_complete_peers,
                    skip_covering_peers: settings.waggle_skip_covering_peers,
                    push_skips_received: settings.waggle_push_skips_received,
                    stats: settings.woof_wire_stats,
                    announce: announce_mode,
                    announce_interval: Duration::from_millis(settings.waggle_announce_interval_ms),
                },
                start,
            )
        }),
        waggle_pull: (settings.mode == Mode::AnnouncePullWaggle).then(|| {
            ProofWagglePull::new(
                cfg.node_id,
                experiment.aggregate_proof_bytes,
                waggle_topic.clone(),
                roster.iter().copied(),
            )
            .with_withholding(settings.withholders.contains(&cfg.node_id))
        }),
    };
    let waggle_rx = swarm
        .behaviour_mut()
        .waggle
        .as_mut()
        .map(|w| w.subscribe(waggle_topic).expect("new proof topic"));
    if matches!(settings.mode, Mode::Gossipsub | Mode::Eip8411) {
        swarm.behaviour_mut().gossip.subscribe(&run.topic)?;
    }
    swarm.listen_on(cfg.listen_addr.parse()?)?;
    for address in &cfg.seed_addrs {
        swarm.dial(address.parse::<Multiaddr>()?)?;
    }
    // Release times are independent of network mode and stagger by producer duty.
    let mut releases = release_schedule(settings, cfg.node_id);

    let timeout = experiment.run_timeout_secs * 1000;
    // One snapshot of the counters at the start of each round's traffic count.
    let mut marks: VecDeque<u64> = settings.marks().into();
    let mut snapshots = Vec::new();
    let mut drive = interval_at(start + Duration::from_millis(marks[0]), DRIVE_INTERVAL);
    drive.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let waggle_proofs = settings.mode == Mode::Waggle;
    let crash = settings.crash_at(cfg.node_id);
    // Peers that will crash: when this host drops its connection to one shows how long
    // the crash went unnoticed.
    let crashing: BTreeMap<PeerId, u32> = settings
        .crashing
        .iter()
        .map(|&id| (peer_id_for(id), id))
        .collect();
    loop {
        let due = releases.first().map_or(timeout, |k| k.0);
        let due = marks.front().map_or(due, |&mark| due.min(mark));
        let due = crash.map_or(due, |at| due.min(at));
        tokio::select! {
            biased;
            _ = sleep_until(start + Duration::from_millis(due)) => {
                if marks.front() == Some(&due) {
                    marks.pop_front();
                    snapshots.push(counters(&run)?);
                }
                if crash == Some(due) {
                    log(serde_json::json!({"event":"proof_crash", "node_id":cfg.node_id,
                        "ms":start.elapsed().as_millis()}));
                    break;
                }
                if due == timeout { break; }
                while releases.first().is_some_and(|k| k.0 == due) {
                    let (_, key) = releases.pop_first().expect("due release");
                    log(serde_json::json!({"event":"proof_release", "node_id":cfg.node_id,
                        "subnet":key.subnet, "producer":key.producer, "ms":start.elapsed().as_millis()}));
                    let neighbours = swarm.connected_peers().count();
                    if neighbours == 0 { bail!("producer {} has no connected peers at release", cfg.node_id); }
                    match settings.mode {
                        Mode::AnnouncePull => run.hold(&mut swarm, key, prepare(key, experiment)),
                        Mode::Gossipsub => {
                            run.publish(&mut swarm, &run.topic, Gossip::Proof(key, prepare(key, experiment)))?;
                            run.complete(key);
                        }
                        Mode::Eip8411 => {
                            let (root, chunks) = pieces(key, &prepare(key, experiment), settings.chunks);
                            let signature = sign_commitment(&node_keypair(cfg.node_id), key, root)?;
                            for piece in chunks {
                                run.publish(&mut swarm, &run.topic, Gossip::Piece(signature.clone(), piece))?;
                            }
                            run.complete(key);
                        }
                        Mode::Waggle => {
                            let waggle = run.waggle.as_mut().expect("Waggle mode");
                            let (root, chunks) =
                                pieces(key, &waggle.payload(prepare(key, experiment)), settings.chunks);
                            waggle.release(key, root, chunks)?;
                            run.complete(key);
                        }
                        Mode::AnnouncePullWaggle => {
                            run.waggle_pull.as_mut().expect("Waggle announce-and-pull mode").release(key, prepare(key, experiment))?;
                            run.complete(key);
                        }
                    }
                }
            }
            _ = drive.tick(), if waggle_proofs => {
                run.waggle.as_mut().expect("Waggle mode").drive();
            }
            _ = sleep_until(run.waggle_pull.as_ref().and_then(ProofWagglePull::next_due).unwrap_or_else(|| Instant::now() + Duration::from_secs(3600))), if run.waggle_pull.is_some() => {
                run.waggle_pull.as_mut().expect("Waggle announce-and-pull mode").drive();
            }
            Ok(event) = async { waggle_rx.as_ref().expect("Waggle mode").recv().await }, if waggle_rx.is_some() => {
                let done = match (&mut run.waggle, &mut run.waggle_pull) {
                    (Some(w), _) => w.on_topic(event),
                    (None, Some(p)) => p.on_topic(event),
                    (None, None) => None,
                };
                if let Some(key) = done {
                    run.complete(key);
                }
            }
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, num_established, .. } => {
                    if settings.mode == Mode::AnnouncePull && num_established.get() == 1 {
                        for key in run.whole.keys().copied() {
                            swarm.behaviour_mut().pull.send_request(&peer_id, Request::Announce(key, cfg.node_id));
                        }
                    }
                }
                SwarmEvent::ConnectionClosed { peer_id, connection_id, .. } => {
                    if let Some(&peer) = crashing.get(&peer_id) {
                        log(serde_json::json!({"event":"proof_peer_lost", "node_id":cfg.node_id,
                            "peer":peer, "ms":start.elapsed().as_millis()}));
                    }
                    if let Some(waggle) = &mut run.waggle {
                        waggle.disconnected(peer_id, connection_id);
                    }
                    if let Some(pull) = &mut run.waggle_pull {
                        pull.disconnected(peer_id, connection_id);
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Waggle(event)) => {
                    if let Some(waggle) = &mut run.waggle {
                        waggle.on_behaviour(event);
                    } else if let Some(pull) = &mut run.waggle_pull {
                        pull.on_behaviour(event);
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Pull(event)) if settings.mode == Mode::AnnouncePull => run.on_pull(&mut swarm, event),
                SwarmEvent::Behaviour(BehaviourEvent::Gossip(gossipsub::Event::Message { propagation_source, message_id, message })) => {
                    run.on_gossip(&mut swarm, propagation_source, message_id, message);
                }
                _ => {}
            }
        }
    }
    // A host that crashed reports the rounds it started, the last one up to the crash.
    ensure!(
        crash.is_some() || snapshots.len() == settings.rounds as usize,
        "measurement never started"
    );
    snapshots.push(counters(&run)?);
    let pending = match (&run.waggle, &run.waggle_pull) {
        (Some(waggle), _) => waggle.pending(),
        (None, Some(pull)) => pull.pending(),
        (None, None) => run.pending.len(),
    };
    // Round r's traffic runs from its mark to the next round's, the last to the end.
    for (round, pair) in snapshots.windows(2).enumerate() {
        let mut event = difference(&pair[1], &pair[0]);
        // Push counts belong to the round's proofs, not to its time window.
        if let Some(waggle) = &run.waggle {
            let round = u32::try_from(round)?;
            event["woof_push"] =
                serde_json::to_value(waggle.push_stats(|key| key.subnet / ROUND_SUBNETS == round))?;
            if settings.woof_wire_stats {
                event["woof_wire"] = serde_json::to_value(
                    waggle.wire_stats(|key| key.subnet / ROUND_SUBNETS == round),
                )?;
            }
        }
        event["event"] = "proof_traffic".into();
        event["node_id"] = cfg.node_id.into();
        event["round"] = round.into();
        event["peers"] = swarm.connected_peers().count().into();
        event["pending_fetches"] = pending.into();
        log(event);
    }
    if let Some(waggle) = run.waggle.as_ref().filter(|_| settings.woof_wire_stats) {
        log({
            let mut event = serde_json::json!({"event": "woof_series", "node_id": cfg.node_id,
                "bucket_ms": SERIES_BUCKET.as_millis(), "bytes": waggle.wire_series()});
            if let Some(outstanding) = waggle.outstanding_series() {
                event["outstanding"] = serde_json::to_value(outstanding)?;
            }
            event
        });
    }
    if let Some(waggle) = run.waggle.as_ref().filter(|_| settings.woof_proof_timeline) {
        let ms = |at: Instant| at.saturating_duration_since(start).as_millis();
        for (key, heard, first_request) in waggle.timeline() {
            log(
                serde_json::json!({"event": "proof_timeline", "node_id": cfg.node_id,
                "subnet": key.subnet, "producer": key.producer, "heard_ms": ms(heard),
                "first_request_ms": first_request.map(ms)}),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_sent_ahead_of_a_release() {
        let key = ProofKey {
            subnet: 2,
            producer: 7,
        };
        for mode in [
            Mode::AnnouncePull,
            Mode::Gossipsub,
            Mode::Eip8411,
            Mode::Waggle,
            Mode::AnnouncePullWaggle,
        ] {
            let settings = Settings {
                mode,
                release_ms: 5000,
                stagger_ms: 0,
                commitment_lead_ms: 500,
                chunks: 64,
                producers: vec![key],
                rounds: 1,
                slot_ms: 0,
                aggregator_delay_ms: 0,
                waggle_fanout: DEFAULT_FANOUT,
                waggle_push_window_ms: 250,
                waggle_oldest_first: false,
                waggle_ordered_pushes: false,
                waggle_request_delay_ms: 100,
                withholders: Vec::new(),
                crashing: Vec::new(),
                crash_ms: 0,
                round_producers: Vec::new(),
                waggle_object_id_bytes: 0,
                waggle_header_bytes: 0,
                waggle_send_queue: 0,
                waggle_skip_complete_peers: false,
                waggle_skip_covering_peers: false,
                waggle_push_skips_received: false,
                woof_wire_stats: false,
                waggle_announce_mode: AnnounceSetting::All,
                waggle_announce_peers: 0,
                quic_idle_timeout_ms: 0,
                waggle_announce_interval_ms: 0,
                waggle_announce_all_hosts: Vec::new(),
                waggle_max_outstanding: 0,
                waggle_max_outstanding_per_peer: 0,
                waggle_request_cap_hosts: Vec::new(),
                waggle_outstanding_series: false,
                waggle_max_requests_per_peer: 0,
                waggle_max_requests_per_peer_hosts: Vec::new(),
                waggle_ec_data_chunks: 0,
                waggle_aggregator_requests_per_peer: 0,
                woof_proof_timeline: false,
            };
            assert_eq!(
                release_schedule(&settings, 7)
                    .into_iter()
                    .collect::<Vec<_>>(),
                vec![(5000, key)]
            );
            assert!(release_schedule(&settings, 8).is_empty());
        }
    }

    #[test]
    fn each_round_releases_new_proofs_one_slot_later() {
        let key = ProofKey {
            subnet: 2,
            producer: 7,
        };
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 6000, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key], "rounds": 2, "slot_ms": 12000}))
        .unwrap();
        let later = ProofKey {
            subnet: 2 + ROUND_SUBNETS,
            producer: 7,
        };
        assert_eq!(
            release_schedule(&settings, 7)
                .into_iter()
                .collect::<Vec<_>>(),
            vec![(6000, key), (18000, later)]
        );
        assert_eq!(settings.marks(), vec![5500, 17500]);
        // Settings written before rounds existed still mean one round.
        let old: Settings = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 5000, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key]}))
        .unwrap();
        assert_eq!(old.roster(), vec![(0, key)]);
        assert_eq!(old.waggle_fanout, DEFAULT_FANOUT);
        assert_eq!(old.waggle_push_window_ms, 250);
        assert!(!old.waggle_oldest_first && !old.waggle_ordered_pushes);
        assert_eq!(old.waggle_request_delay_ms, 100);
    }

    #[test]
    fn aggregators_release_in_roster_order_one_delay_apart() {
        let key = |subnet, producer| ProofKey { subnet, producer };
        // Roster order is position order per subnet: 7 then 9 then 3 on subnet 0.
        let producers = vec![key(0, 7), key(1, 8), key(0, 9), key(1, 4), key(0, 3)];
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "mode": "announce_pull", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": producers, "rounds": 2, "slot_ms": 12000,
            "aggregator_delay_ms": 600}))
        .unwrap();
        assert_eq!(settings.positions(), vec![0, 0, 1, 1, 2]);
        assert_eq!(settings.latest_offset(), 1200);
        let at = |node| {
            release_schedule(&settings, node)
                .into_iter()
                .map(|(ms, _)| ms)
                .collect::<Vec<_>>()
        };
        assert_eq!(at(7), vec![10200, 22200]);
        assert_eq!(at(8), vec![10200, 22200]);
        assert_eq!(at(9), vec![10800, 22800]);
        assert_eq!(at(4), vec![10800, 22800]);
        assert_eq!(at(3), vec![11400, 23400]);
        // The traffic count still starts before the first aggregator of each round.
        assert_eq!(settings.marks(), vec![9700, 21700]);
        // Settings written before the delay existed release every aggregator together.
        let old: Settings = serde_json::from_value(serde_json::json!({
            "mode": "announce_pull", "release_ms": 6000, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key(0, 7), key(0, 9)], "rounds": 2, "slot_ms": 12000}))
        .unwrap();
        assert_eq!(release_schedule(&old, 9).into_iter().map(|(ms, _)| ms).collect::<Vec<_>>(), vec![6000, 18000]);
    }

    #[test]
    fn each_round_can_have_its_own_producers() {
        let key = |subnet, producer| ProofKey { subnet, producer };
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key(0, 7), key(0, 9)], "rounds": 2, "slot_ms": 12000,
            "aggregator_delay_ms": 600,
            "round_producers": [[key(0, 7), key(0, 9)], [key(0, 9), key(1, 7), key(0, 3)]]}))
        .unwrap();
        let at = |node| {
            release_schedule(&settings, node)
                .into_iter()
                .collect::<Vec<_>>()
        };
        let later = |subnet, producer| key(subnet + ROUND_SUBNETS, producer);
        // Positions are per round: 9 is second in round 0 and first in round 1.
        assert_eq!(at(7), vec![(10200, key(0, 7)), (22200, later(1, 7))]);
        assert_eq!(at(9), vec![(10800, key(0, 9)), (22200, later(0, 9))]);
        assert_eq!(at(3), vec![(22800, later(0, 3))]);
        assert_eq!(settings.roster().len(), 5);
        assert_eq!(settings.latest_offset(), 600);
        // Settings without them keep one roster for every round.
        let old: Settings = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key(0, 7)], "rounds": 2, "slot_ms": 12000}))
        .unwrap();
        assert_eq!(old.roster(), vec![(0, key(0, 7)), (1, later(0, 7))]);
        assert!(!old.waggle_skip_complete_peers && !old.woof_wire_stats);
        assert!(!old.waggle_skip_covering_peers);
        assert_eq!(old.announce_mode(7).unwrap(), AnnounceMode::All);
        assert!(old.waggle_announce_all_hosts.is_empty());
        assert_eq!(old.request_caps(7), RequestCaps::default());
        assert!(!old.waggle_outstanding_series);
        assert_eq!(old.waggle_max_requests_per_peer, 0);
        assert_eq!(old.max_requests_per_peer(7), 1);
        // The per-peer limit applies to the listed hosts only, or to every host when none is.
        let limited = |extra: serde_json::Value| {
            let mut value = serde_json::json!({
                "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
                "chunks": 64, "producers": [key(0, 7)], "waggle_max_requests_per_peer": 16});
            value
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<Settings>(value).unwrap()
        };
        let everyone = limited(serde_json::json!({}));
        assert_eq!(everyone.max_requests_per_peer(3), 16);
        assert_eq!(everyone.max_requests_per_peer(7), 16);
        let listed = limited(serde_json::json!({"waggle_max_requests_per_peer_hosts": [3]}));
        assert_eq!(listed.max_requests_per_peer(3), 16);
        assert_eq!(listed.max_requests_per_peer(7), 1);
        assert_eq!(old.waggle_aggregator_requests_per_peer, 0);
        assert!(old.aggregator_windows(7).is_empty() && !old.woof_proof_timeline);
        // An aggregator's window per round ends at its own last release of that round;
        // position 0 ends where the round's first proof appears.
        let staggered: Settings = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key(0, 7)], "rounds": 2, "slot_ms": 12000,
            "aggregator_delay_ms": 600, "waggle_aggregator_requests_per_peer": 16,
            "round_producers": [[key(0, 7), key(0, 9), key(1, 4), key(1, 9)],
                                [key(0, 9), key(0, 3)]]}))
        .unwrap();
        assert_eq!(
            staggered.aggregator_windows(9),
            BTreeMap::from([(0, 10800), (1, 22200)])
        );
        assert_eq!(
            staggered.aggregator_windows(3),
            BTreeMap::from([(1, 22800)])
        );
        assert_eq!(
            staggered.aggregator_windows(7),
            BTreeMap::from([(0, 10200)])
        );
        assert!(staggered.aggregator_windows(5).is_empty());
        // No erasure coding: the producer cuts the proof itself.
        assert_eq!(old.waggle_ec_data_chunks, 0);
        assert_eq!(old.chunked_bytes(174_600), 174_600);
        let coded: Settings = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 128, "producers": [key(0, 7)], "waggle_ec_data_chunks": 64}))
        .unwrap();
        assert_eq!(coded.chunked_bytes(174_600), 128 * 2729);
        // The caps apply to the listed hosts only, or to every host when none is listed.
        let capped = |extra: serde_json::Value| {
            let mut value = serde_json::json!({
                "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
                "chunks": 64, "producers": [key(0, 7)], "waggle_max_outstanding": 600,
                "waggle_max_outstanding_per_peer": 8});
            value
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<Settings>(value).unwrap()
        };
        let both = RequestCaps {
            total: Some(600),
            per_peer: Some(8),
        };
        assert_eq!(capped(serde_json::json!({})).request_caps(3), both);
        let listed = capped(serde_json::json!({"waggle_request_cap_hosts": [3]}));
        assert_eq!(listed.request_caps(3), both);
        assert_eq!(listed.request_caps(4), RequestCaps::default());
        let total_only = capped(serde_json::json!({"waggle_max_outstanding_per_peer": 0}));
        assert_eq!(
            total_only.request_caps(3),
            RequestCaps {
                total: Some(600),
                per_peer: None
            }
        );
        assert_eq!(old.quic_idle_timeout_ms, 0);
        assert_eq!(old.waggle_announce_interval_ms, 0);
        let mode = |extra: serde_json::Value| {
            let mut value = serde_json::json!({
                "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
                "chunks": 64, "producers": [key(0, 7)]});
            value.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<Settings>(value).unwrap().announce_mode(7)
        };
        assert_eq!(
            mode(serde_json::json!({"waggle_announce_mode": "stale", "waggle_announce_peers": 6}))
                .unwrap(),
            AnnounceMode::Stale(6)
        );
        assert!(mode(serde_json::json!({"waggle_announce_mode": "stale"})).is_err());
        // Listed hosts announce to every peer; the others keep the stale rule.
        let mixed: Settings = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key(0, 7)], "waggle_announce_mode": "stale",
            "waggle_announce_peers": 4, "waggle_announce_all_hosts": [7, 9]}))
        .unwrap();
        assert_eq!(mixed.announce_mode(7).unwrap(), AnnounceMode::All);
        assert_eq!(mixed.announce_mode(9).unwrap(), AnnounceMode::All);
        assert_eq!(mixed.announce_mode(8).unwrap(), AnnounceMode::Stale(4));
        let random: Result<Settings, _> = serde_json::from_value(serde_json::json!({
            "mode": "waggle", "release_ms": 10200, "stagger_ms": 0, "commitment_lead_ms": 500,
            "chunks": 64, "producers": [key(0, 7)], "waggle_announce_mode": "random"}));
        assert!(random.is_err());
        assert_eq!(
            (
                old.waggle_object_id_bytes,
                old.waggle_header_bytes,
                old.waggle_send_queue
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn faulty_hosts_are_named_in_the_settings_and_never_produce() {
        let key = |subnet, producer| ProofKey { subnet, producer };
        let settings = |mode: &str, extra: serde_json::Value| -> Settings {
            let mut value = serde_json::json!({"mode": mode, "release_ms": 10200, "stagger_ms": 0,
                "commitment_lead_ms": 500, "chunks": 64, "producers": [key(0, 7)],
                "rounds": 2, "slot_ms": 12000});
            value
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value(value).unwrap()
        };
        // Settings written before faults existed have none.
        let old = settings("waggle", serde_json::json!({}));
        assert!(old.withholders.is_empty() && old.crashing.is_empty());
        assert_eq!(old.crash_at(3), None);
        old.check_faults(40_000).unwrap();
        // A crashing host stops at the given time; the others run on.
        let crash = settings(
            "waggle",
            serde_json::json!({"crashing": [3, 5], "crash_ms": 23200}),
        );
        assert_eq!((crash.crash_at(3), crash.crash_at(4)), (Some(23200), None));
        crash.check_faults(40_000).unwrap();
        assert!(crash.check_faults(23_200).is_err());
        // Both Waggle arms can withhold; the others cannot.
        for (mode, ok) in [
            ("waggle", true),
            ("announce_pull_waggle", true),
            ("announce_pull", false),
            ("gossipsub", false),
            ("eip8411", false),
        ] {
            let withhold = settings(mode, serde_json::json!({"withholders": [3]}));
            assert_eq!(withhold.check_faults(40_000).is_ok(), ok, "{mode}");
        }
        // A producer neither withholds nor crashes, so every proof is released.
        assert!(settings("waggle", serde_json::json!({"withholders": [7]}))
            .check_faults(40_000)
            .is_err());
        assert!(settings(
            "waggle",
            serde_json::json!({"crashing": [7], "crash_ms": 23200})
        )
        .check_faults(40_000)
        .is_err());
    }

    #[test]
    fn a_round_counts_only_its_own_traffic() {
        let before = serde_json::json!({"bytes": 100, "chunks_signed": 3,
            "waggle_pull": {"fetches_sent": 10, "proofs_sent": 9}});
        let after = serde_json::json!({"bytes": 250, "chunks_signed": 5,
            "waggle_pull": {"fetches_sent": 40, "proofs_sent": 30}});
        assert_eq!(
            difference(&after, &before),
            serde_json::json!({"bytes": 150, "chunks_signed": 2,
                "waggle_pull": {"fetches_sent": 30, "proofs_sent": 21}})
        );
    }
}
