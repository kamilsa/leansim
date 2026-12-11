#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Generate and run a leansim Shadow experiment."""

import argparse
import csv
import functools
import hashlib
import json
import math
import os
import random
import shutil
import subprocess
import sys
import tomllib
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
from typing import NoReturn


REPO_ROOT = Path(__file__).resolve().parent
LEANSIM_BIN_DOCKER = "/opt/leansim/leansim"
LEANSIM_BIN_NATIVE = REPO_ROOT / "target" / "release" / "leansim"
SEED_PEER_COUNT = 50
# Default peers a host needs on a subnet it only publishes to (fanout), overridable
# with publish_subnet_peer_count; subscribed subnets need gossipsub_mesh_n instead.
PUBLISH_SUBNET_PEER_COUNT = 2
RUNNER_SECTIONS = {"run", "docker", "output"}
# Mirrors network::swarm::warmup_ms: a host dialing more than WARMUP_DIAL_THRESHOLD
# peers needs the long mesh warmup before signing.
WARMUP_DIAL_THRESHOLD = 200
SHORT_WARMUP_MS = 1500
LONG_WARMUP_MS = 3000
# leanVM's aggregate() takes at most MAX_RECURSIONS = 16 child proofs.
MAX_RECURSION_ARITY = 16
# The proof protocol's CBOR codec reads at most 10 MiB per response; keep headroom.
MAX_PROOF_BYTES = 8 * 1024 * 1024
# Per-hop signature sync modes (config::experiment::SignatureSync).
SIGNATURE_SYNC_MODES = ("none", "bitmap_pull", "coded_repair")
SIGNATURE_PROPAGATION_MODES = ("gossipsub", "bundled")
# Protocols that carry subnet signatures (config::experiment::SignatureTransport).
SIGNATURE_TRANSPORTS = ("gossipsub", "waggle")
# How waggle picks push peers (config::experiment::WagglePushSelection).
WAGGLE_PUSH_SELECTIONS = ("fixed", "hashed")
# Host classes with churn settings of their own (<class>_churn_fraction and so on).
CHURN_CLASSES = ("regular", "supernode")
# Removed config keys and why; the launcher rejects them instead of ignoring them.
_GLOBAL_AGGREGATION_REMOVED = "dedicated global aggregators were replaced by recursive_aggregation (attesters in recursive groups)"
REMOVED_KEYS = {
    "global_aggregator_count": _GLOBAL_AGGREGATION_REMOVED,
    "global_proof_target": _GLOBAL_AGGREGATION_REMOVED,
    "global_aggregation_rate": "replaced by recursive_aggregation_time_ms (time per recursive proof)",
    "proof_payload_bytes": "renamed to aggregate_proof_bytes",
    "validator_map": "located-map placement was removed; use node_map with nodes.csv",
}


def die(message: str) -> NoReturn:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def log(message: str) -> None:
    print(f"[shadow-sim] {message}")


def as_int(value: object, name: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        die(f"{name} must be an integer")
    if minimum is not None and value < minimum:
        die(f"{name} must be at least {minimum}")
    return value


def as_number(value: object, name: str, *, minimum: float | None = None, maximum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        die(f"{name} must be a finite number")
    if minimum is not None and value < minimum:
        die(f"{name} must be at least {minimum}")
    if maximum is not None and value > maximum:
        die(f"{name} must be at most {maximum}")
    return float(value)


def setting(config: dict, key: str, default: object) -> object:
    return config.get(key, default)


def validate_experiment(config: dict) -> None:
    run_id = config.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        die("run_id must be a non-empty string")
    for key, reason in REMOVED_KEYS.items():
        if key in config:
            die(f"{key} is no longer supported: {reason}; delete it from the config")
    validators = as_int(config.get("validator_count"), "validator_count", minimum=1)
    subnets = as_int(config.get("subnet_count"), "subnet_count", minimum=1)
    if validators % subnets:
        die("validator_count must be divisible by subnet_count")
    as_int(setting(config, "run_timeout_secs", 120), "run_timeout_secs", minimum=1)
    local_aggregators = as_int(
        setting(config, "local_aggregators_per_subnet", 1),
        "local_aggregators_per_subnet",
        minimum=0,
    )
    if local_aggregators > validators // subnets:
        die("local_aggregators_per_subnet must not exceed validators_per_subnet")
    explicit_aggregators = as_int(
        setting(config, "gossipsub_explicit_aggregator_count", 0),
        "gossipsub_explicit_aggregator_count",
        minimum=0,
    )
    if explicit_aggregators and explicit_aggregators >= local_aggregators:
        die("gossipsub_explicit_aggregator_count must be less than local_aggregators_per_subnet")
    as_number(setting(config, "local_threshold", 0.9), "local_threshold", minimum=0.0000001, maximum=1)
    for key, default in (
        ("burst_time_ms", 2000),
        ("burst_jitter_ms", 500),
        ("signature_aggregation_rate", 1000),
        ("signature_payload_bytes", 3072),
        ("gossipsub_mesh_n_low", 2),
        ("gossipsub_mesh_n", 4),
        ("gossipsub_mesh_n_high", 8),
        ("gossipsub_mesh_outbound_min", 1),
        ("gossipsub_heartbeat_interval_ms", 1000),
        ("geo_seed", 42),
        ("supernode_uplink_mbps", 1000),
        ("supernode_downlink_mbps", 1000),
        ("topology_degree", 0),
    ):
        as_int(setting(config, key, default), key, minimum=0)
    if as_int(setting(config, "signature_aggregation_rate", 1000), "signature_aggregation_rate") == 0:
        die("signature_aggregation_rate must be greater than zero")
    if as_int(setting(config, "signature_payload_bytes", 3072), "signature_payload_bytes") == 0:
        die("signature_payload_bytes must be greater than zero")
    if not isinstance(setting(config, "gossipsub_flood_publish", False), bool):
        die("gossipsub_flood_publish must be a boolean")
    if not isinstance(setting(config, "gossipsub_gossip", True), bool):
        die("gossipsub_gossip must be a boolean")
    if "gossipsub_heartbeat_initial_delay_ms" in config:
        as_int(config["gossipsub_heartbeat_initial_delay_ms"], "gossipsub_heartbeat_initial_delay_ms", minimum=0)
    as_int(setting(config, "gossipsub_idontwant_threshold_bytes", 0), "gossipsub_idontwant_threshold_bytes", minimum=0)
    sync_mode = setting(config, "signature_sync", "none")
    if sync_mode not in SIGNATURE_SYNC_MODES:
        die(f"signature_sync must be one of {', '.join(SIGNATURE_SYNC_MODES)}")
    for key, default, minimum in (
        ("sync_interval_ms", 100, 1),
        ("sync_grace_ms", 300, 0),
        ("sync_pull_batch", 16, 1),
        ("sync_pull_timeout_ms", 1000, 1),
        ("sync_coded_degree", 0, 0),
        ("sync_coded_per_tick", 8, 0),
        ("sync_refresh_ms", 1000, 0),
    ):
        as_int(setting(config, key, default), key, minimum=minimum)
    if as_number(setting(config, "sync_coded_redundancy", 1.1), "sync_coded_redundancy", minimum=0) <= 0:
        die("sync_coded_redundancy must be greater than zero")
    if sync_mode != "none" and validators // subnets > 65536:
        die("signature_sync supports at most 65,536 validators per subnet")
    propagation = setting(config, "signature_propagation", "gossipsub")
    if propagation not in SIGNATURE_PROPAGATION_MODES:
        die(f"signature_propagation must be one of {', '.join(SIGNATURE_PROPAGATION_MODES)}")
    for key, default, minimum in (
        ("bundle_tick_ms", 20, 0),
        ("bundle_max_signatures", 50, 1),
        ("bundle_request_timeout_ms", 1000, 1),
        ("bundle_request_delay_ms", 0, 0),
        ("bundle_stagger_ms", 0, 0),
    ):
        as_int(setting(config, key, default), key, minimum=minimum)
    if not isinstance(setting(config, "bundle_announce", False), bool):
        die("bundle_announce must be a boolean")
    hashed = (setting(config, "signature_transport", "gossipsub") == "waggle"
              and setting(config, "waggle_push_selection", "fixed") == "hashed")
    if config.get("bundle_announce") and not config.get("bundle_stagger_ms") and not hashed:
        die("bundle_announce requires bundle_stagger_ms > 0")
    if propagation == "bundled" and sync_mode != "none":
        die('signature_propagation = "bundled" requires signature_sync = "none"')
    validate_waggle(config, validators // subnets)
    as_int(setting(config, "churn_tick_ms", 100), "churn_tick_ms", minimum=1)
    for kind in CHURN_CLASSES:
        fraction = as_number(setting(config, f"{kind}_churn_fraction", 0.0), f"{kind}_churn_fraction", minimum=0, maximum=1)
        as_number(setting(config, f"{kind}_churn_leave_probability", 0.01), f"{kind}_churn_leave_probability", minimum=0, maximum=1)
        rejoin = as_number(setting(config, f"{kind}_churn_rejoin_probability", 0.05), f"{kind}_churn_rejoin_probability", minimum=0, maximum=1)
        if fraction and not rejoin:
            die(f"{kind}_churn_rejoin_probability must be greater than zero when {kind}_churn_fraction is: churny hosts must be able to return")
    if churn_enabled(config) and explicit_aggregators:
        die("churn does not support gossipsub_explicit_aggregator_count: an offline explicit aggregator fails the warmup")
    node_map = config.get("node_map")
    if node_map is not None:
        if not isinstance(node_map, str) or not node_map.strip():
            die("node_map must be a non-empty path string")
        if not resolve_path(node_map).is_file():
            die(f"node_map file not found: {resolve_path(node_map)}")
        subscriptions = as_int(setting(config, "subnet_subscriptions_per_node", 2), "subnet_subscriptions_per_node", minimum=1)
        if subscriptions > config["subnet_count"]:
            die("subnet_subscriptions_per_node must not exceed subnet_count")
    if config.get("subnet_subscriptions_per_node") is not None and node_map is None:
        die("subnet_subscriptions_per_node requires node_map")
    if config.get("supernode_by_validator_count") is not None:
        if node_map is None:
            die("supernode_by_validator_count requires node_map")
        as_int(config["supernode_by_validator_count"], "supernode_by_validator_count", minimum=1)
    if config.get("all_hosts") is not None:
        if not isinstance(config["all_hosts"], bool):
            die("all_hosts must be a boolean")
        if node_map is None:
            die("all_hosts requires node_map")
    if config.get("subscribe_to_duty_subnets") is not None:
        if not isinstance(config["subscribe_to_duty_subnets"], bool):
            die("subscribe_to_duty_subnets must be a boolean")
        if node_map is None:
            die("subscribe_to_duty_subnets requires node_map")
    if config.get("committee_aggregators") is not None:
        if not isinstance(config["committee_aggregators"], bool):
            die("committee_aggregators must be a boolean")
        if node_map is None:
            die("committee_aggregators requires node_map")
        if config["committee_aggregators"] and local_aggregators < 1:
            die("committee_aggregators needs local_aggregators_per_subnet >= 1 (the lottery's target)")
    if not isinstance(setting(config, "recursive_aggregation", False), bool):
        die("recursive_aggregation must be a boolean")
    arity = as_int(setting(config, "recursive_aggregation_arity", 2), "recursive_aggregation_arity", minimum=2)
    if arity > MAX_RECURSION_ARITY:
        die(f"recursive_aggregation_arity must be at most {MAX_RECURSION_ARITY} (leanVM aggregates at most that many proofs at once)")
    as_int(setting(config, "recursive_aggregation_time_ms", 276), "recursive_aggregation_time_ms", minimum=0)
    as_int(setting(config, "recursive_group_size", 16), "recursive_group_size", minimum=1)
    as_int(setting(config, "recursive_proofs_per_child", 1), "recursive_proofs_per_child", minimum=1)
    if as_int(setting(config, "aggregate_proof_bytes", 262144), "aggregate_proof_bytes", minimum=1) > MAX_PROOF_BYTES:
        die(f"aggregate_proof_bytes must be at most {MAX_PROOF_BYTES} (the proof protocol's response limit)")
    if config.get("recursive_aggregation"):
        if not config.get("committee_aggregators"):
            die("recursive_aggregation requires committee_aggregators = true: recursive aggregators are attesters without a subnet duty")
        if subnets < 2:
            die("recursive_aggregation needs subnet_count >= 2")
    traffic_nodes = setting(config, "traffic_log_nodes", [])
    if not isinstance(traffic_nodes, list):
        die("traffic_log_nodes must be a list of node ids")
    for node_id in traffic_nodes:
        as_int(node_id, "traffic_log_nodes entry", minimum=0)
    as_int(setting(config, "traffic_log_bucket_ms", 100), "traffic_log_bucket_ms", minimum=1)
    if "mesh_warmup_ms" in config:
        as_int(config["mesh_warmup_ms"], "mesh_warmup_ms", minimum=0)
    if config.get("random_peer_count") is not None:
        if node_map is None:
            die("random_peer_count requires node_map")
        as_int(config["random_peer_count"], "random_peer_count", minimum=0)
    if config.get("publish_subnet_peer_count") is not None:
        if node_map is None:
            die("publish_subnet_peer_count requires node_map")
        as_int(config["publish_subnet_peer_count"], "publish_subnet_peer_count", minimum=1)
    if config.get("min_peer_count") is not None:
        if node_map is None:
            die("min_peer_count requires node_map")
        as_int(config["min_peer_count"], "min_peer_count", minimum=1)
    if config.get("peer_count") is not None:
        if node_map is None:
            die("peer_count requires node_map")
        as_int(config["peer_count"], "peer_count", minimum=1)
        for key in ("random_peer_count", "publish_subnet_peer_count", "min_peer_count"):
            if config.get(key) is not None:
                die(f"peer_count replaces {key}; set only one of them")
        if setting(config, "gossipsub_explicit_aggregator_count", 0):
            die("peer_count does not support gossipsub_explicit_aggregator_count")
    if config.get("supernode_peer_count") is not None:
        if config.get("peer_count") is None:
            die("supernode_peer_count requires peer_count")
        if config.get("supernode_by_validator_count") is None:
            die("supernode_peer_count requires supernode_by_validator_count")
        as_int(config["supernode_peer_count"], "supernode_peer_count", minimum=1)
    as_number(setting(config, "geo_jitter", 0.0), "geo_jitter", minimum=0)
    as_number(setting(config, "supernode_fraction", 0.05), "supernode_fraction", minimum=0, maximum=1)
    network = config.get("network_defaults", {})
    if not isinstance(network, dict):
        die("[network_defaults] must be a table")
    for key, default in (("uplink_mbps", 50), ("downlink_mbps", 50), ("latency_ms", 50)):
        as_int(setting(network, key, default), f"network_defaults.{key}", minimum=1)


def waggle_needed_message_bytes(config: dict, validators_per_subnet: int) -> int:
    """Mirrors ExperimentConfig::waggle_needed_message_bytes: the largest bundle or
    parts metadata of the run, with room for framing."""
    bundle_signatures = setting(config, "bundle_max_signatures", 50) if setting(config, "waggle_bundled", True) else 1
    bundle = bundle_signatures * (setting(config, "signature_payload_bytes", 3072) + 12)
    return max(bundle, validators_per_subnet * 8) + 128


def validate_waggle(config: dict, validators_per_subnet: int) -> None:
    transport = setting(config, "signature_transport", "gossipsub")
    if transport not in SIGNATURE_TRANSPORTS:
        die(f"signature_transport must be one of {', '.join(SIGNATURE_TRANSPORTS)}")
    if not isinstance(setting(config, "waggle_bundled", True), bool):
        die("waggle_bundled must be a boolean")
    selection = setting(config, "waggle_push_selection", "fixed")
    if selection not in WAGGLE_PUSH_SELECTIONS:
        die(f"waggle_push_selection must be one of {', '.join(WAGGLE_PUSH_SELECTIONS)}")
    for key, default, minimum in (
        ("waggle_push_peers", 8, 0),
        ("waggle_gossip_peers", 6, 0),
        ("waggle_max_send_queue", 100, 1),
        ("waggle_max_receive_queue", 100, 1),
    ):
        as_int(setting(config, key, default), key, minimum=minimum)
    for key in ("waggle_gossip_interval_ms", "waggle_max_message_bytes", "waggle_max_topic_subscription"):
        if key in config:
            as_int(config[key], key, minimum=1)
    if transport != "waggle":
        return
    if setting(config, "signature_propagation", "gossipsub") == "bundled":
        die('signature_transport = "waggle" takes waggle_bundled, not signature_propagation = "bundled"')
    if setting(config, "signature_sync", "none") != "none":
        die('signature_transport = "waggle" requires signature_sync = "none"')
    if setting(config, "gossipsub_explicit_aggregator_count", 0):
        die('signature_transport = "waggle" does not support gossipsub_explicit_aggregator_count')
    if selection == "hashed" and setting(config, "bundle_stagger_ms", 0):
        die('waggle_push_selection = "hashed" has no stagger: the end of a link the hash does not pick never pushes; set bundle_stagger_ms = 0')
    needed = waggle_needed_message_bytes(config, validators_per_subnet)
    if config.get("waggle_max_message_bytes", needed) < needed:
        die(f"waggle_max_message_bytes must be at least {needed} to carry this run's bundles and parts metadata")


def scalar_toml(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            die("TOML values must be finite")
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(scalar_toml(item) for item in value) + "]"
    die(f"unsupported TOML value: {type(value).__name__}")


def write_toml(path: Path, value: dict) -> None:
    lines: list[str] = []

    def write_table(table: dict, prefix: tuple[str, ...] = ()) -> None:
        if prefix:
            lines.append("[" + ".".join(prefix) + "]")
        for key, item in table.items():
            if not isinstance(item, dict):
                lines.append(f"{key} = {scalar_toml(item)}")
        if prefix or any(not isinstance(item, dict) for item in table.values()):
            lines.append("")
        for key, item in table.items():
            if isinstance(item, dict):
                write_table(item, (*prefix, key))

    write_table(value)
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def experiment_defaults(experiment: dict) -> dict:
    defaults = {
        "run_timeout_secs": 120,
        "local_aggregators_per_subnet": 1,
        "local_threshold": 0.9,
        "burst_time_ms": 2000,
        "burst_jitter_ms": 500,
        "signature_aggregation_rate": 1000,
        "signature_payload_bytes": 3072,
        "gossipsub_mesh_n_low": 2,
        "gossipsub_mesh_n": 4,
        "gossipsub_mesh_n_high": 8,
        "gossipsub_mesh_outbound_min": 1,
        "gossipsub_heartbeat_interval_ms": 1000,
        "gossipsub_explicit_aggregator_count": 0,
        "gossipsub_flood_publish": False,
        "gossipsub_gossip": True,
        "gossipsub_idontwant_threshold_bytes": 0,
        "signature_sync": "none",
        "signature_propagation": "gossipsub",
        "bundle_tick_ms": 20,
        "bundle_max_signatures": 50,
        "bundle_request_timeout_ms": 1000,
        "bundle_request_delay_ms": 0,
        "bundle_stagger_ms": 0,
        "bundle_announce": False,
        "signature_transport": "gossipsub",
        "waggle_bundled": True,
        "waggle_push_peers": 8,
        "waggle_push_selection": "fixed",
        "waggle_gossip_peers": 6,
        "waggle_max_send_queue": 100,
        "waggle_max_receive_queue": 100,
        "churn_tick_ms": 100,
        "regular_churn_fraction": 0.0,
        "regular_churn_leave_probability": 0.01,
        "regular_churn_rejoin_probability": 0.05,
        "supernode_churn_fraction": 0.0,
        "supernode_churn_leave_probability": 0.01,
        "supernode_churn_rejoin_probability": 0.05,
        "use_geo_latency": False,
        "geo_seed": 42,
        "geo_jitter": 0.0,
        "supernode_fraction": 0.05,
        "supernode_uplink_mbps": 1000,
        "supernode_downlink_mbps": 1000,
        "topology_degree": 0,
        "recursive_aggregation": False,
        "recursive_aggregation_arity": 2,
        "recursive_aggregation_time_ms": 276,
        "recursive_group_size": 16,
        "recursive_proofs_per_child": 1,
        "aggregate_proof_bytes": 262144,
        "traffic_log_nodes": [],
        "traffic_log_bucket_ms": 100,
    }
    merged = deepcopy(experiment)
    for key, value in defaults.items():
        merged.setdefault(key, value)
    network = merged.setdefault("network_defaults", {})
    network.setdefault("uplink_mbps", 50)
    network.setdefault("downlink_mbps", 50)
    network.setdefault("latency_ms", 50)
    return merged


def load_geo_data() -> tuple[dict, list[tuple[str, float]]]:
    try:
        latency = json.loads((REPO_ROOT / "data" / "country_latencies.json").read_text(encoding="utf-8"))
        weights = json.loads((REPO_ROOT / "data" / "weights.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        die(f"reading geo data: {error}")
    if not isinstance(latency, dict) or not isinstance(weights, dict):
        die("geo data must contain JSON objects")
    ordered_weights = [(country, float(weights[country])) for country in sorted(weights)]
    return latency, ordered_weights


def assign_countries(count: int, seed: int) -> tuple[list[str], dict]:
    latency, weights = load_geo_data()
    total = sum(weight for _, weight in weights)
    if total <= 0:
        die("country weights must sum to a positive number")
    rng = random.Random(seed)
    countries = []
    for _ in range(count):
        sample = rng.random() * total
        cumulative = 0.0
        for country, weight in weights:
            cumulative += weight
            if sample <= cumulative:
                countries.append(country)
                break
        else:
            countries.append(weights[-1][0])
    return countries, latency


def country_latency(latency: dict, source: str, target: str) -> float:
    source_row = latency.get(source)
    if isinstance(source_row, dict) and isinstance(source_row.get(target), (int, float)):
        return float(source_row[target])
    if isinstance(source_row, dict) and isinstance(source_row.get("default"), (int, float)):
        return float(source_row["default"])
    target_row = latency.get(target)
    if isinstance(target_row, dict) and isinstance(target_row.get(source), (int, float)):
        return float(target_row[source])
    if isinstance(target_row, dict) and isinstance(target_row.get("default"), (int, float)):
        return float(target_row["default"])
    return 100.0


def subnet_ip(subnet: int, local_id: int) -> str:
    return f"10.{subnet}.{local_id // 254}.{local_id % 254 + 1}"


@functools.lru_cache(maxsize=None)
def load_node_map(path: Path) -> tuple[tuple[str, int], ...]:
    """Read a nodes.csv node map as (peer_key, validator_slots) pairs, one per node.

    Each validator-hosting node contributes validator_count slots, so sampling
    slots reproduces the real validators-per-node distribution; no_validator
    nodes contribute zero slots and can only be picked as relays.
    """
    nodes: list[tuple[str, int]] = []
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            # validator_indices lists can exceed the default 128 KiB field limit
            # (the largest node holds 19,524 validators).
            csv.field_size_limit(sys.maxsize)
            reader = csv.DictReader(handle)
            fieldnames = reader.fieldnames
            if fieldnames is None or not {"peer_key", "node_type", "validator_count"}.issubset(fieldnames):
                die(f"{path} must have peer_key, node_type, and validator_count columns")
            for line, row in enumerate(reader, start=2):
                try:
                    slots = int(row["validator_count"])
                except (TypeError, ValueError):
                    die(f"{path}:{line}: validator_count must be an integer")
                if slots < 0:
                    die(f"{path}:{line}: validator_count must not be negative")
                if (row["node_type"] or "").strip() == "no_validator":
                    slots = 0
                nodes.append(((row["peer_key"] or "").strip(), slots))
    except OSError as error:
        die(f"reading node_map: {error}")
    return tuple(nodes)


def place_nodes(experiment: dict) -> list[dict]:
    """Ethereum-style host placement from a nodes.csv node map.

    validator_count validator slots are sampled from the map's nodes, so the
    validators-per-host distribution matches the real network; nodes that got
    no slot are dropped, except no_validator nodes, which are sampled on top to
    preserve their real share of the host population as gossip-only relays.
    With all_hosts = true every node in the map runs: nodes that got no
    validator slot relay gossip instead of being dropped.
    """
    count = experiment["validator_count"]
    entries = load_node_map(resolve_path(experiment["node_map"]))
    total_slots = sum(slots for _, slots in entries)
    if count > total_slots:
        die(f"validator_count {count} exceeds the {total_slots} validator slots in {experiment['node_map']}")
    rng = random.Random(experiment["geo_seed"] + 3)
    slot_owners: list[str] = []
    hosts: dict[str, dict] = {}
    for peer_key, slots in entries:
        for _ in range(slots):
            slot_owners.append(peer_key)
        hosts.setdefault(peer_key, {"peer_key": peer_key, "validator_ids": [], "relay": slots == 0, "no_validator": slots == 0})
    for validator_id, peer_key in enumerate(rng.sample(slot_owners, count)):
        host = hosts[peer_key]
        host["validator_ids"].append(validator_id)
    for host in hosts.values():
        host["source_validator_slots"] = 0
    for peer_key, slots in entries:
        hosts[peer_key]["source_validator_slots"] = slots
    if experiment.get("all_hosts"):
        # Every observed node participates: hosts without a validator slot relay.
        kept = list(hosts.values())
        for host in kept:
            host["relay"] = not host["validator_ids"]
    else:
        # Keep hosts that got validators, plus a proportional sample of no_validator relays.
        kept = [host for host in hosts.values() if host["validator_ids"]]
        relay_pool = [host for host in hosts.values() if host["relay"]]
        if kept and relay_pool:
            relay_target = len(kept) * len(relay_pool) // max(1, len(hosts) - len(relay_pool))
            if relay_target:
                kept.extend(rng.sample(relay_pool, min(relay_target, len(relay_pool))))
    if not kept:
        die(f"node_map {experiment['node_map']} has no validator-hosting nodes")
    return kept


def assign_nodes(experiment: dict) -> list[dict]:
    subnet_count = experiment["subnet_count"]
    validators_per_subnet = experiment["validator_count"] // subnet_count
    aggregators_per_subnet = experiment["local_aggregators_per_subnet"]
    node_map = experiment.get("node_map")
    if node_map:
        return assign_nodes_from_node_map(experiment)
    # Without a node map every validator runs on its own host.
    hosts = [{"validator_ids": [validator]} for validator in range(experiment["validator_count"])]
    host_of = {validator: index for index, host in enumerate(hosts) for validator in host["validator_ids"]}

    # Mirrors "the first local_aggregators_per_subnet validators aggregate": walk each
    # subnet's validators in id order and promote their hosts, one subnet per host.
    aggregated_subnet: dict[int, int] = {}
    for subnet in range(subnet_count):
        chosen = 0
        for validator in range(subnet * validators_per_subnet, (subnet + 1) * validators_per_subnet):
            if chosen == aggregators_per_subnet:
                break
            if host_of[validator] not in aggregated_subnet:
                aggregated_subnet[host_of[validator]] = subnet
                chosen += 1
        if chosen < aggregators_per_subnet:
            die(
                f"subnet {subnet} has only {chosen} hosts available as local aggregators; "
                "lower local_aggregators_per_subnet"
            )

    nodes: list[dict] = []
    hosts_per_subnet: Counter[int] = Counter()
    for index, host in enumerate(hosts):
        validator_ids = host["validator_ids"]
        signing_subnets = sorted({validator // validators_per_subnet for validator in validator_ids})
        subnet = aggregated_subnet.get(index, signing_subnets[0])
        node = {
            "node_id": len(nodes),
            "role": "local_aggregator" if index in aggregated_subnet else "validator",
            "subnet_id": subnet,
            "ip": subnet_ip(subnet, hosts_per_subnet[subnet]),
            "validator_ids": validator_ids,
            "signing_subnets": signing_subnets,
        }
        hosts_per_subnet[subnet] += 1
        nodes.append(node)
    for node in nodes:
        node["listen_addr"] = f"/ip4/{node['ip']}/udp/9090/quic-v1"

    explicit_count = experiment["gossipsub_explicit_aggregator_count"]
    for node in nodes:
        node["explicit_peer_addrs"] = set()
        node["selected_aggregator_ids"] = []

    if explicit_count:
        aggregators_by_subnet: defaultdict[int, list[dict]] = defaultdict(list)
        for node in nodes:
            if node["role"] == "local_aggregator":
                aggregators_by_subnet[node["subnet_id"]].append(node)
        for node in nodes:
            rng = random.Random(experiment["geo_seed"] + node["node_id"])
            # A host selects aggregators in every subnet its validators sign in.
            for subnet in node["signing_subnets"]:
                candidates = [aggregator for aggregator in aggregators_by_subnet[subnet] if aggregator["node_id"] != node["node_id"]]
                rng.shuffle(candidates)
                selected = candidates[:explicit_count]
                node["selected_aggregator_ids"].extend(aggregator["node_id"] for aggregator in selected)
                for aggregator in selected:
                    node["explicit_peer_addrs"].add(aggregator["listen_addr"])
                    # Explicit peers must be configured on both ends to avoid mesh GRAFT/PRUNE churn.
                    aggregator["explicit_peer_addrs"].add(node["listen_addr"])

    all_addresses = [node["listen_addr"] for node in nodes]
    for node in nodes:
        explicit_addrs = sorted(node["explicit_peer_addrs"])
        candidates = [
            address for address in all_addresses
            if address != node["listen_addr"] and address not in node["explicit_peer_addrs"]
        ]
        rng = random.Random(experiment["geo_seed"] + node["node_id"])
        rng.shuffle(candidates)
        node["explicit_peer_addrs"] = explicit_addrs
        node["seed_addrs"] = explicit_addrs + candidates[:max(0, SEED_PEER_COUNT - len(explicit_addrs))]
    return nodes


# host index -> subnet it aggregates -> the validators that won its aggregator lottery
AggregatorDuties = dict[int, dict[int, list[int]]]


def committee_size(experiment: dict) -> int:
    return max(1, experiment["validator_count"] // experiment["subnet_count"])


def committee_of(validator: int, experiment: dict) -> int:
    """Committee a validator attests in: equal, contiguous blocks of validator ids,
    one committee per subnet; the last absorbs any remainder, like Rust's
    subnet_for_validator clamp.

    node_map mode deals validator ids over randomly sampled slots (place_nodes),
    so each block is a uniformly random set of validators, the same draw
    Ethereum's committee shuffle makes. leansim simulates a single round, so
    committees are drawn once per run.
    """
    return min(validator // committee_size(experiment), experiment["subnet_count"] - 1)


def committee_members(committee: int, experiment: dict) -> range:
    size = committee_size(experiment)
    last = committee == experiment["subnet_count"] - 1
    return range(committee * size, experiment["validator_count"] if last else (committee + 1) * size)


def subnet_for_committee(committee: int, experiment: dict) -> int:
    """Attestation subnet a committee publishes in. Ethereum maps committee i of
    a slot to (committees_since_epoch_start + i) % subnet count; with one slot of
    subnet_count committees that is the committee index itself."""
    return committee % experiment["subnet_count"]


def _seeded_hash(label: bytes, validator: int, experiment: dict) -> bytes:
    """SHA-256 of a label, geo_seed, and a validator id: the stand-in for a
    validator's slot signature in every lottery."""
    return hashlib.sha256(
        label + experiment["geo_seed"].to_bytes(8, "little") + validator.to_bytes(8, "little")
    ).digest()


def is_aggregator(validator: int, experiment: dict) -> bool:
    """Ethereum's is_aggregator lottery: a validator aggregates its committee when
    bytes_to_uint64(hash(slot_signature)[0:8]) % modulo == 0, with
    modulo = max(1, committee_size // TARGET_AGGREGATORS_PER_COMMITTEE).
    local_aggregators_per_subnet is that target, so it is the expected, not
    exact, number of aggregators per committee. A geo_seed-keyed hash of the
    validator id stands in for the slot signature: reproducible and
    independent of placement.
    """
    modulo = max(1, committee_size(experiment) // experiment["local_aggregators_per_subnet"])
    return int.from_bytes(_seeded_hash(b"leansim-aggregator", validator, experiment)[:8], "little") % modulo == 0


def select_committee_aggregators(hosts: list[dict], experiment: dict) -> AggregatorDuties:
    """Ethereum-style aggregators: the lottery runs over each committee's own
    validators, and the host running a winner aggregates that committee's
    subnet. Only signing validators enter, so hosts without validators never
    aggregate; a host with winners in several committees aggregates them all,
    and several winners on one host still make one aggregating host.
    """
    host_of = {validator: index for index, host in enumerate(hosts) for validator in host["validator_ids"]}
    duties: defaultdict[int, defaultdict[int, list[int]]] = defaultdict(lambda: defaultdict(list))
    for committee in range(experiment["subnet_count"]):
        for validator in committee_members(committee, experiment):
            if is_aggregator(validator, experiment):
                duties[host_of[validator]][subnet_for_committee(committee, experiment)].append(validator)
    return {index: dict(subnets) for index, subnets in duties.items()}


def select_subscriber_aggregators(subscribed: list[set[int]], experiment: dict, rng: random.Random) -> AggregatorDuties:
    """Legacy selection: promote local_aggregators_per_subnet hosts among each
    subnet's subscribers, one subnet per host, whether or not they run validators."""
    aggregator_for: dict[int, int] = {}
    subscribers_by_subnet: dict[int, list[int]] = defaultdict(list)
    for index, subnets in enumerate(subscribed):
        for subnet in subnets:
            subscribers_by_subnet[subnet].append(index)
    # Scarcest subnet first, so greedy selection does not strand a subnet whose
    # subscribers were taken elsewhere.
    for subnet in sorted(range(experiment["subnet_count"]), key=lambda s: len(subscribers_by_subnet.get(s, []))):
        candidates = sorted(index for index in subscribers_by_subnet.get(subnet, []) if index not in aggregator_for)
        if len(candidates) < experiment["local_aggregators_per_subnet"]:
            die(
                f"subnet {subnet} has only {len(candidates)} subscribed hosts available as local "
                f"aggregators; lower local_aggregators_per_subnet or raise subnet_subscriptions_per_node"
            )
        for index in rng.sample(candidates, experiment["local_aggregators_per_subnet"]):
            aggregator_for[index] = subnet
    return {index: {subnet: []} for index, subnet in aggregator_for.items()}


def recursive_layer_sizes(subnet_count: int, arity: int) -> list[int]:
    """Groups per recursive layer. Layer 1 aggregates `arity` subnet proofs per
    group, each later layer `arity` groups of the layer below, until one group
    (the final proof) remains."""
    sizes = []
    count = subnet_count
    while count > 1:
        count = -(-count // arity)
        sizes.append(count)
    return sizes


def recursive_groups(experiment: dict) -> list[dict]:
    """Every recursive group, layer by layer: group i of layer l aggregates
    children i*arity .. (i+1)*arity - 1 of layer l - 1 (subnets when l is 1); the
    last group of a layer takes what is left. The last group is the root."""
    arity = experiment["recursive_aggregation_arity"]
    groups = []
    below = experiment["subnet_count"]
    for layer, size in enumerate(recursive_layer_sizes(experiment["subnet_count"], arity), start=1):
        for index in range(size):
            groups.append({
                "layer": layer,
                "index": index,
                "children": list(range(index * arity, min((index + 1) * arity, below))),
            })
        below = size
    return groups


def recursive_pools(experiment: dict, group_count: int) -> list[list[int]]:
    """One validator pool per recursive group, as committees are for subnets:
    validator ids in a geo_seed-keyed hash order, cut into group_count equal
    blocks (the last takes the remainder). The hash order keeps pools
    independent of committees, which are contiguous id blocks."""
    order = sorted(
        range(experiment["validator_count"]),
        key=lambda validator: _seeded_hash(b"leansim-recursive-pool", validator, experiment),
    )
    size = max(1, len(order) // group_count)
    return [
        order[index * size:(index + 1) * size] if index < group_count - 1 else order[index * size:]
        for index in range(group_count)
    ]


def is_recursive_aggregator(validator: int, pool_size: int, experiment: dict) -> bool:
    """The is_aggregator lottery over a recursive pool: recursive_group_size is the
    expected, not exact, number of winners per pool."""
    modulo = max(1, pool_size // experiment["recursive_group_size"])
    digest = _seeded_hash(b"leansim-recursive-aggregator", validator, experiment)
    return int.from_bytes(digest[:8], "little") % modulo == 0


def select_recursive_seats(hosts: list[dict], experiment: dict) -> list[dict]:
    """recursive_groups() with each group's pool_size and seats: host index ->
    the validators that won the group's lottery.

    Group i draws from pool i. A validator that won its committee's subnet
    lottery is skipped, so no validator holds two duties; a host can still hold
    several through different validators, and several winners on one host share
    one seat.
    """
    host_of = {validator: index for index, host in enumerate(hosts) for validator in host["validator_ids"]}
    groups = recursive_groups(experiment)
    for group, pool in zip(groups, recursive_pools(experiment, len(groups))):
        seats: defaultdict[int, list[int]] = defaultdict(list)
        for validator in pool:
            if not is_aggregator(validator, experiment) and is_recursive_aggregator(validator, len(pool), experiment):
                seats[host_of[validator]].append(validator)
        group["pool_size"] = len(pool)
        group["seats"] = {index: sorted(validators) for index, validators in sorted(seats.items())}
    return groups


def assign_nodes_from_node_map(experiment: dict) -> list[dict]:
    """Ethereum-style assignment: hosts and validator co-location come from a
    nodes.csv node map; every node subscribes to subnet_subscriptions_per_node
    random subnets — plus, with subscribe_to_duty_subnets, the subnets its
    validators publish in. Local aggregators are the hosts of each committee's
    lottery winners with committee_aggregators, and otherwise promoted among
    the nodes subscribed to each subnet.
    """
    subnet_count = experiment["subnet_count"]
    subscriptions_per_node = as_int(experiment["subnet_subscriptions_per_node"], "subnet_subscriptions_per_node", minimum=1)
    if subscriptions_per_node > subnet_count:
        die(f"subnet_subscriptions_per_node {subscriptions_per_node} exceeds subnet_count {subnet_count}")
    duty_subscriptions = experiment.get("subscribe_to_duty_subnets", False)

    def subnet_of(validator: int) -> int:
        return subnet_for_committee(committee_of(validator, experiment), experiment)

    hosts = place_nodes(experiment)
    rng = random.Random(experiment["geo_seed"] + 5)

    # Random gossip subscriptions, drawn per host so co-located validators share them.
    # With subscribe_to_duty_subnets, a validator host also joins the subnets its
    # validators publish in — their attestation duties — as beacon nodes on mainnet
    # do; a host running many validators lands on proportionally more subnets.
    subscribed: list[set[int]] = []
    for host in hosts:
        subs = set(rng.sample(range(subnet_count), subscriptions_per_node))
        if duty_subscriptions and host["validator_ids"]:
            subs |= {subnet_of(validator) for validator in host["validator_ids"]}
        subscribed.append(subs)

    if experiment.get("committee_aggregators"):
        duties = select_committee_aggregators(hosts, experiment)
    else:
        duties = select_subscriber_aggregators(subscribed, experiment, rng)

    # Recursive seats: host index -> its [layer, group] seats and the validators that won them.
    seats_by_host: defaultdict[int, list[list[int]]] = defaultdict(list)
    seat_validators: defaultdict[int, list[int]] = defaultdict(list)
    if experiment.get("recursive_aggregation"):
        for group in select_recursive_seats(hosts, experiment):
            for index, validators in group["seats"].items():
                seats_by_host[index].append([group["layer"], group["index"]])
                seat_validators[index].extend(validators)

    nodes: list[dict] = []
    subnet_counter: Counter[int] = Counter()
    for index, host in enumerate(hosts):
        validator_ids = host["validator_ids"]
        signing_subnets = sorted({subnet_of(validator) for validator in validator_ids})
        host_duties = duties.get(index, {})
        aggregated = sorted(host_duties)
        role = "local_aggregator" if aggregated else ("relay" if not validator_ids else "validator")
        subscriptions = sorted(subscribed[index])
        subnet_id = aggregated[0] if aggregated else (subscriptions[0] if subscriptions else 0)
        node = {
            "node_id": len(nodes),
            "role": role,
            "subnet_id": subnet_id,
            "ip": subnet_ip(subnet_id, subnet_counter[subnet_id]),
            "validator_ids": validator_ids,
            "signing_subnets": signing_subnets,
            "subscribed_subnets": sorted(subscribed[index] | set(aggregated)),
            "aggregated_subnets": aggregated,
            "aggregator_validator_ids": sorted(v for validators in host_duties.values() for v in validators),
            "recursive_seats": seats_by_host.get(index, []),
            "recursive_validator_ids": sorted(seat_validators.get(index, [])),
            "source_node_type": "no_validator" if host["no_validator"] else "validator",
        }
        subnet_counter[subnet_id] += 1
        if "peer_key" in host:
            node["peer_key"] = host["peer_key"]
        node["source_validator_slots"] = host.get("source_validator_slots", 0)
        nodes.append(node)
    for node in nodes:
        node["listen_addr"] = f"/ip4/{node['ip']}/udp/9090/quic-v1"

    explicit_count = experiment["gossipsub_explicit_aggregator_count"]
    for node in nodes:
        node["explicit_peer_addrs"] = set()
        node["selected_aggregator_ids"] = []

    if explicit_count:
        aggregators_by_subnet: defaultdict[int, list[dict]] = defaultdict(list)
        for node in nodes:
            for subnet in node.get("aggregated_subnets", []):
                aggregators_by_subnet[subnet].append(node)
        for node in nodes:
            rng = random.Random(experiment["geo_seed"] + node["node_id"])
            # A host selects aggregators in every subnet its validators sign in.
            for subnet in node["signing_subnets"]:
                candidates = [aggregator for aggregator in aggregators_by_subnet[subnet] if aggregator["node_id"] != node["node_id"]]
                rng.shuffle(candidates)
                selected = candidates[:explicit_count]
                node["selected_aggregator_ids"].extend(aggregator["node_id"] for aggregator in selected)
                for aggregator in selected:
                    node["explicit_peer_addrs"].add(aggregator["listen_addr"])
                    # Explicit peers must be configured on both ends to avoid mesh GRAFT/PRUNE churn.
                    aggregator["explicit_peer_addrs"].add(node["listen_addr"])

    if experiment.get("peer_count") is not None:
        degrees = [experiment["peer_count"]] * len(nodes)
        if experiment.get("supernode_peer_count") is not None:
            for node_id in supernode_ids(nodes, experiment):
                degrees[node_id] = experiment["supernode_peer_count"]
        assign_regular_peers(nodes, degrees, random.Random(experiment["geo_seed"] + 11))
        return nodes

    # random_peer_count = 0 leaves only the subnet peers added below.
    random_peer_count = experiment.get("random_peer_count", SEED_PEER_COUNT)
    all_addresses = [node["listen_addr"] for node in nodes]
    for node in nodes:
        explicit_addrs = sorted(node["explicit_peer_addrs"])
        candidates = [
            address for address in all_addresses
            if address != node["listen_addr"] and address not in node["explicit_peer_addrs"]
        ]
        rng = random.Random(experiment["geo_seed"] + node["node_id"])
        rng.shuffle(candidates)
        node["explicit_peer_addrs"] = explicit_addrs
        node["seed_addrs"] = explicit_addrs + candidates[:max(0, random_peer_count - len(explicit_addrs))]
    add_subnet_peers(nodes, experiment)
    if experiment.get("min_peer_count") is not None:
        add_random_peers(nodes, experiment["min_peer_count"], random.Random(experiment["geo_seed"] + 13))
    return nodes


def assign_regular_peers(nodes: list[dict], degrees: list[int], rng: random.Random) -> None:
    """Connect every host to exactly degrees[host] random peers, ignoring subnets.

    A configuration model: each host gets one stub per peer, the shuffled stubs
    are paired, and pairs that would be a self-loop or a repeat connection are
    retried in later rounds. Any stubs still open after that are closed with an
    edge switch: a random connection x-y is replaced by u-x and v-y, which keeps
    x and y at their degree. Each connection is dialed by one end chosen at
    random, so hosts dial about half their peers and accept the rest.
    """
    count = len(nodes)
    if max(degrees) >= count:
        die(f"peer count {max(degrees)} must be below the number of hosts ({count})")
    if sum(degrees) % 2:
        die(f"peer counts must add up to an even number (got {sum(degrees)})")
    peers: list[set[int]] = [set() for _ in nodes]
    edges: list[tuple[int, int]] = []

    def missing() -> list[int]:
        return [host for host in range(count) for _ in range(degrees[host] - len(peers[host]))]

    for _ in range(5):
        stubs = missing()
        if not stubs:
            break
        rng.shuffle(stubs)
        for a, b in zip(stubs[::2], stubs[1::2]):
            if a != b and b not in peers[a] and len(peers[a]) < degrees[a] and len(peers[b]) < degrees[b]:
                peers[a].add(b)
                peers[b].add(a)
                edges.append((a, b))
    stubs = missing()
    while stubs:
        u, v = stubs[0], stubs[1]
        for _ in range(100 * len(edges)):
            index = rng.randrange(len(edges))
            x, y = edges[index] if rng.random() < 0.5 else edges[index][::-1]
            if x in (u, v) or y in (u, v) or x in peers[u] or y in peers[v]:
                continue
            peers[x].remove(y); peers[y].remove(x)
            peers[u].add(x); peers[x].add(u); peers[v].add(y); peers[y].add(v)
            edges[index] = (u, x)
            edges.append((v, y))
            break
        else:
            die("could not build a random peer graph with the requested peer counts")
        stubs = missing()
    for node in nodes:
        node["explicit_peer_addrs"] = []
        node["seed_addrs"] = []
    for a, b in edges:
        dialer, target = (a, b) if rng.random() < 0.5 else (b, a)
        nodes[dialer]["seed_addrs"].append(nodes[target]["listen_addr"])
    counts = Counter(degrees)
    log(
        "connected every host to exactly its random peers ("
        + ", ".join(f"{hosts} hosts with {degree}" for degree, hosts in sorted(counts.items()))
        + f"; {len(edges)} connections)"
    )


def add_subnet_peers(nodes: list[dict], experiment: dict) -> None:
    """Top up random seeds until every host has at least gossipsub_mesh_n peers on
    each subnet it subscribes to (a full mesh) and publish_subnet_peer_count
    (default PUBLISH_SUBNET_PEER_COUNT) on each subnet it only publishes in
    (fanout), mirroring a client's subnet peer
    discovery. Without this, a host with no peer on a subnet gets InsufficientPeers
    and its signatures for that subnet are silently dropped.

    Connections are bidirectional, so the subnet subscriber dials the short host:
    big operators publish in every subnet and would otherwise dial many extra
    peers, pushing them past the longer warmup in swarm::dial_seeds.
    """
    mesh_target = experiment["gossipsub_mesh_n"]
    publish_target = experiment.get("publish_subnet_peer_count", PUBLISH_SUBNET_PEER_COUNT)
    node_of = {node["listen_addr"]: node["node_id"] for node in nodes}
    subscribed = [set(node["subscribed_subnets"]) for node in nodes]
    subscribers: defaultdict[int, list[int]] = defaultdict(list)
    for node in nodes:
        for subnet in node["subscribed_subnets"]:
            subscribers[subnet].append(node["node_id"])
    peers: list[set[int]] = [set() for _ in nodes]
    for node in nodes:
        for address in node["seed_addrs"]:
            peers[node["node_id"]].add(node_of[address])
            peers[node_of[address]].add(node["node_id"])

    rng = random.Random(experiment["geo_seed"] + 7)
    added = 0
    for node in nodes:
        host = node["node_id"]
        for subnet in sorted(subscribed[host] | set(node["signing_subnets"])):
            target = mesh_target if subnet in subscribed[host] else publish_target
            missing = target - sum(1 for peer in peers[host] if subnet in subscribed[peer])
            if missing <= 0:
                continue
            candidates = [peer for peer in subscribers[subnet] if peer != host and peer not in peers[host]]
            for peer in rng.sample(candidates, min(missing, len(candidates))):
                nodes[peer]["seed_addrs"].append(node["listen_addr"])
                peers[host].add(peer)
                peers[peer].add(host)
                added += 1
    if added:
        log(
            f"added {added} subnet peer connections for >= {mesh_target} peers per subscribed subnet and "
            f">= {publish_target} per publish-only subnet "
            f"(max {max(len(node['seed_addrs']) for node in nodes)} dials per host)"
        )


def add_random_peers(nodes: list[dict], target: int, rng: random.Random) -> None:
    """Top up random connections until every host has at least `target` peers,
    on top of the subnet peers. Hosts below the target are paired with each other
    (each listed once per missing peer, shuffled, matched in pairs), so they end
    at or near `target` while hosts already above it get no extra connections.
    The dialing end is picked at random.
    """
    node_of = {node["listen_addr"]: node["node_id"] for node in nodes}
    peers: list[set[int]] = [set() for _ in nodes]
    for node in nodes:
        for address in node["seed_addrs"]:
            peers[node["node_id"]].add(node_of[address])
            peers[node_of[address]].add(node["node_id"])
    added = 0
    for _ in range(5):
        stubs = [node["node_id"] for node in nodes for _ in range(max(0, target - len(peers[node["node_id"]])))]
        if len(stubs) < 2:
            break
        rng.shuffle(stubs)
        for a, b in zip(stubs[::2], stubs[1::2]):
            if a == b or b in peers[a] or len(peers[a]) >= target or len(peers[b]) >= target:
                continue
            dialer, listener = (a, b) if rng.random() < 0.5 else (b, a)
            nodes[dialer]["seed_addrs"].append(nodes[listener]["listen_addr"])
            peers[a].add(b)
            peers[b].add(a)
            added += 1
    counts = sorted(len(host_peers) for host_peers in peers)
    log(
        f"added {added} random connections for >= {target} peers per host "
        f"(peers per host: min {counts[0]}, median {counts[len(counts) // 2]}, max {counts[-1]})"
    )


def build_aggregation_plan(nodes: list[dict], experiment: dict) -> dict:
    """aggregation-plan.json: every recursive group with its members, and for each
    host with a duty the proofs it announces and to whom, plus the addresses of
    every host named. Nodes read their own entry under "duties".

    A subnet duty announces the subnet proof to every member of its layer-1 group;
    a seat lists its group's children, its siblings (the group's other members,
    who also hear about each child proof the host obtains), and the parent group's
    members, who hear about the group proof. A host never announces to itself.
    """
    groups = recursive_groups(experiment)
    members: dict[tuple[int, int], list[int]] = {(group["layer"], group["index"]): [] for group in groups}
    for node in nodes:
        for layer, index in node.get("recursive_seats", []):
            members[(layer, index)].append(node["node_id"])
    children = {(group["layer"], group["index"]): group["children"] for group in groups}
    parent = {(group["layer"] - 1, child): (group["layer"], group["index"]) for group in groups for child in group["children"]}
    top = groups[-1]["layer"]
    duties: dict[int, dict] = {}
    for node in nodes:
        me = node["node_id"]
        subnets = [
            {"subnet": subnet, "announce_to": [member for member in members[parent[(0, subnet)]] if member != me]}
            for subnet in node.get("aggregated_subnets", [])
        ]
        seats = []
        for layer, index in node.get("recursive_seats", []):
            up = parent.get((layer, index))
            seats.append({
                "layer": layer,
                "index": index,
                "children": children[(layer, index)],
                "siblings": [member for member in members[(layer, index)] if member != me],
                "announce_to": [member for member in members[up] if member != me] if up else [],
                "is_final": layer == top,
            })
        if subnets or seats:
            duties[me] = {"subnets": subnets, "seats": seats}
    named = set(duties) | {peer for duty in duties.values() for peer in proof_peers(duty)}
    return {
        "arity": experiment["recursive_aggregation_arity"],
        "groups": [dict(group, members=members[(group["layer"], group["index"])]) for group in groups],
        "addrs": {str(node_id): nodes[node_id]["listen_addr"] for node_id in sorted(named)},
        "duties": {str(node_id): duties[node_id] for node_id in sorted(duties)},
    }


def proof_peers(duty: dict) -> set[int]:
    """Hosts a duty announces to, which the node dials during warmup. Mirrors
    NodeDuties::peers in src/config/plan.rs."""
    peers = {peer for subnet in duty.get("subnets", []) for peer in subnet["announce_to"]}
    for seat in duty.get("seats", []):
        peers.update(seat["siblings"])
        peers.update(seat["announce_to"])
    return peers


def log_recursive_summary(plan: dict, nodes: list[dict]) -> None:
    groups = plan["groups"]
    per_layer = Counter(group["layer"] for group in groups)
    members = [len(group["members"]) for group in groups]
    seated = [node for node in nodes if node.get("recursive_seats")]
    peers = [len(proof_peers(duty)) for duty in plan["duties"].values()]
    log(
        f"recursive aggregation (arity {plan['arity']}): {len(groups)} groups in {len(per_layer)} layers "
        f"({'/'.join(str(per_layer[layer]) for layer in sorted(per_layer))}); "
        f"{sum(len(node['recursive_validator_ids']) for node in seated)} validators won {sum(members)} seats "
        f"on {len(seated)} hosts; {min(members)}-{max(members)} members per group, "
        f"up to {max((len(node['recursive_seats']) for node in seated), default=0)} seats per host, "
        f"up to {max(peers, default=0)} proof peers per host"
    )
    empty = [f"{group['layer']}/{group['index']}" for group in groups if not group["members"]]
    if empty:
        log(f"WARNING: recursive groups without members (their parent groups never complete): {empty}")


def mesh_warmup_ms(nodes: list[dict], plan: dict | None = None) -> int:
    """One mesh warmup for the whole run, so every host signs at the same time.

    A node counts its dials as seed_addrs plus explicit peers plus the hosts its
    proof duties announce to (swarm::dial_seeds); the busiest host decides.
    Per-host warmups let hosts past the dial threshold start late and, with
    gossip validation on, swallow every message that reached them while still
    warming up.
    """
    duties = plan["duties"] if plan else {}
    busiest = max(
        (
            len(node["seed_addrs"]) + len(node["explicit_peer_addrs"])
            + len(proof_peers(duties.get(str(node.get("node_id")), {})))
            for node in nodes
        ),
        default=0,
    )
    return LONG_WARMUP_MS if busiest > WARMUP_DIAL_THRESHOLD else SHORT_WARMUP_MS


def sample_supernodes(nodes: list[dict], experiment: dict) -> set[int]:
    count = math.ceil(len(nodes) * experiment["supernode_fraction"])
    if not count:
        return set()
    return set(random.Random(experiment["geo_seed"] + 1).sample(range(len(nodes)), count))


def supernode_ids(nodes: list[dict], experiment: dict) -> set[int]:
    """Node ids that get supernode bandwidth.

    With supernode_by_validator_count (a node_map threshold), every physical node
    running at least that many real validators is a supernode, mirroring mainnet
    where big operators run well-provisioned machines. Otherwise a
    supernode_fraction of all hosts is sampled at random.
    """
    threshold = experiment.get("supernode_by_validator_count")
    if threshold is not None:
        return {
            node["node_id"]
            for node in nodes
            if node.get("source_validator_slots", 0) >= threshold
        }
    return sample_supernodes(nodes, experiment)


def churn_enabled(experiment: dict) -> bool:
    return any(experiment.get(f"{kind}_churn_fraction") for kind in CHURN_CLASSES)


def churn_schedule(rng: random.Random, run_ms: int, tick_ms: int, leave: float, rejoin: float) -> list[list[int]]:
    """The [from_ms, until_ms) windows of a run during which a churny host is offline.

    A two-state chain stepped every tick: an online host crashes with
    probability `leave`, an offline one rejoins with probability `rejoin`, so
    sessions last 1 / leave ticks and gaps 1 / rejoin ticks on average. The host
    starts in the chain's stationary state (online with probability
    rejoin / (leave + rejoin)), so the run has the same share of churny hosts
    offline from its first tick to its last.
    """
    online = rng.random() < rejoin / (leave + rejoin)
    windows = []
    since = 0
    for at in range(tick_ms, run_ms, tick_ms):
        if online:
            if rng.random() < leave:
                online, since = False, at
        elif rng.random() < rejoin:
            online = True
            windows.append([since, at])
    if not online:
        windows.append([since, run_ms])
    return windows


def assign_churn(nodes: list[dict], experiment: dict) -> None:
    """Pick each host class's churny hosts and draw their offline windows.

    Each class has settings of its own (<class>_churn_fraction, _leave_probability,
    _rejoin_probability) and takes its fraction of that class's hosts, rounded up.
    The hosts come first in a seeded order of the class, so a larger fraction adds
    churny hosts to those of a smaller one, and each host's windows are seeded by
    its node id alone: a run with other churn settings differs only where they do.

    A churny host also gets inbound_peer_addrs, the hosts that dial it. With its
    own seeds they are its peer table, which it dials whenever it comes online.
    """
    for node in nodes:
        node["churny"] = False
    if not churn_enabled(experiment):
        return
    run_ms = experiment["run_timeout_secs"] * 1000
    for offset, kind in enumerate(CHURN_CLASSES):
        hosts = [node for node in nodes if node["supernode"] == (kind == "supernode")]
        random.Random(experiment["geo_seed"] + 17 + offset).shuffle(hosts)
        count = math.ceil(len(hosts) * experiment[f"{kind}_churn_fraction"] - 1e-9)
        for node in hosts[:count]:
            seed = int.from_bytes(_seeded_hash(b"leansim-churn", node["node_id"], experiment)[:8], "little")
            node["churny"] = True
            node["offline_windows_ms"] = churn_schedule(
                random.Random(seed),
                run_ms,
                experiment["churn_tick_ms"],
                experiment[f"{kind}_churn_leave_probability"],
                experiment[f"{kind}_churn_rejoin_probability"],
            )
    dialers: defaultdict[str, list[str]] = defaultdict(list)
    for node in nodes:
        for address in node["seed_addrs"]:
            dialers[address].append(node["listen_addr"])
    for node in nodes:
        if node["churny"]:
            node["inbound_peer_addrs"] = sorted(set(dialers[node["listen_addr"]]) - set(node["seed_addrs"]))


def offline_at(node: dict, time_ms: int) -> bool:
    return any(start <= time_ms < end for start, end in node.get("offline_windows_ms", ()))


def log_churn_summary(nodes: list[dict], experiment: dict) -> None:
    parts = []
    for kind in CHURN_CLASSES:
        hosts = [node for node in nodes if node["supernode"] == (kind == "supernode")]
        churny = sum(1 for node in hosts if node["churny"])
        parts.append(f"{churny} of {len(hosts)} {kind} hosts")
    # Hosts sign burst_time_ms (plus their jitter) after the warmup.
    signing_ms = experiment["mesh_warmup_ms"] + experiment["burst_time_ms"]
    offline = [node for node in nodes if offline_at(node, signing_ms)]
    log(
        f"churn: {' and '.join(parts)} churn; {len(offline)} hosts with "
        f"{sum(len(node['validator_ids']) for node in offline)} validators are offline at {signing_ms} ms, when signing starts"
    )


def gml_edges(count: int, degree: int, rng: random.Random):
    if 0 < degree < count - 1:
        edges: set[tuple[int, int]] = set()
        for source in range(count):
            candidates = [target for target in range(count) if target != source]
            rng.shuffle(candidates)
            for target in candidates[:degree]:
                edges.add((min(source, target), max(source, target)))
        yield from sorted(edges)
        return
    for source in range(count):
        for target in range(source + 1, count):
            yield source, target


def write_topology(path: Path, nodes: list[dict], experiment: dict, countries: list[str] | None, latency: dict | None) -> None:
    jitter_rng = random.Random(experiment["geo_seed"] + 2)
    with path.open("w", encoding="utf-8") as output:
        output.write("graph [\n  directed 0\n")
        for node in nodes:
            output.write(f'  node [\n    id {node["node_id"]}\n    hostname "node-{node["node_id"]}"\n  ]\n')
        for node in nodes:
            output.write(f'  edge [\n    source {node["node_id"]}\n    target {node["node_id"]}\n    latency "1 ms"\n  ]\n')
        for source, target in gml_edges(len(nodes), experiment["topology_degree"], jitter_rng):
            if countries is not None and latency is not None:
                value = country_latency(latency, countries[source], countries[target])
                if experiment["geo_jitter"]:
                    spread = value * experiment["geo_jitter"]
                    value = max(0.5, value + jitter_rng.uniform(-spread, spread))
            else:
                value = experiment["network_defaults"]["latency_ms"]
            output.write(f'  edge [\n    source {source}\n    target {target}\n    latency "{value:.0f} ms"\n  ]\n')
        output.write("]\n")


def yaml_quote(value: str) -> str:
    return json.dumps(value)


def write_shadow_yaml(path: Path, nodes: list[dict], experiment: dict, binary: str, *, command: str = "node") -> None:
    lines = [
        "general:",
        f'  stop_time: "{experiment["run_timeout_secs"] + 10}s"',
        "network:",
        "  graph:",
        "    type: gml",
        "    file:",
        "      path: topology.gml",
        "hosts:",
    ]
    for node in sorted(nodes, key=lambda item: f"node-{item['node_id']}"):
        process_args = f"{command} --config {node['config_path']}"
        lines.extend(
            [
                f"  node-{node['node_id']}:",
                f"    network_node_id: {node.get('network_node', node['node_id'])}",
                f"    ip_addr: {node['ip']}",
                f'    bandwidth_up: "{node["uplink_mbps"]} Mbit"',
                f'    bandwidth_down: "{node["downlink_mbps"]} Mbit"',
                "    processes:",
                f"    - path: {yaml_quote(binary)}",
                f"      args: {yaml_quote(process_args)}",
                '      start_time: "1s"',
                "      expected_final_state: {exited: 0}",
            ]
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_run(experiment: dict, output_dir: Path, binary: str, run_index: int, runner: str) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    configs_dir = output_dir / "configs"
    shutil.rmtree(configs_dir, ignore_errors=True)
    configs_dir.mkdir()
    nodes = assign_nodes(experiment)
    traffic_nodes = sorted(set(experiment["traffic_log_nodes"]))
    unknown = [node_id for node_id in traffic_nodes if node_id >= len(nodes)]
    if unknown:
        die(f"traffic_log_nodes names hosts that do not exist: {unknown} (this run has {len(nodes)} hosts)")
    if traffic_nodes:
        log(f"traffic logs for nodes {traffic_nodes}")
    plan = build_aggregation_plan(nodes, experiment) if experiment.get("recursive_aggregation") else None
    if "mesh_warmup_ms" not in experiment:
        experiment["mesh_warmup_ms"] = mesh_warmup_ms(nodes, plan)
    log(f"mesh warmup {experiment['mesh_warmup_ms']} ms for every host")
    if experiment.get("node_map"):
        per_host = [len(node["validator_ids"]) for node in nodes if node["validator_ids"]]
        log(
            f"placed {sum(per_host)} validators on {len(per_host)} physical hosts "
            f"(max {max(per_host)} per host, {sum(1 for n in per_host if n > 1)} hosts with several)"
        )
    if experiment.get("node_map"):
        relays = [node for node in nodes if node["role"] == "relay"]
        log(f"added {len(relays)} gossip-only relay hosts (no validators)")
    if experiment.get("committee_aggregators"):
        aggregators = [node for node in nodes if node["role"] == "local_aggregator"]
        winners = Counter(committee_of(v, experiment) for node in aggregators for v in node["aggregator_validator_ids"])
        hosts_per = Counter(subnet for node in aggregators for subnet in node["aggregated_subnets"])
        empty = [subnet for subnet in range(experiment["subnet_count"]) if subnet not in hosts_per]
        log(
            f"committee aggregators (lottery, target {experiment['local_aggregators_per_subnet']}): "
            f"{sum(winners.values())} validators on {len(aggregators)} hosts; "
            f"{min(winners.values(), default=0)}-{max(winners.values(), default=0)} per committee, "
            f"{min(hosts_per.values(), default=0)}-{max(hosts_per.values(), default=0)} distinct hosts per committee, "
            f"up to {max((len(node['aggregated_subnets']) for node in aggregators), default=0)} committees per host"
        )
        if empty:
            log(f"WARNING: committees without an aggregator (no local proof): {empty}")
    plan_path = (output_dir / "aggregation-plan.json").resolve()
    plan_path.unlink(missing_ok=True)
    if plan is not None:
        plan_path.write_text(json.dumps(plan) + "\n", encoding="utf-8")
        log_recursive_summary(plan, nodes)
    countries: list[str] | None = None
    latency: dict | None = None
    if experiment["use_geo_latency"]:
        countries, latency = assign_countries(len(nodes), experiment["geo_seed"])
    supernodes = supernode_ids(nodes, experiment)
    for index, node in enumerate(nodes):
        node["country"] = countries[index] if countries is not None else None
        node["supernode"] = node["node_id"] in supernodes
        node["uplink_mbps"] = experiment["supernode_uplink_mbps"] if node["supernode"] else experiment["network_defaults"]["uplink_mbps"]
        node["downlink_mbps"] = experiment["supernode_downlink_mbps"] if node["supernode"] else experiment["network_defaults"]["downlink_mbps"]
    assign_churn(nodes, experiment)
    if churn_enabled(experiment):
        log_churn_summary(nodes, experiment)
    for node in nodes:
        config_path = (configs_dir / f"node_{node['node_id']}.toml").resolve()
        node["config_path"] = str(config_path)
        node_toml = {
            "node_id": node["node_id"],
            "role": node["role"],
            "subnet_id": node["subnet_id"],
            "listen_addr": node["listen_addr"],
            "seed_addrs": node["seed_addrs"],
            "explicit_peer_addrs": node["explicit_peer_addrs"],
            "selected_aggregator_addrs": [nodes[node_id]["listen_addr"] for node_id in node["selected_aggregator_ids"]],
            "validator_ids": node["validator_ids"],
            "subscribed_subnets": node.get("subscribed_subnets", []),
            "aggregated_subnets": node.get("aggregated_subnets", []),
            "experiment": experiment,
        }
        if plan is not None and str(node["node_id"]) in plan["duties"]:
            node_toml["aggregation_plan"] = str(plan_path)
        if node["node_id"] in traffic_nodes:
            node_toml["traffic_log"] = True
        if node["churny"]:
            node_toml["offline_windows_ms"] = node["offline_windows_ms"]
            node_toml["inbound_peer_addrs"] = node["inbound_peer_addrs"]
        write_toml(config_path, node_toml)
    write_topology(output_dir / "topology.gml", nodes, experiment, countries, latency)
    write_shadow_yaml(output_dir / "shadow.yaml", nodes, experiment, binary)
    manifest = {
        "run_id": experiment["run_id"],
        "seed": experiment["geo_seed"],
        "run_index": run_index,
        "runner": runner,
        "experiment": experiment,
        "nodes": [{key: value for key, value in node.items() if key not in {"listen_addr", "seed_addrs", "inbound_peer_addrs", "config_path", "ip"}} for node in nodes],
    }
    (output_dir / "run-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def image_exists(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0


def docker_build(image: str, shadow_image: str) -> None:
    log(f"building Docker image {image} on {shadow_image}")
    subprocess.run(
        ["docker", "build", "--no-cache", "--platform", "linux/arm64", "-f", str(REPO_ROOT / "docker" / "Dockerfile"), "--build-arg", f"SHADOW_IMAGE={shadow_image}", "-t", image, str(REPO_ROOT)],
        check=True,
    )


def cargo_build_release() -> None:
    if shutil.which("cargo") is None:
        die("cargo is not on PATH; it is required for [run].runner = \"native\"")
    log("building leansim with cargo build --release")
    subprocess.run(["cargo", "build", "--release"], cwd=REPO_ROOT, check=True)


def shadow_command(parallelism: int, cpu_pinning: bool) -> list[str]:
    """The Shadow invocation, run from the output directory. Shadow pins its workers
    and the processes they run to the lowest-numbered cores by default, so several
    simulations on one machine pile onto the same cores unless pinning is off."""
    command = ["shadow", "-d", "shadow.data", "--progress", "true", "--parallelism", str(parallelism)]
    if not cpu_pinning:
        command += ["--use-cpu-pinning", "false"]
    return command + ["shadow.yaml"]


def native_run_shadow(output_dir: Path, parallelism: int, cpu_pinning: bool) -> None:
    if shutil.which("shadow") is None:
        die('shadow is not on PATH; install Shadow or set [run].runner = "docker"')
    log("running Shadow natively")
    subprocess.run(shadow_command(parallelism, cpu_pinning), cwd=output_dir, check=True)


def docker_run_shadow(image: str, output_dir: Path, parallelism: int, cpu_pinning: bool) -> None:
    subprocess.run(["docker", "rm", "-f", "leansim-shadow-run"], check=False, capture_output=True)
    log("running Shadow in Docker")
    command = " ".join(shadow_command(parallelism, cpu_pinning))
    subprocess.run(
        ["docker", "run", "--rm", "--name", "leansim-shadow-run", "--platform", "linux/arm64", "--security-opt", "seccomp=unconfined", "--shm-size", "4g", "-v", f"{output_dir}:{output_dir}", "-w", str(output_dir), "--entrypoint", "/bin/bash", image, "-c", command],
        check=True,
    )


def write_run_meta(output_dir: Path, manifest: dict) -> None:
    (output_dir / "run-meta.json").write_text(json.dumps({key: manifest[key] for key in ("run_id", "seed", "run_index", "runner")}, indent=2) + "\n", encoding="utf-8")


def analyze(output_dir: Path, overlays: list[Path], *, serve: bool, append: bool) -> None:
    script = REPO_ROOT / "scripts" / "analyze.py"
    if not script.is_file():
        log("scripts/analyze.py is missing; skipping analysis")
        return
    command = ["uv", "run", "--group", "analyze", "python3", str(script)]
    if serve:
        command.append("--serve")
    if append:
        command.append("--append")
    command.extend(str(path) for path in [output_dir, *overlays])
    log("writing interactive summary")
    environment = os.environ.copy()
    # A PEP 723 launcher has its own temporary environment; nested uv should use
    # this project's dependency-group environment instead.
    environment.pop("VIRTUAL_ENV", None)
    subprocess.run(command, cwd=REPO_ROOT, check=False, env=environment)


def clean_output(output_dir: Path) -> None:
    for name in ("shadow.data", "configs"):
        shutil.rmtree(output_dir / name, ignore_errors=True)
    for name in ("runs-history.json", "summary.html", "run-meta.json", "run-manifest.json", "aggregation-plan.json"):
        (output_dir / name).unlink(missing_ok=True)
    for path in output_dir.glob("traffic-*.html"):
        path.unlink(missing_ok=True)


def resolve_path(value: str) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else (REPO_ROOT / path).resolve()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate and run leansim under Shadow.")
    parser.add_argument("config", help="experiment TOML path, e.g. experiments/nodemap-small-65k-committees-sub64.toml")
    parser.add_argument("--dry-run", action="store_true", help="generate Shadow artifacts only")
    parser.add_argument("--rebuild", action="store_true", help="force a Docker image rebuild")
    parser.add_argument("--clean", action="store_true", help="remove prior run data and summary history")
    parser.add_argument("--summary-only", action="store_true", help="rebuild the summary without simulating")
    parser.add_argument("--serve", "-s", action="store_true", help="run, summarize, and serve http://0.0.0.0:4321/summary.html")
    parser.add_argument("--serve-only", action="store_true", help="serve existing summary history without simulating")
    parser.add_argument("--overlay", action="append", default=[], metavar="DIR", help="additional output directory to merge into summary history")
    args = parser.parse_args()

    config_path = resolve_path(args.config)
    try:
        with config_path.open("rb") as handle:
            config = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        die(f"reading {config_path}: {error}")
    if not isinstance(config, dict):
        die("experiment TOML must be a table")
    experiment = experiment_defaults({key: value for key, value in config.items() if key not in RUNNER_SECTIONS})
    validate_experiment(experiment)
    run = config.get("run", {})
    docker = config.get("docker", {})
    output = config.get("output", {})
    if not all(isinstance(section, dict) for section in (run, docker, output)):
        die("[run], [docker], and [output] must be TOML tables")
    runner = str(run.get("runner", "docker")).lower()
    if runner == "local":
        runner = "native"
    if runner not in {"docker", "native"}:
        die(f'[run].runner must be "docker" or "native", got {runner!r}')
    runs = as_int(run.get("runs", 1), "run.runs", minimum=1)
    # 0 (the default) = every logical core of the machine running Shadow.
    parallelism = as_int(run.get("parallelism", 0), "run.parallelism", minimum=0) or os.cpu_count() or 1
    cpu_pinning = run.get("cpu_pinning", True)
    if not isinstance(cpu_pinning, bool):
        die("[run].cpu_pinning must be a boolean")
    output_dir = resolve_path(str(output.get("dir", "output")))
    overlays = [resolve_path(path) for path in args.overlay]

    if args.clean:
        clean_output(output_dir)
    if args.summary_only:
        analyze(output_dir, overlays, serve=False, append=False)
        return
    if args.serve_only:
        analyze(output_dir, overlays, serve=True, append=False)
        return
    output_dir.mkdir(parents=True, exist_ok=True)

    image = str(docker.get("image_name", "leansim-shadow:local")) if runner == "docker" else None
    binary = LEANSIM_BIN_DOCKER if runner == "docker" else str(LEANSIM_BIN_NATIVE)
    if not args.dry_run:
        if runner == "docker":
            shadow_image = str(docker.get("shadow_image", "kamilsa/shadow-arm:latest"))
            if args.rebuild or docker.get("rebuild") is True or not image_exists(image):
                docker_build(image, shadow_image)
            else:
                log(f"reusing Docker image {image}; pass --rebuild to rebuild")
        else:
            cargo_build_release()

    base_seed = experiment["geo_seed"] or 42
    for run_index in range(runs):
        run_experiment = deepcopy(experiment)
        run_experiment["geo_seed"] = base_seed + run_index
        manifest = generate_run(run_experiment, output_dir, binary, run_index, runner)
        if args.dry_run:
            log(f"generated Shadow artifacts in {output_dir}")
            continue
        shutil.rmtree(output_dir / "shadow.data", ignore_errors=True)
        if runner == "docker":
            docker_run_shadow(image, output_dir, parallelism, cpu_pinning)
        else:
            native_run_shadow(output_dir, parallelism, cpu_pinning)
        write_run_meta(output_dir, manifest)
        analyze(output_dir, overlays, serve=False, append=True)
    if args.serve:
        analyze(output_dir, overlays, serve=True, append=False)
    elif not args.dry_run:
        log(f"results: {output_dir}")
        log(f"summary: {output_dir / 'summary.html'}")


if __name__ == "__main__":
    main()
