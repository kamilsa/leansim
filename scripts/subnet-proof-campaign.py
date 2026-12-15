#!/usr/bin/env python3
"""Run matched proof-only Shadow arms and summarize coverage, latency and traffic."""
import argparse
import bisect
import csv
import json
import math
import random
import runpy
import shlex
import subprocess
import tomllib
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHADOW = runpy.run_path(str(ROOT / "shadow-sim.py"))
MODES = ("announce_pull", "gossipsub", "eip8411", "waggle", "announce_pull_waggle")
DEADLINES = (1000, 2000, 4000, 6000, 8000, 12000)
IMAGE = "leansim-shadow:subnet-proofs"
# Round r names its proofs subnet + r * ROUND_SUBNETS (src/node/subnet_proof_run.rs).
ROUND_SUBNETS = 1 << 16


def json_write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def make_case(args, seed, copies):
    case = make_network_case(args, seed, copies)
    if mesh := getattr(args, "gossip_mesh", None):
        low, target, high = mesh
        exp = case[0]
        outbound = exp["gossipsub_mesh_outbound_min"]
        if not (outbound <= low <= target <= high and 0 < target and 2 * outbound <= target):
            raise SystemExit(f"invalid mesh degrees {low}/{target}/{high} with outbound minimum {outbound}")
        # Apply after assigning peers: mixed placement uses the original mesh
        # target when choosing subnet seed connections.
        exp.update(gossipsub_mesh_n_low=low, gossipsub_mesh_n=target, gossipsub_mesh_n_high=high)
    if heartbeat := getattr(args, "gossip_heartbeat_ms", None):
        case[0]["gossipsub_heartbeat_interval_ms"] = heartbeat
    return case


def make_network_case(args, seed, copies):
    if getattr(args, "pq2_network", False):
        return make_pq2_case(args, seed, copies)
    if getattr(args, "network_config", None):
        return make_mixed_case(args, seed, copies)
    exp = SHADOW["experiment_defaults"]({
        "run_id": "pq-subnet-proofs", "validator_count": args.nodes, "subnet_count": args.subnets,
        "local_aggregators_per_subnet": copies, "geo_seed": seed, "use_geo_latency": True,
        "run_timeout_secs": args.seconds, "aggregate_proof_bytes": args.proof_bytes,
        "gossipsub_mesh_n": 8, "gossipsub_mesh_n_low": 4, "gossipsub_mesh_n_high": 12,
        "gossipsub_mesh_outbound_min": 2, "gossipsub_heartbeat_interval_ms": 300,
        "gossipsub_idontwant_threshold_bytes": args.idontwant_bytes,
        "network_defaults": {"uplink_mbps": 25, "downlink_mbps": 50, "latency_ms": 50},
    })
    SHADOW["validate_experiment"](exp)
    nodes = SHADOW["assign_nodes"](exp)
    countries, latency = SHADOW["assign_countries"](len(nodes), seed)
    supernodes = SHADOW["supernode_ids"](nodes, exp)
    # One dial per pair. A randomized ring guarantees a connected overlay;
    # each node also chooses `dials` random peers. Shadow directly routes each link.
    rng = random.Random(seed)
    ring = list(range(len(nodes)))
    rng.shuffle(ring)
    edges = {tuple(sorted((left, right))) for left, right in zip(ring, ring[1:] + ring[:1])}
    for source in range(len(nodes)):
        for target in rng.sample([i for i in range(len(nodes)) if i != source], args.dials):
            edges.add(tuple(sorted((source, target))))
    out = defaultdict(list)
    for left, right in sorted(edges):
        source, target = (left, right) if rng.getrandbits(1) else (right, left)
        out[source].append(target)
    for node in nodes:
        i = node["node_id"]
        node.update(country=countries[i], seed_addrs=[nodes[j]["listen_addr"] for j in out[i]],
                    uplink_mbps=1000 if i in supernodes else 25, downlink_mbps=1000 if i in supernodes else 50)
    # Spread producers across link speeds by drawing from each synthetic committee.
    count = len(nodes) // args.subnets
    producers = [{"subnet": subnet, "producer": node} for subnet in range(args.subnets)
                 for node in sorted(rng.sample(range(subnet * count, (subnet + 1) * count), copies))]
    return exp, nodes, latency, producers, sorted(edges)


def make_mixed_case(args, seed, copies):
    config = args.network_config.resolve()
    exp = {k: v for k, v in tomllib.loads(config.read_text()).items() if k not in SHADOW["RUNNER_SECTIONS"]}
    if not exp.get("node_map") or not exp.get("all_hosts") or exp.get("subnet_count") != args.subnets:
        raise SystemExit("mixed network requires node_map, all_hosts, and matching subnet_count")
    exp.update(node_map=str(config.parent / exp["node_map"]), run_id="pq-subnet-proofs",
               geo_seed=seed, run_timeout_secs=args.seconds, aggregate_proof_bytes=args.proof_bytes,
               gossipsub_idontwant_threshold_bytes=args.idontwant_bytes)
    exp = SHADOW["experiment_defaults"](exp)
    SHADOW["validate_experiment"](exp)
    nodes = SHADOW["assign_nodes"](exp)
    countries, latency = SHADOW["assign_countries"](len(nodes), seed) if exp["use_geo_latency"] else ([None] * len(nodes), None)
    supernodes = SHADOW["supernode_ids"](nodes, exp)
    by_addr = {node["listen_addr"]: node["node_id"] for node in nodes}
    edges = set()
    for node, country in zip(nodes, countries):
        i = node["node_id"]
        node["country"] = country
        for direction in ("uplink", "downlink"):
            field = f"{direction}_mbps"
            node[field] = exp[f"supernode_{field}"] if i in supernodes else exp["network_defaults"][field]
        node["explicit_peer_addrs"] = sorted(node.get("explicit_peer_addrs", []))
        dials = []
        for target in node["seed_addrs"]:
            pair = tuple(sorted((i, by_addr[target])))
            if pair not in edges:
                edges.add(pair)
                dials.append(target)
        node["seed_addrs"] = dials
    # Use the first eligible unused host in a seeded order per subnet. Select in
    # rounds so the one-producer roster is also the first round of the two-producer roster.
    rng = random.Random(seed)
    candidates = []
    for subnet in range(args.subnets):
        hosts = [node["node_id"] for node in nodes if subnet in node["signing_subnets"]]
        rng.shuffle(hosts)
        candidates.append(hosts)
    used, producers = set(), []
    for _ in range(copies):
        for subnet, hosts in enumerate(candidates):
            host = next((host for host in hosts if host not in used), None)
            if host is None:
                raise SystemExit(f"not enough distinct proof producers for subnet {subnet}")
            used.add(host)
            producers.append({"subnet": subnet, "producer": host})
    return exp, nodes, latency, producers, sorted(edges)


# The pq-devnet-2 network of ~/dev/pq-eth-shadow-pq2/scripts/gen_config.py, scenario "full":
# (class, validators per host, hosts), in the order of the validator indices.
PQ2_VALIDATORS = 65536
PQ2_GROUPS = [("supernode", 500, 126), ("supernode", 416, 1), ("large", 64, 30), ("small", 8, 25)]
# The same classes scaled x20.4 to 3,712 hosts (--pq2-hosts 3712). As in the devnet, one supernode
# runs fewer validators, here so that the 1,338,240 split evenly over 16 committees.
PQ2_SCALED_GROUPS = [("supernode", 500, 2589), ("supernode", 492, 1), ("large", 64, 612), ("small", 8, 510)]
# Per class: uplink and downlink in Mbit/s, latency added at each end in ms.
PQ2_CLASSES = {"supernode": (1000, 1000, 0), "large": (50, 100, 15), "small": (15, 50, 40)}
# The ethshadow locations the devnet's hosts are spread over, with weights.
PQ2_REGIONS = [("europe", 3), ("na_east", 3), ("na_west", 1), ("east_asia", 1), ("west_asia", 1),
               ("australia", 1)]
# ethshadow's built-in location latencies (lib/src/config/ethshadow.rs), one way, in ms.
PQ2_LATENCY = {
    "australia": {"australia": 2, "east_asia": 110, "europe": 165, "na_west": 110, "na_east": 150,
                  "south_america": 190, "south_africa": 220, "west_asia": 180},
    "east_asia": {"australia": 110, "east_asia": 4, "europe": 125, "na_west": 100, "na_east": 140,
                  "south_america": 175, "south_africa": 175, "west_asia": 110},
    "europe": {"australia": 165, "east_asia": 125, "europe": 2, "na_west": 110, "na_east": 70,
               "south_america": 140, "south_africa": 95, "west_asia": 60},
    "na_west": {"australia": 110, "east_asia": 100, "europe": 110, "na_west": 2, "na_east": 60,
                "south_america": 100, "south_africa": 160, "west_asia": 150},
    "na_east": {"australia": 150, "east_asia": 140, "europe": 70, "na_west": 60, "na_east": 2,
                "south_america": 100, "south_africa": 130, "west_asia": 110},
    "south_america": {"australia": 190, "east_asia": 175, "europe": 140, "na_west": 100,
                      "na_east": 100, "south_america": 7, "south_africa": 195, "west_asia": 145},
    "south_africa": {"australia": 220, "east_asia": 175, "europe": 95, "na_west": 160, "na_east": 130,
                     "south_america": 190, "south_africa": 7, "west_asia": 110},
    "west_asia": {"australia": 180, "east_asia": 110, "europe": 60, "na_west": 150, "na_east": 110,
                  "south_america": 145, "south_africa": 110, "west_asia": 5},
}


def pq2_spread(count):
    """`count` hosts over PQ2_REGIONS by weight (largest remainder), as gen_config.py's spread."""
    total = sum(weight for _, weight in PQ2_REGIONS)
    exact = [(name, count * weight / total) for name, weight in PQ2_REGIONS]
    result = {name: int(share) for name, share in exact}
    left = count - sum(result.values())
    for name, share in sorted(exact, key=lambda item: item[1] - int(item[1]), reverse=True)[:left]:
        result[name] += 1
    return [(name, result[name]) for name, _ in PQ2_REGIONS if result[name]]


def pq2_latency_ms(a, b):
    """One-way latency between two hosts, as ethshadow builds it: the locations' latency plus
    the added latency of both ends' classes."""
    return PQ2_LATENCY[a["region"]][b["region"]] + PQ2_CLASSES[a["class"]][2] + PQ2_CLASSES[b["class"]][2]


def pq2_producers(nodes, subnets, copies, rounds, seed):
    """Per round, `copies` distinct producers per committee, each drawn by a uniform validator
    index, so a host is drawn in proportion to its validators. Committees are drawn in order."""
    starts = [n["first_validator"] for n in nodes]
    total = nodes[-1]["first_validator"] + nodes[-1]["validators"]
    rng = random.Random(f"leansim-pq2-producers-{seed}")
    out = []
    for _ in range(rounds):
        producers = []
        for subnet in range(subnets):
            chosen = []
            while len(chosen) < copies:
                host = nodes[bisect.bisect_right(starts, rng.randrange(total)) - 1]["node_id"]
                if host not in chosen:
                    chosen.append(host)
            producers += [{"subnet": subnet, "producer": host} for host in chosen]
        out.append(producers)
    return out


def pq2_peer_graph(count, peers, seed):
    """A random graph on `count` hosts where every host dials `peers` / 2 others and accepts
    `peers` / 2 dials, each pair connected at most once: a circulant start over a shuffled host
    order, then random swaps of dial targets (a->b, c->d to a->d, c->b), ten per dial, that keep
    every host's dials and accepts. Returns the (dialer, target) pairs."""
    assert peers % 2 == 0 and peers < count
    rng = random.Random(f"leansim-pq2-peers-{seed}")
    order = list(range(count))
    rng.shuffle(order)
    dials = [(order[i], order[(i + k) % count]) for i in range(count) for k in range(1, peers // 2 + 1)]
    pairs = {frozenset(d) for d in dials}
    for _ in range(10 * len(dials)):
        i, j = rng.randrange(len(dials)), rng.randrange(len(dials))
        (a, b), (c, d) = dials[i], dials[j]
        if len({a, b, c, d}) < 4 or frozenset((a, d)) in pairs or frozenset((c, b)) in pairs:
            continue
        pairs -= {frozenset((a, b)), frozenset((c, d))}
        pairs |= {frozenset((a, d)), frozenset((c, b))}
        dials[i], dials[j] = (a, d), (c, b)
    return sorted(dials)


def make_pq2_case(args, seed, copies):
    """pq-devnet-2's 182 hosts: classes, validators, regions and latencies as gen_config.py and
    ethshadow build them, connected as a full mesh (Lighthouse's target of 200 peers exceeds 181).

    With --pq2-hosts 3712 the classes are scaled x20.4 and the hosts form a random graph of
    --pq2-peers peers each (half dialled, half accepted), Lighthouse's target of 200 by default."""
    scaled = getattr(args, "pq2_hosts", 182) != 182
    groups = PQ2_SCALED_GROUPS if scaled else PQ2_GROUPS
    validators = sum(v * c for _, v, c in groups)
    exp = SHADOW["experiment_defaults"]({
        "run_id": "pq-subnet-proofs", "validator_count": validators, "subnet_count": args.subnets,
        "local_aggregators_per_subnet": copies, "geo_seed": seed, "use_geo_latency": False,
        "run_timeout_secs": args.seconds, "aggregate_proof_bytes": args.proof_bytes,
        "gossipsub_mesh_n": 8, "gossipsub_mesh_n_low": 4, "gossipsub_mesh_n_high": 12,
        "gossipsub_mesh_outbound_min": 2, "gossipsub_heartbeat_interval_ms": 300,
        "gossipsub_idontwant_threshold_bytes": args.idontwant_bytes,
        "network_defaults": {"uplink_mbps": 15, "downlink_mbps": 50, "latency_ms": 50},
    })
    SHADOW["validate_experiment"](exp)
    nodes, first = [], 0
    for class_name, per_host, count in groups:
        up, down, _ = PQ2_CLASSES[class_name]
        for region, in_region in pq2_spread(count):
            for _ in range(in_region):
                i = len(nodes)
                ip = SHADOW["subnet_ip"](0, i)
                nodes.append({"node_id": i, "role": "validator", "subnet_id": 0, "ip": ip,
                              "listen_addr": f"/ip4/{ip}/udp/9090/quic-v1", "seed_addrs": [],
                              "class": class_name, "region": region, "validators": per_host,
                              "first_validator": first, "uplink_mbps": up, "downlink_mbps": down})
                first += per_host
    assert first == validators and len(nodes) == args.pq2_hosts if scaled else (first == PQ2_VALIDATORS
                                                                                  and len(nodes) == 182)
    if scaled:
        # Hosts share one latency-graph node per (class, region): latency depends only on those.
        places = sorted({(n["class"], n["region"]) for n in nodes})
        for n in nodes:
            n["network_node"] = places.index((n["class"], n["region"]))
        edges = []
        for source, target in pq2_peer_graph(len(nodes), args.pq2_peers, seed):
            nodes[source]["seed_addrs"].append(nodes[target]["listen_addr"])
            edges.append((min(source, target), max(source, target)))
        rounds = pq2_producers(nodes, args.subnets, copies, args.rounds, seed)
        return exp, nodes, None, rounds[0], sorted(edges), rounds
    # Every pair connects once; a coin decides which end dials.
    rng = random.Random(f"leansim-pq2-mesh-{seed}")
    edges = []
    for left in range(len(nodes)):
        for right in range(left + 1, len(nodes)):
            source, target = (left, right) if rng.getrandbits(1) else (right, left)
            nodes[source]["seed_addrs"].append(nodes[target]["listen_addr"])
            edges.append((left, right))
    rounds = pq2_producers(nodes, args.subnets, copies, args.rounds, seed)
    return exp, nodes, None, rounds[0], edges, rounds


def write_pq2_topology(path, nodes):
    """One graph node per host; every pair, and each host to itself, has a direct edge.
    Hosts with a `network_node` share one graph node per (class, region) instead."""
    if nodes and "network_node" in nodes[0]:
        places = {}
        for n in nodes:
            places.setdefault(n["network_node"], n)
        with path.open("w", encoding="utf-8") as output:
            output.write("graph [\n  directed 0\n")
            for i in sorted(places):
                output.write(f'  node [\n    id {i}\n    label "{places[i]["class"]}-{places[i]["region"]}"\n  ]\n')
            for i in sorted(places):
                for j in sorted(places):
                    if j >= i:
                        output.write(f'  edge [\n    source {i}\n    target {j}\n'
                                     f'    latency "{pq2_latency_ms(places[i], places[j])} ms"\n    packet_loss 0.0\n  ]\n')
            output.write("]\n")
        return
    with path.open("w", encoding="utf-8") as output:
        output.write("graph [\n  directed 0\n")
        for node in nodes:
            output.write(f'  node [\n    id {node["node_id"]}\n    hostname "node-{node["node_id"]}"\n  ]\n')
        for a in nodes:
            for b in nodes[a["node_id"]:]:
                output.write(f'  edge [\n    source {a["node_id"]}\n    target {b["node_id"]}\n'
                             f'    latency "{pq2_latency_ms(a, b)} ms"\n    packet_loss 0.0\n  ]\n')
        output.write("]\n")


def pcap_hosts(nodes, classes, seed, count):
    """The hosts of `classes`, or `count` of them drawn at random by `seed` when `count` is set."""
    hosts = [n["node_id"] for n in nodes if n.get("class") in classes]
    if count and count < len(hosts):
        hosts = sorted(random.Random(f"leansim-pq2-pcap-{seed}").sample(hosts, count))
    return hosts


def capture_packets(yaml_path, hosts):
    """Turns on Shadow's packet capture, IP and UDP headers only, on `hosts`."""
    text = yaml_path.read_text()
    for host in hosts:
        block = f"  node-{host}:\n"
        assert text.count(block) == 1, host
        text = text.replace(block, block + '    host_options:\n      pcap_enabled: true\n'
                                           '      pcap_capture_size: "64 B"\n')
    yaml_path.write_text(text)


WAGGLE_MODES = ("waggle", "announce_pull_waggle")

def faulty_hosts(nodes, producers, seed, percent):
    """`percent` of the hosts, the first in a seeded order of those that produce no proof.

    Every proof is still released, a larger share adds hosts to those of a smaller one,
    and withholders and crashing hosts of one seed are the same hosts.
    """
    hosts = sorted({n["node_id"] for n in nodes} - {p["producer"] for p in producers})
    count = math.ceil(len(nodes) * percent / 100 - 1e-9)
    if count > len(hosts):
        raise SystemExit(f"{percent}% of {len(nodes)} hosts is {count}, but only {len(hosts)} produce no proof")
    random.Random(f"leansim-proof-faults-{seed}").shuffle(hosts)
    return sorted(hosts[:count])


def crash_ms(args):
    """When crashing hosts stop: `crash_offset_ms` after the last round's first release."""
    return args.release_ms + (args.rounds - 1) * args.slot_ms + args.crash_offset_ms


def generate(path, mode, case, args):
    exp, nodes, latency, producers, edges, *extra = case
    round_producers = extra[0] if extra else None
    path.mkdir(parents=True, exist_ok=False)
    settings = {"mode": mode, "release_ms": args.release_ms, "stagger_ms": args.stagger_ms,
                "commitment_lead_ms": args.commitment_lead_ms, "chunks": args.chunks, "producers": producers,
                "rounds": args.rounds, "slot_ms": args.slot_ms,
                "aggregator_delay_ms": getattr(args, "aggregator_delay_ms", 0)}
    if round_producers is not None:
        settings["round_producers"] = round_producers
    # Only WOOF reads the push fanout; other arms' settings stay as they were.
    if mode == "waggle" and getattr(args, "waggle_fanout", None) is not None:
        settings["waggle_fanout"] = args.waggle_fanout
    if mode == "waggle" and getattr(args, "waggle_push_window_ms", None) is not None:
        settings["waggle_push_window_ms"] = args.waggle_push_window_ms
    if mode == "waggle" and getattr(args, "waggle_oldest_first", False):
        settings["waggle_oldest_first"] = True
    if mode == "waggle" and getattr(args, "waggle_ordered_pushes", False):
        settings["waggle_ordered_pushes"] = True
    if mode == "waggle" and getattr(args, "waggle_request_delay_ms", None) is not None:
        settings["waggle_request_delay_ms"] = args.waggle_request_delay_ms
    # WOOF wire options and the EIP-8529 rule, written only when asked for.
    for name in ("waggle_object_id_bytes", "waggle_header_bytes", "waggle_send_queue",
                 "waggle_skip_complete_peers", "waggle_skip_covering_peers", "waggle_push_skips_received",
                 "woof_wire_stats"):
        if mode == "waggle" and getattr(args, name, None):
            settings[name] = getattr(args, name)
    if mode == "waggle" and getattr(args, "waggle_announce_mode", "all") != "all":
        settings.update(waggle_announce_mode=args.waggle_announce_mode,
                        waggle_announce_peers=args.waggle_announce_peers)
    if mode == "waggle" and getattr(args, "waggle_announce_interval_ms", 0):
        settings["waggle_announce_interval_ms"] = args.waggle_announce_interval_ms
    if mode == "waggle" and (classes := getattr(args, "waggle_announce_all_classes", None)):
        settings["waggle_announce_all_hosts"] = [n["node_id"] for n in nodes if n.get("class") in classes]
    if mode == "waggle" and getattr(args, "waggle_max_outstanding", 0):
        settings["waggle_max_outstanding"] = args.waggle_max_outstanding
    if mode == "waggle" and getattr(args, "waggle_max_outstanding_per_peer", 0):
        settings["waggle_max_outstanding_per_peer"] = args.waggle_max_outstanding_per_peer
    if mode == "waggle" and (classes := getattr(args, "waggle_request_cap_classes", None)):
        settings["waggle_request_cap_hosts"] = [n["node_id"] for n in nodes if n.get("class") in classes]
    if mode == "waggle" and getattr(args, "waggle_outstanding_series", False):
        settings["waggle_outstanding_series"] = True
    if mode == "waggle" and getattr(args, "waggle_max_requests_per_peer", 1) != 1:
        settings["waggle_max_requests_per_peer"] = args.waggle_max_requests_per_peer
    if mode == "waggle" and (classes := getattr(args, "waggle_max_requests_per_peer_classes", None)):
        settings["waggle_max_requests_per_peer_hosts"] = [n["node_id"] for n in nodes if n.get("class") in classes]
    if mode == "waggle" and getattr(args, "waggle_ec_data_chunks", 0):
        settings["waggle_ec_data_chunks"] = args.waggle_ec_data_chunks
    if mode == "waggle" and getattr(args, "waggle_aggregator_requests_per_peer", 0):
        settings["waggle_aggregator_requests_per_peer"] = args.waggle_aggregator_requests_per_peer
    if mode == "waggle" and getattr(args, "woof_proof_timeline", False):
        settings["woof_proof_timeline"] = True
    if getattr(args, "quic_idle_timeout_ms", 0):
        settings["quic_idle_timeout_ms"] = args.quic_idle_timeout_ms
    # Faults are written only when asked for, so fault-free settings stay as they were. A faulty
    # host produces in no round; with one round this is the draw it always was.
    every = [p for r in round_producers or [producers] for p in r]
    if hosts := faulty_hosts(nodes, every, exp.get("geo_seed"), getattr(args, "withholders", 0)):
        settings["withholders"] = hosts
    if hosts := faulty_hosts(nodes, every, exp.get("geo_seed"), getattr(args, "crashes", 0)):
        settings.update(crashing=hosts, crash_ms=crash_ms(args))
    json_write(path / "proof-settings.json", settings)
    network = {"nodes": nodes, "edges": edges, "experiment": exp}
    captured = None
    if classes := getattr(args, "pcap_classes", None):
        captured = pcap_hosts(nodes, classes, exp.get("geo_seed"), getattr(args, "pcap_hosts", 0))
        if getattr(args, "pcap_hosts", 0):
            network["pcap_hosts"] = captured
    json_write(path / "network.json", network)
    # Physical latency graph, separate from the libp2p overlay.
    if all("region" in n for n in nodes):
        write_pq2_topology(path / "topology.gml", nodes)
    else:
        countries = [n["country"] for n in nodes] if latency is not None else None
        SHADOW["write_topology"](path / "topology.gml", nodes, exp, countries, latency)
    for node in nodes:
        config = {key: node[key] for key in ("node_id", "role", "subnet_id", "listen_addr", "seed_addrs")}
        config["experiment"] = exp
        node["config_path"] = str(path / f"node-{node['node_id']}.toml")
        SHADOW["write_toml"](Path(node["config_path"]), config)
    command = f'subnet-proof --settings {shlex.quote(str(path / "proof-settings.json"))}'
    binary = str(getattr(args, "native_binary", None) or SHADOW["LEANSIM_BIN_DOCKER"])
    SHADOW["write_shadow_yaml"](path / "shadow.yaml", nodes, exp, binary, command=command)
    if captured is not None:
        capture_packets(path / "shadow.yaml", captured)
    for node in nodes:
        del node["config_path"]


def run_shadow(path, image, parallelism, native_binary=None):
    command = SHADOW["shadow_command"](parallelism, False)
    if not native_binary:
        command = ["docker", "run", "--rm", "--platform", "linux/arm64", "--security-opt",
                   "seccomp=unconfined", "--shm-size", "4g", "-v", f"{path}:{path}", "-w", str(path),
                   "--entrypoint", "/bin/bash", image, "-c", shlex.join(command)]
    log_path = path / "shadow.log"
    with log_path.open("w", encoding="utf-8") as log:
        result = subprocess.run(command, cwd=path, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        raise SystemExit(f"Shadow exited {result.returncode}; see {log_path}")


def percentile(values, pct):
    return sorted(values)[math.ceil(len(values) * pct) - 1] if values else None


def population_percentile(values, population, pct):
    """Percentile over the whole population, hosts that never got there counted as
    infinitely late: None when fewer than `pct` of the hosts got there."""
    rank = math.ceil(population * pct)
    values = sorted(values)
    return values[rank - 1] if rank <= len(values) else None


def positions(producers):
    """Each producer's position within its subnet, in roster order (src/node/subnet_proof_run.rs)."""
    seen, out = defaultdict(int), []
    for p in producers:
        out.append(seen[p["subnet"]])
        seen[p["subnet"]] += 1
    return out


def held_k(nodes, subnets, completion, release, producers):
    """For k = 1..copies: when each host holds k distinct proofs of every subnet, its own
    counted, from the round's first release and from the first release at position k - 1."""
    times = defaultdict(lambda: defaultdict(list))
    for (node, subnet, _), ms in completion.items():
        times[node][subnet].append(ms)
    position = dict(zip(((p["subnet"], p["producer"]) for p in producers), positions(producers)))
    copies = max(position.values()) + 1
    origin = min(release.values())
    out = {}
    for k in range(1, copies + 1):
        kth_release = min(ms for key, ms in release.items() if position[key] == k - 1)
        at = [max(sorted(times[node][s])[k - 1] for s in subnets) - origin for node in nodes
              if all(len(times[node][s]) >= k for s in subnets)]
        p95 = population_percentile(at, len(nodes), .95)
        out[k] = {"hosts": len(at), "release_offset_ms": kth_release - origin,
                  "p50_ms": population_percentile(at, len(nodes), .50), "p95_ms": p95,
                  "p95_from_kth_release_ms": None if p95 is None else p95 - (kth_release - origin),
                  "last_ms": max(at, default=None)}
    return out


def read_events(path, rounds, faults=None):
    """Per round: releases, completions and per-host traffic, with round-local subnet numbers.

    A `faults` dict collects when each crashing host stopped (`crashed`) and when each
    peer dropped its connection to one (`lost`, a list of (host, peer, ms)).
    """
    out = [({}, {}, {}) for _ in range(rounds)]
    for stdout in (path / "shadow.data" / "hosts").glob("node-*/*.stdout"):
        for line in stdout.read_text().splitlines():
            if not line.startswith('{"'):
                continue
            event = json.loads(line)
            node = event["node_id"]
            assert node == int(stdout.parent.name.removeprefix("node-"))
            kind = event["event"]
            if kind == "woof_series":
                continue
            if kind == "proof_traffic":
                release, completion, traffic = out[event.get("round", 0)]
                assert node not in traffic
                traffic[node] = event
                continue
            if kind in ("proof_crash", "proof_peer_lost"):
                if faults is not None and kind == "proof_crash":
                    faults.setdefault("crashed", {})[node] = event["ms"]
                elif faults is not None:
                    faults.setdefault("lost", []).append((node, event["peer"], event["ms"]))
                continue
            round_, subnet = divmod(event["subnet"], ROUND_SUBNETS)
            release, completion, traffic = out[round_]
            key = (subnet, event["producer"])
            if kind == "proof_release":
                assert node == key[1] and key not in release
                release[key] = event["ms"]
            elif kind == "proof_complete":
                # GossipSub forgets a message id after its duplicate cache time (libp2p: 60 s), so
                # a copy that sat in a send queue that long completes the proof again: keep the first.
                completion[node, *key] = min(completion.get((node, *key), event["ms"]), event["ms"])
    return out


def sum_woof_push(events):
    """Adds the hosts' WOOF push counters: integers add, histograms add per bucket.
    None when no host logged them (other arms, older binaries)."""
    histograms, counts, seen = {}, defaultdict(int), False
    for event in filter(None, events):
        seen = True
        for name, value in event.items():
            if isinstance(value, list):
                old = histograms.setdefault(name, [0] * len(value))
                assert len(value) == len(old), name
                histograms[name] = [a + b for a, b in zip(old, value)]
            else:
                counts[name] += value
    return {**histograms, **counts} if seen else None


def summarize(path):
    settings = json.loads((path / "proof-settings.json").read_text())
    faults = {}
    events = read_events(path, settings.get("rounds", 1), faults)
    rounds = [summarize_round(path, settings, r, round_events, faults) for r, round_events in enumerate(events)]
    # The top level is the last round: with several rounds, the first warms the network up.
    return {**rounds[-1], "rounds": rounds} if len(rounds) > 1 else rounds[0]


def fault_summary(settings, faults, honest):
    """Who was faulty and, for crashes, how long peers kept their connection to a dead host."""
    out = {"withholders": len(settings.get("withholders", [])), "crashing": len(settings.get("crashing", [])),
           "honest_hosts": len(honest)}
    if settings.get("crashing"):
        crashed = faults.get("crashed", {})
        assert set(crashed) == set(settings["crashing"]), "a crashing host did not log its crash"
        kept = [ms - crashed[peer] for _, peer, ms in faults.get("lost", [])]
        out.update(crash_ms=settings["crash_ms"], crash_logged_ms=[min(crashed.values()), max(crashed.values())],
                   connections_lost=len(kept), connection_kept_ms_min=min(kept, default=None),
                   connection_kept_ms_p50=percentile(kept, .50), connection_kept_ms_max=max(kept, default=None))
    return out


def round_producers(settings, round_):
    """The producers of a round: their own list when they change per round."""
    rounds = settings.get("round_producers")
    return rounds[round_] if rounds else settings["producers"]


def summarize_round(path, settings, round_, events, faults=None):
    network = json.loads((path / "network.json").read_text())
    exp = network["experiment"]
    nodes = {n["node_id"] for n in network["nodes"]}
    # Times are over the hosts that neither withhold nor crash; traffic is over all hosts.
    crashing = set(settings.get("crashing", []))
    honest = nodes - crashing - set(settings.get("withholders", []))
    subnets = set(range(exp["subnet_count"]))
    producers = round_producers(settings, round_)
    proofs = {(p["subnet"], p["producer"]) for p in producers}
    release, completion, traffic = events
    assert all(key in proofs for key in release) and all((s, p) in proofs for _, s, p in completion)
    waggle_pull = defaultdict(int)
    for event in traffic.values():
        for name, value in (event.get("waggle_pull") or {}).items():
            waggle_pull[name] += value
    woof_push = sum_woof_push(event.get("woof_push") for event in traffic.values())
    woof_wire = sum_woof_push(event.get("woof_wire") for event in traffic.values())
    # A host that crashed before a round's traffic count started reports nothing for it.
    assert nodes - crashing <= set(traffic) <= nodes, f"missing host traffic in {path}"
    assert set(release) == proofs, f"missing producers in {path}"
    assert all((p, s, p) in completion for s, p in proofs), f"missing local proof in {path}"
    origin = min(release.values())
    first = defaultdict(dict)
    deliveries = []
    for (node, subnet, producer), ms in completion.items():
        assert ms >= release[subnet, producer], "completion precedes release"
        first[node][subnet] = min(first[node].get(subnet, math.inf), ms)
        if node != producer:
            deliveries.append(ms - release[subnet, producer])
    ready_all = {node: max(times.values()) - origin for node, times in first.items() if set(times) == subnets}
    ready = {node: ms for node, ms in ready_all.items() if node in honest}
    name = "receivers.csv" if round_ == 0 else f"receivers-round{round_}.csv"
    with (path / name).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["node_id", "ready_ms", "subnets_received", "quic_stream_bytes_sent", "connected_peers"])
        writer.writerows((node, ready_all.get(node), len(first[node]), traffic.get(node, {}).get("bytes"),
                          traffic.get(node, {}).get("peers")) for node in sorted(nodes))
    sent = sum(t["bytes"] for t in traffic.values())
    assert sum(len(n["seed_addrs"]) for n in network["nodes"]) == len(network["edges"])
    return {"mode": settings["mode"], "round": round_, "release_ms": origin, "seed": exp["geo_seed"], "nodes": len(nodes), "proofs": len(proofs),
            "proof_bytes": exp["aggregate_proof_bytes"], "edges": len(network["edges"]),
            "mean_connected_peers": sum(t["peers"] for t in traffic.values()) / len(nodes),
            "ready": len(ready), "distinct_deliveries": len(deliveries), "possible_deliveries": len(proofs) * (len(nodes) - 1),
            "ready_p50_ms": percentile(ready.values(), .50), "ready_p95_ms": percentile(ready.values(), .95),
            "ready_p99_ms": percentile(ready.values(), .99), "ready_last_ms": max(ready.values(), default=None),
            "proof_p95_ms": percentile(deliveries, .95),
            "held_k": held_k(honest, subnets, completion, release, producers),
            **({"faults": fault_summary(settings, faults or {}, honest)} if honest != nodes else {}),
            "ready_by_ms": {ms: sum(at <= ms for at in ready.values()) for ms in DEADLINES},
            "quic_stream_bytes": sent, "mean_sent_bytes": sent / len(nodes),
            "bytes_over_one_copy_per_delivery": sent / (len(proofs) * (len(nodes) - 1) * exp["aggregate_proof_bytes"]),
            "pending_fetches": sum(t["pending_fetches"] for t in traffic.values()),
            "chunks_signed": sum(t.get("chunks_signed", 0) for t in traffic.values()),
            "chunks_unsigned": sum(t.get("chunks_unsigned", 0) for t in traffic.values()),
            "waggle_pull": dict(waggle_pull) or None, "woof_push": woof_push,
            **({"woof_wire": woof_wire} if woof_wire is not None else {}), "directory": str(path)}


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    layout = parser.add_mutually_exclusive_group()
    layout.add_argument("--nodes", type=int)
    layout.add_argument("--network-config", type=Path, help="Existing mixed-network TOML with a node map relative to it")
    layout.add_argument("--pq2-network", action="store_true",
                        help="pq-devnet-2's 182 Lighthouse hosts as a full mesh, with producers drawn per "
                             "round in proportion to validators")
    parser.add_argument("--pq2-hosts", type=int, choices=(182, 3712), default=182,
                        help="--pq2-network: the devnet's 182 hosts as a full mesh, or its classes scaled "
                             "x20.4 to 3,712 hosts on a random peer graph")
    parser.add_argument("--pq2-peers", type=int, default=200,
                        help="--pq2-hosts 3712: peers per host, half dialled and half accepted")
    parser.add_argument("--subnets", type=int, default=16)
    parser.add_argument("--copies", type=int, nargs="+", default=[1, 2])
    parser.add_argument("--seeds", type=int, nargs="+", default=[42, 43])
    parser.add_argument("--modes", choices=MODES, nargs="+", default=MODES)
    parser.add_argument("--gossip-mesh", nargs=3, type=int, metavar=("LOW", "TARGET", "HIGH"),
                        help="Override runtime GossipSub mesh degrees without changing seed connections")
    parser.add_argument("--gossip-heartbeat-ms", type=int,
                        help="Override the GossipSub heartbeat interval")
    parser.add_argument("--dials", type=int, default=12)
    parser.add_argument("--proof-bytes", type=int, default=200_000)
    parser.add_argument("--chunks", type=int, default=16)
    parser.add_argument("--release-ms", type=int, default=5000)
    parser.add_argument("--stagger-ms", type=int, default=0)
    parser.add_argument("--waggle-fanout", type=int,
                        help="WOOF: peers each piece is pushed to (the binary's default, 2, when omitted)")
    parser.add_argument("--waggle-ordered-pushes", action="store_true",
                        help="WOOF: per committee, relays push on only pieces of the earliest unfinished proof")
    parser.add_argument("--waggle-oldest-first", action="store_true",
                        help="WOOF: per committee, request pieces only for the earliest unfinished proof")
    parser.add_argument("--waggle-request-delay-ms", type=int,
                        help="WOOF: how long a host waits after hearing of a proof before requesting pieces (binary default 100)")
    parser.add_argument("--waggle-push-window-ms", type=int,
                        help="WOOF: how long a relay pushes after its first piece of a proof (binary default 250)")
    parser.add_argument("--aggregator-delay-ms", type=int, default=0,
                        help="Staggered aggregators (pq spec): position p in a subnet's roster releases p * this later")
    parser.add_argument("--waggle-object-id-bytes", type=int, default=0,
                        help="WOOF: pad object ids to this length (Lighthouse's AggregateId: 48)")
    parser.add_argument("--waggle-header-bytes", type=int, default=0,
                        help="WOOF: header bytes a chunk carries to a peer that may lack it (at least 2400)")
    parser.add_argument("--waggle-send-queue", type=int, default=0,
                        help="WOOF: messages queued per peer stream (Waggle's default, 100, when 0)")
    parser.add_argument("--waggle-skip-complete-peers", action="store_true",
                        help="WOOF: omit an announcement to a peer known to hold every chunk (EIP-8529)")
    parser.add_argument("--waggle-skip-covering-peers", action="store_true",
                        help="WOOF: omit an announcement to a peer known to hold every chunk we hold "
                             "(the stricter rule of the reverted EIP-8529 draft, bb18399)")
    parser.add_argument("--waggle-push-skips-received", action="store_true",
                        help="WOOF: never push a chunk to a peer that sent it to us (as Lighthouse)")
    parser.add_argument("--waggle-announce-mode", choices=("all", "stale"), default="all",
                        help="WOOF: each 50 ms round, announce to every peer told an older have (all), "
                             "or to at most --waggle-announce-peers peers told an older have, in turn from a "
                             "random first peer per proof (stale)")
    parser.add_argument("--waggle-announce-peers", type=int, default=0,
                        help="WOOF: peers per announcement round in the stale mode")
    parser.add_argument("--waggle-announce-all-classes", nargs="+", choices=sorted(PQ2_CLASSES),
                        help="--pq2-network, stale mode: hosts of these classes announce to every peer")
    parser.add_argument("--waggle-max-outstanding", type=int, default=0,
                        help="WOOF: cap on a host's outstanding chunk requests in total (0: none)")
    parser.add_argument("--waggle-max-outstanding-per-peer", type=int, default=0,
                        help="WOOF: cap on a host's outstanding chunk requests to one peer across proofs (0: none)")
    parser.add_argument("--waggle-request-cap-classes", nargs="+", choices=sorted(PQ2_CLASSES),
                        help="--pq2-network: the request caps apply to hosts of these classes only")
    parser.add_argument("--waggle-max-requests-per-peer", type=int, default=1,
                        help="WOOF: chunks of a proof requested from one peer at a time "
                             "(EIP-8529 MAX_REQUESTS_PER_PEER, default 1)")
    parser.add_argument("--waggle-max-requests-per-peer-classes", nargs="+", choices=sorted(PQ2_CLASSES),
                        help="--pq2-network: --waggle-max-requests-per-peer applies to hosts of these classes "
                             "only; the others request one chunk per peer per proof")
    parser.add_argument("--waggle-aggregator-requests-per-peer", type=int, default=0,
                        help="WOOF: chunks of a proof an aggregator requests from one peer at a time, for the "
                             "proofs of a slot in which it aggregates, until its own release (0: no such rule)")
    parser.add_argument("--woof-proof-timeline", action="store_true",
                        help="WOOF: log per host and proof when it first heard of the proof and first "
                             "requested a chunk (proof_timeline)")
    parser.add_argument("--waggle-ec-data-chunks", type=int, default=0,
                        help="WOOF: erasure code each proof into --chunks Reed-Solomon chunks, any this many "
                             "of which rebuild it (0: no coding)")
    parser.add_argument("--waggle-outstanding-series", action="store_true",
                        help="WOOF: log each host's outstanding requests per 100 ms (woof_series)")
    parser.add_argument("--waggle-announce-interval-ms", type=int, default=0,
                        help="WOOF: ms between announcement rounds, also a relay's wait from its first new chunk "
                             "to its first round (default 0: 50 ms)")
    parser.add_argument("--quic-idle-timeout-ms", type=int, default=0,
                        help="QUIC idle timeout (libp2p-quic's default, 10 s, when 0)")
    parser.add_argument("--woof-wire-stats", action="store_true",
                        help="WOOF: log messages and bytes by type per round, and a 100 ms byte series")
    parser.add_argument("--pcap-classes", nargs="+", choices=sorted(PQ2_CLASSES),
                        help="--pq2-network: capture IP and UDP headers on the hosts of these classes")
    parser.add_argument("--pcap-hosts", type=int, default=0,
                        help="--pcap-classes: capture on this many of those hosts, drawn by seed (all when 0)")
    parser.add_argument("--withholders", type=float, nargs="?", const=1.0, default=0.0, metavar="PERCENT",
                        help="Waggle arms: this share of the hosts (1%% when no value is given) advertise proofs "
                             "but never send them; producers are never chosen")
    parser.add_argument("--crashes", type=float, nargs="?", const=1.0, default=0.0, metavar="PERCENT",
                        help="This share of the hosts (1%% when no value is given) crash silently at "
                             "--crash-offset-ms and stay gone; producers are never chosen")
    parser.add_argument("--crash-offset-ms", type=int, default=1000,
                        help="When the crashing hosts stop, counted from the last round's first release")
    parser.add_argument("--commitment-lead-ms", type=int, default=500,
                        help="Start of the traffic count before the release; no arm sends a commitment ahead")
    parser.add_argument("--rounds", type=int, default=1,
                        help="Proof rounds a slot apart; every round has new proofs from the same producers")
    parser.add_argument("--slot-ms", type=int, default=12000)
    parser.add_argument("--idontwant-bytes", type=int, default=1000)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--parallelism", type=int, default=8)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--base-image", default="kamilsa/shadow-arm:latest")
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--native-binary", type=Path, help="Run installed Shadow with this leansim binary instead of Docker")
    return parser


def latest_offset(args):
    """Latest release within a round: the last aggregator's delay plus the random jitter."""
    return (max(args.copies) - 1) * args.aggregator_delay_ms + args.stagger_ms


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.nodes = 512 if args.nodes is None else args.nodes
    if (not args.network_config and not args.pq2_network
            and not (1 <= args.subnets <= args.nodes and args.nodes % args.subnets == 0
                     and 0 <= args.dials < args.nodes and max(args.copies) <= args.nodes // args.subnets)):
        parser.error("invalid synthetic network parameters")
    if args.pcap_classes and not args.pq2_network:
        parser.error("--pcap-classes needs --pq2-network")
    if args.pq2_hosts != 182 and not (args.pq2_network and 2 <= args.pq2_peers < args.pq2_hosts
                                      and args.pq2_peers % 2 == 0):
        parser.error("--pq2-hosts 3712 needs --pq2-network and an even --pq2-peers below the host count")
    if args.pcap_hosts < 0 or (args.gossip_heartbeat_ms is not None and args.gossip_heartbeat_ms < 1):
        parser.error("invalid --pcap-hosts or --gossip-heartbeat-ms")
    if not (0 <= args.waggle_object_id_bytes <= 256 and args.waggle_send_queue >= 0
            and (args.waggle_header_bytes == 0 or args.waggle_header_bytes >= 2400)):
        parser.error("invalid WOOF wire options")
    if (args.waggle_announce_mode == "all") != (args.waggle_announce_peers == 0) or not (
            0 <= args.quic_idle_timeout_ms < 2**32):
        parser.error("--waggle-announce-peers goes with --waggle-announce-mode stale")
    if args.waggle_announce_all_classes and not (args.pq2_network and args.waggle_announce_mode == "stale"):
        parser.error("--waggle-announce-all-classes needs --pq2-network and --waggle-announce-mode stale")
    if args.waggle_max_outstanding < 0 or args.waggle_max_outstanding_per_peer < 0:
        parser.error("--waggle-max-outstanding and --waggle-max-outstanding-per-peer must not be negative")
    if args.waggle_request_cap_classes and not (
            args.pq2_network and (args.waggle_max_outstanding or args.waggle_max_outstanding_per_peer)):
        parser.error("--waggle-request-cap-classes needs --pq2-network and a request cap")
    if args.waggle_max_requests_per_peer < 1:
        parser.error("--waggle-max-requests-per-peer must be at least 1")
    if args.waggle_max_requests_per_peer_classes and not (args.pq2_network and args.waggle_max_requests_per_peer > 1):
        parser.error("--waggle-max-requests-per-peer-classes needs --pq2-network and --waggle-max-requests-per-peer above 1")
    if args.waggle_aggregator_requests_per_peer < 0:
        parser.error("--waggle-aggregator-requests-per-peer must not be negative")
    if args.waggle_ec_data_chunks and not (0 < args.waggle_ec_data_chunks < args.chunks
                                           and set(args.modes) == {"waggle"}):
        parser.error("--waggle-ec-data-chunks needs --modes waggle and fewer data chunks than --chunks")
    if args.waggle_outstanding_series and not args.woof_wire_stats:
        parser.error("--waggle-outstanding-series needs --woof-wire-stats")
    if args.waggle_announce_interval_ms < 0:
        parser.error("--waggle-announce-interval-ms must not be negative")
    if not (1 <= min(args.copies) and 1 <= args.chunks <= 256 and args.chunks & (args.chunks - 1) == 0
            and 1 <= args.proof_bytes <= 2 * 1024 * 1024 - 1024 and 0 <= args.stagger_ms
            and 0 <= args.aggregator_delay_ms
            and (args.waggle_fanout is None or 1 <= args.waggle_fanout <= 255)
            and (args.waggle_push_window_ms is None or 0 <= args.waggle_push_window_ms)
            and (args.waggle_request_delay_ms is None or 0 <= args.waggle_request_delay_ms)
            and 1 <= args.rounds and (args.rounds == 1 or args.slot_ms > latest_offset(args) + args.commitment_lead_ms)
            and 0 <= args.commitment_lead_ms < args.release_ms
            and args.release_ms + (args.rounds - 1) * args.slot_ms < args.seconds * 1000 - latest_offset(args)):
        parser.error("invalid proof or timing parameters")
    if not (0 <= args.withholders <= 50 and 0 <= args.crashes <= 50
            and (not args.crashes or 0 < crash_ms(args) < args.seconds * 1000)):
        parser.error("invalid fault parameters")
    if args.withholders and set(args.modes) - set(WAGGLE_MODES):
        parser.error("--withholders needs --modes from " + " ".join(WAGGLE_MODES))
    if args.native_binary:
        args.native_binary = args.native_binary.resolve()
        if args.build or not args.native_binary.is_file():
            parser.error("--native-binary requires an existing executable and cannot be combined with --build")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    if args.build:
        subprocess.run(["docker", "build", "--platform", "linux/arm64", "-f", "docker/Dockerfile",
                        "--build-arg", f"SHADOW_IMAGE={args.base_image}", "-t", args.image, "."], cwd=ROOT, check=True)
    records = []
    for copies in args.copies:
        for seed in args.seeds:
            case = make_case(args, seed, copies)
            for mode in args.modes:
                path = output / f"copies{copies}-seed{seed}-{mode}"
                print(f"Running {path.name}", flush=True)
                generate(path, mode, case, args)
                run_shadow(path, args.image, args.parallelism, args.native_binary)
                summary = summarize(path)
                json_write(path / "summary.json", summary)
                records.append(summary)
                json_write(output / "comparison.json", records)
                print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
