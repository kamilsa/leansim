#!/usr/bin/env python3
"""Per-class WOOF traffic and hold times of pq-devnet-2 proof runs (--pq2-network).

  collect-pq2-announce.py OUT RUN_DIR [RUN_DIR ...]

Each RUN_DIR is one case of subnet-proof-campaign.py run with --pq2-network and
--woof-wire-stats (Waggle arms), or a GossipSub case, which has no WOOF counters: its
per-type bytes, announcements and application series are absent and only QUIC stream bytes,
IP bytes and hold times are reported. Per run, round (slot) and class it reports:

- uplink bytes per host by message type, as encoded on the Waggle stream (`woof_wire`):
  announcements (alone and carried on a chunk message), requests, pushed chunks, served
  chunks and headers; next to it the host's QUIC stream bytes of the round's window;
- announcements sent and skipped per host;
- P95 over the class's hosts of the time to hold 1 and all 4 proofs of every committee,
  from the round's first release (hosts that never got there count as late);
- for hosts with a packet capture (--pcap-classes small): IP bytes sent per 100 ms, the
  share of 100 ms buckets at 90 % or more of the host's uplink, and per-type application
  bytes per 100 ms (`woof_series`).

Writes OUT/pq2-announce.json, OUT/classes.csv, OUT/small-uplink.csv and, with matplotlib,
OUT/small-uplink.png. Stdlib only otherwise.
"""
import csv
import json
import math
import socket
import struct
import sys
from collections import defaultdict
from pathlib import Path

ROUND_SUBNETS = 1 << 16
CLASSES = ("supernode", "large", "small")
KINDS = ("announcement", "request", "push", "serve", "header")
BUCKET_MS = 100
# Shadow starts each process at 1 s of simulated time. Its packet captures count time from
# the start of the simulation (older builds: from its epoch, 2000-01-01).
SHADOW_EPOCH_S = 946684800
PROCESS_START_S = 1
SLOT_MS = 12000
RELEASE_IN_SLOT_MS = 7200


def percentile_pop(values, population, pct):
    """Nearest rank over the whole population, missing hosts counted as infinitely late."""
    rank = math.ceil(population * pct)
    values = sorted(values)
    return values[rank - 1] if rank <= len(values) else None


def packets(path):
    """(seconds, IP packet) for every IPv4 packet of a pcap (as pq-eth-shadow's pcap_stats.py)."""
    with open(path, "rb") as file:
        header = file.read(24)
        magic = struct.unpack("<I", header[:4])[0]
        endian, frac = {0xA1B2C3D4: ("<", 1e-6), 0xA1B23C4D: ("<", 1e-9),
                        0xD4C3B2A1: (">", 1e-6), 0x4D3CB2A1: (">", 1e-9)}[magic]
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        record = struct.Struct(endian + "IIII")
        while len(head := file.read(16)) == 16:
            seconds, fraction, captured, _ = record.unpack(head)
            data = file.read(captured)
            if linktype == 1:
                if data[12:14] != b"\x08\x00":
                    continue
                data = data[14:]
            elif linktype == 113:
                data = data[16:]
            if len(data) >= 20 and data[0] >> 4 == 4:
                yield seconds + fraction * frac, data


def ip_per_bucket(pcap, ip):
    """IP bytes the host sent and received per 100 ms bucket of process time."""
    own = socket.inet_aton(ip)
    sent, received = defaultdict(int), defaultdict(int)
    for time, data in packets(pcap):
        if time > SHADOW_EPOCH_S:
            time -= SHADOW_EPOCH_S
        bucket = int((time - PROCESS_START_S) * 1000 // BUCKET_MS)
        if data[12:16] == own:
            sent[bucket] += struct.unpack("!H", data[2:4])[0]
        elif data[16:20] == own:
            received[bucket] += struct.unpack("!H", data[2:4])[0]
    return sent, received


def sent_per_bucket(pcap, ip):
    """IP bytes the host sent per 100 ms bucket of process time."""
    return ip_per_bucket(pcap, ip)[0]


def label(settings, nodes=None):
    if settings["mode"] == "gossipsub":
        return "GossipSub", "gossipsub"
    if withholders := settings.get("withholders"):
        arm, rule = label({**settings, "withholders": []}, nodes)
        return arm, f"{rule}+wh{len(withholders)}"
    if k := settings.get("waggle_ec_data_chunks", 0):
        arm, rule = label({**settings, "waggle_ec_data_chunks": 0}, nodes)
        return arm, f"{rule}+ec{k}of{settings['chunks']}"
    if k := settings.get("waggle_aggregator_requests_per_peer", 0):
        arm, rule = label({**settings, "waggle_aggregator_requests_per_peer": 0}, nodes)
        return arm, f"{rule}+agg{k}"
    if settings.get("waggle_max_requests_per_peer", 1) not in (0, 1):
        arm, rule = label({**settings, "waggle_max_requests_per_peer": 1,
                           "waggle_max_requests_per_peer_hosts": []}, nodes)
        k = settings["waggle_max_requests_per_peer"]
        if listed := settings.get("waggle_max_requests_per_peer_hosts"):
            classes = sorted({nodes[h]["class"] for h in listed}) if nodes else ["listed"]
            return arm, f"{rule}+rpp{k}:{','.join(classes)}"
        return arm, f"{rule}+rpp{k}"
    if settings.get("waggle_oldest_first"):
        arm, rule = label({**settings, "waggle_oldest_first": False}, nodes)
        return arm, f"{rule}+oldest"
    total, per_peer = settings.get("waggle_max_outstanding", 0), settings.get("waggle_max_outstanding_per_peer", 0)
    if total or per_peer:
        arm, rule = label({**settings, "waggle_max_outstanding": 0, "waggle_max_outstanding_per_peer": 0}, nodes)
        listed = settings.get("waggle_request_cap_hosts")
        who = ("/".join(sorted({nodes[n]["class"] for n in listed})) if nodes else "listed") if listed else "all"
        return arm, f"{rule}+cap:{total or '-'}/{per_peer or '-'}:{who}"
    arm = "WOOF" if settings.get("waggle_push_window_ms", 250) > 0 else "A&P"
    if listed := settings.get("waggle_announce_all_hosts"):
        arm, rule = label({**settings, "waggle_announce_all_hosts": []})
        classes = sorted({nodes[n]["class"] for n in listed}) if nodes else ["listed"]
        return arm, f"{rule}+all:{'/'.join(classes)}"
    interval = settings.get("waggle_announce_interval_ms", 0)
    if interval:
        arm, rule = label({**settings, "waggle_announce_interval_ms": 0})
        return arm, f"{rule}@{interval}ms"
    omit = [name for key, name in (("waggle_skip_complete_peers", "skip"), ("waggle_skip_covering_peers", "cover"))
            if settings.get(key)]
    if settings.get("waggle_announce_mode", "all") != "all":
        base = f'{settings["waggle_announce_mode"]}-{settings["waggle_announce_peers"]}'
        return arm, "+".join([base, *omit])
    return arm, "+".join(omit) or "no-skip"


def hop_shares(nodes, edges, round_producers):
    """Per class: the share of (host, proof) pairs at each hop distance from the proof's
    producer in the peer graph, over every round's proofs (a producer counts as distance 0)."""
    adjacent = defaultdict(list)
    for a, b in edges:
        adjacent[a].append(b)
        adjacent[b].append(a)
    distance = {}
    counts = {cls: defaultdict(int) for cls in CLASSES}
    for producers in round_producers:
        for p in producers:
            source = p["producer"]
            if source not in distance:
                seen = {source: 0}
                queue = [source]
                for u in queue:
                    for v in adjacent[u]:
                        if v not in seen:
                            seen[v] = seen[u] + 1
                            queue.append(v)
                distance[source] = seen
            for n, d in distance[source].items():
                counts[nodes[n]["class"]][d] += 1
    return {cls: {str(d): c / sum(by.values()) for d, c in sorted(by.items())} for cls, by in counts.items()}


def read_run(path):
    settings = json.loads((path / "proof-settings.json").read_text())
    network = json.loads((path / "network.json").read_text())
    nodes = {n["node_id"]: n for n in network["nodes"]}
    rounds = settings["rounds"]
    traffic = [dict() for _ in range(rounds)]
    series, outstanding = {}, {}
    release = [dict() for _ in range(rounds)]
    # (host, subnet) -> producer -> first completion. GossipSub completes a proof again when a
    # copy arrives after its duplicate cache time (libp2p: 60 s); those are counted, not held.
    completion = [defaultdict(lambda: defaultdict(dict)) for _ in range(rounds)]
    late_copies = [0] * rounds
    for stdout in (path / "shadow.data" / "hosts").glob("node-*/*.stdout"):
        for line in stdout.read_text().splitlines():
            if not line.startswith('{"'):
                continue
            event = json.loads(line)
            kind, node = event["event"], event["node_id"]
            if kind == "proof_traffic":
                traffic[event["round"]][node] = event
            elif kind == "woof_series":
                series[node] = event["bytes"]
                if "outstanding" in event:
                    outstanding[node] = event["outstanding"]
            elif kind in ("proof_release", "proof_complete"):
                round_, subnet = divmod(event["subnet"], ROUND_SUBNETS)
                if kind == "proof_release":
                    release[round_][subnet, event["producer"]] = event["ms"]
                else:
                    held = completion[round_][node][subnet]
                    if event["producer"] in held:
                        late_copies[round_] += 1
                    held[event["producer"]] = min(held.get(event["producer"], event["ms"]), event["ms"])
    assert all(len(t) == len(nodes) for t in traffic), f"missing traffic in {path}"
    waggle = settings["mode"] == "waggle"
    assert len(series) == (len(nodes) if waggle else 0), f"woof_series in {path}"
    arm, rule = label(settings, nodes)
    seed = network["experiment"]["geo_seed"]
    # Withholders are the fault, not the measured: class statistics cover the honest hosts.
    faulty = set(settings.get("withholders", [])) | set(settings.get("crashing", []))
    out = {"run": path.name, "arm": arm, "rule": rule, "seed": seed, "rounds": [],
           "announce_peers": settings.get("waggle_announce_peers", 0),
           "announce_interval_ms": settings.get("waggle_announce_interval_ms", 0) or 50,
           "hosts": len(nodes), "peers": len(network["edges"]) * 2 // len(nodes),
           "withholders": len(settings.get("withholders", [])), "crashing": len(settings.get("crashing", [])),
           "hops": hop_shares(nodes, network["edges"], settings["round_producers"])}
    copies = len(settings["round_producers"][0]) // network["experiment"]["subnet_count"]
    subnets = range(network["experiment"]["subnet_count"])
    pcaps, pcaps_in = {}, {}
    for node in nodes.values():
        pcap = path / "shadow.data" / "hosts" / f"node-{node['node_id']}" / "eth0.pcap"
        if pcap.exists():
            pcaps[node["node_id"]], pcaps_in[node["node_id"]] = ip_per_bucket(pcap, node["ip"])
    for r in range(rounds):
        producers = settings["round_producers"][r]
        assert set(release[r]) == {(p["subnet"], p["producer"]) for p in producers}, f"round {r} releases"
        origin = min(release[r].values())
        end = origin + SLOT_MS
        row = {"round": r, "first_release_ms": origin, "classes": {}, "late_copies": late_copies[r]}
        for cls in CLASSES:
            hosts = [n for n, node in nodes.items() if node["class"] == cls and n not in faulty]
            wire = defaultdict(int)
            for n in hosts if waggle else ():
                for key, value in traffic[r][n]["woof_wire"].items():
                    wire[key] += value
            per = len(hosts)
            bytes_by_kind = {
                "announcement": (wire["announcement_bytes"] + wire["piggybacked_announcement_bytes"]) / per,
                "request": wire["request_bytes"] / per,
                "push": wire["pushed_chunk_bytes"] / per,
                "serve": wire["served_chunk_bytes"] / per,
                "header": wire["header_bytes"] / per,
            } if waggle else {}
            held, done_ms = {}, {}
            for n in hosts:
                times = {s: sorted(completion[r][n][s].values()) for s in subnets}
                if all(len(times[s]) >= copies for s in subnets):
                    done_ms[n] = max(times[s][copies - 1] for s in subnets)
            for k in (1, copies):
                at = []
                for n in hosts:
                    times = {s: sorted(completion[r][n][s].values()) for s in subnets}
                    if all(len(times[s]) >= k for s in subnets):
                        at.append(max(times[s][k - 1] for s in subnets) - origin)
                held[k] = {"p95_ms": percentile_pop(at, per, .95), "p50_ms": percentile_pop(at, per, .50),
                           "reached": len(at), "hosts": per}
            entry = {
                "hosts": per,
                "bytes_per_host": bytes_by_kind,
                "woof_bytes_per_host": sum(bytes_by_kind.values()) if waggle else None,
                "quic_stream_bytes_per_host": sum(traffic[r][n]["bytes"] for n in hosts) / per,
                "announcements_per_host": wire["announcements"] / per if waggle else None,
                "piggybacked_announcements_per_host": wire["piggybacked_announcements"] / per if waggle else None,
                "announcements_skipped_per_host": wire["announcements_skipped"] / per if waggle else None,
                "requests_per_host": wire["requests"] / per if waggle else None,
                "request_timeouts_per_host": (sum(traffic[r][n].get("woof_push", {}).get("request_timeouts", 0)
                                                  for n in hosts) / per if waggle else None),
                "peers_min": min(traffic[r][n]["peers"] for n in hosts),
                "held": held,
                "outstanding": outstanding_stats(outstanding, hosts, origin, end, done_ms),
            }
            captured = [n for n in hosts if n in pcaps]
            if captured:
                up_bytes = nodes[captured[0]]["uplink_mbps"] * 1e6 / 8 * BUCKET_MS / 1000
                first, last = origin // BUCKET_MS, end // BUCKET_MS
                per_bucket = [[pcaps[n].get(b, 0) for b in range(first, last)] for n in captured]
                flat = [v for host in per_bucket for v in host]
                down_bytes = nodes[captured[0]]["downlink_mbps"] * 1e6 / 8 * BUCKET_MS / 1000
                flat_in = [pcaps_in[n].get(b, 0) for n in captured for b in range(first, last)]
                entry["pcap"] = {
                    "ip_bytes_received_per_host": sum(flat_in) / len(captured),
                    "buckets_at_90pct_downlink_share": sum(v >= 0.9 * down_bytes for v in flat_in) / len(flat_in),
                    "hosts": len(captured),
                    "window_ms": [origin, end],
                    "ip_bytes_sent_per_host": sum(flat) / len(captured),
                    "buckets_at_90pct_uplink_share": sum(v >= 0.9 * up_bytes for v in flat) / len(flat),
                    "mean_ip_bytes_per_100ms": [sum(col) / len(captured) for col in zip(*per_bucket)],
                    "app_bytes_per_100ms": {
                        kind: [sum((series[n][kind][b] if b < len(series[n][kind]) else 0) for n in captured)
                               / len(captured) for b in range(first, last)] for kind in KINDS} if waggle else {},
                }
            row["classes"][cls] = entry
        out["rounds"].append(row)
    return out


def outstanding_stats(outstanding, hosts, origin, end, done_ms):
    """Outstanding requests per 100 ms bucket (the most seen at a drive tick), pooled over the
    class's hosts, from the bucket of the round's first release until the host held every proof
    (or the slot's end): mean, p95 and the per-host peak, in total and to one peer."""
    hosts = [n for n in hosts if n in outstanding]
    if not hosts:
        return None
    out = {}
    for kind in ("total", "max_peer"):
        pooled, peaks = [], []
        for n in hosts:
            values = outstanding[n][kind]
            stop = min(done_ms.get(n, end), end) // BUCKET_MS
            window = [values[b] if b < len(values) else 0 for b in range(origin // BUCKET_MS, stop + 1)]
            pooled += window
            peaks.append(max(window))
        pooled.sort()
        peaks.sort()
        pick = lambda v, q: v[min(len(v) - 1, math.ceil(q * len(v)) - 1)]
        out[kind] = {"mean": sum(pooled) / len(pooled), "p95": pick(pooled, .95),
                     "peak_median": pick(peaks, .5), "peak_max": peaks[-1]}
    return out


def opt(value, digits=None):
    """`value` rounded, or "" when the arm has no such counter (GossipSub)."""
    return "" if value is None else round(value, digits)


def pooled(run, cls, getter):
    values = [getter(row["classes"][cls]) for row in run["rounds"]]
    values = [v for v in values if v is not None]
    return sum(values) / len(values) if values else None


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    runs = [read_run(Path(p).resolve()) for p in sys.argv[2:]]
    (out / "pq2-announce.json").write_text(json.dumps(runs, indent=1) + "\n")
    with (out / "classes.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["arm", "rule", "seed", "round", "class", "hosts", *[f"{k}_bytes_per_host" for k in KINDS],
                         "woof_bytes_per_host", "quic_stream_bytes_per_host", "announcements_per_host",
                         "announcements_skipped_per_host", "hold1_p95_ms", "hold4_p95_ms", "small_ip_bytes_sent",
                         "small_buckets_at_90pct"])
        for run in runs:
            for row in run["rounds"]:
                for cls, e in row["classes"].items():
                    writer.writerow([run["arm"], run["rule"], run["seed"], row["round"] + 1, cls, e["hosts"],
                                     *[opt(e["bytes_per_host"].get(k)) for k in KINDS], opt(e["woof_bytes_per_host"]),
                                     round(e["quic_stream_bytes_per_host"]), opt(e["announcements_per_host"], 1),
                                     opt(e["announcements_skipped_per_host"], 1), e["held"][1]["p95_ms"],
                                     e["held"][max(e["held"])]["p95_ms"],
                                     round(e["pcap"]["ip_bytes_sent_per_host"]) if "pcap" in e else "",
                                     round(e["pcap"]["buckets_at_90pct_uplink_share"], 3) if "pcap" in e else ""])
    with (out / "small-uplink.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["arm", "rule", "seed", "round", "ms_after_first_release", "ip_bytes_sent_mean",
                         *[f"{k}_app_bytes_mean" for k in KINDS]])
        for run in runs:
            for row in run["rounds"]:
                pcap = row["classes"]["small"].get("pcap")
                if not pcap:
                    continue
                for i, ip in enumerate(pcap["mean_ip_bytes_per_100ms"]):
                    writer.writerow([run["arm"], run["rule"], run["seed"], row["round"] + 1, i * BUCKET_MS, round(ip),
                                     *[opt(pcap["app_bytes_per_100ms"].get(k, [None] * (i + 1))[i]) for k in KINDS]])
    # Pooled over rounds, per run and class.
    for run in runs:
        for cls in CLASSES:
            print(run["arm"], run["rule"], run["seed"], cls,
                  "woof B/host/slot %s" % opt(pooled(run, cls, lambda e: e["woof_bytes_per_host"])),
                  "ann %s" % opt(pooled(run, cls, lambda e: e["bytes_per_host"].get("announcement"))),
                  "skipped/host %s" % opt(pooled(run, cls, lambda e: e["announcements_skipped_per_host"])),
                  "hold4 p95 %s" % pooled(run, cls, lambda e: e["held"][max(e["held"])]["p95_ms"]))
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    arms = sorted({(r["arm"]) for r in runs})
    fig, axes = plt.subplots(len(arms), 1, figsize=(10, 3.6 * len(arms)), squeeze=False)
    for ax, arm in zip(axes[:, 0], arms):
        for run in (r for r in runs if r["arm"] == arm):
            rows = [row["classes"]["small"]["pcap"]["mean_ip_bytes_per_100ms"] for row in run["rounds"]]
            mean = [sum(col) / len(col) for col in zip(*rows)]
            ax.plot([i * BUCKET_MS / 1000 for i in range(len(mean))], [v * 8 * 10 / 1e6 for v in mean],
                    label=f'{run["rule"]}, seed {run["seed"]}', linestyle="-" if run["rule"] == "skip" else "--")
        ax.axhline(15, color="grey", linewidth=0.8)
        ax.set_title(f"{arm}: small hosts' uplink (IP, mean over hosts and slots)")
        ax.set_xlabel("s after the slot's first release (7.2 s into the slot)")
        ax.set_ylabel("Mbit/s per 100 ms")
        ax.legend()
    fig.tight_layout()
    fig.savefig(out / "small-uplink.png", dpi=130)


if __name__ == "__main__":
    main()
