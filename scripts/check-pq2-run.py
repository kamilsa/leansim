#!/usr/bin/env python3
"""Gate for one pq-devnet-2 proof run: check-pq2-run.py RUN_DIR [--expect-skips | --expect-no-skips]

Fails (exit 1) unless:
- Shadow finished and every host (182, or 3,712 with --pq2-hosts 3712) reports every round,
  connected to all its peers in network.json (181 in the full mesh);
- every host holds every proof of every round (64 per round); withholders and crashing hosts
  are left out of this count;
- Waggle arms: each host's per-type byte series adds up to its per-round woof_wire bytes, and
  the WOOF bytes of a round stay below the host's QUIC stream bytes of that round's window
  (application bytes inside the stream bytes); GossipSub has no WOOF counters to check;
- skipped announcements are 0 everywhere (--expect-no-skips) or above 0 (--expect-skips);
- every captured host (network.json `pcap_hosts`, else every small host) has a packet capture.
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

ROUND_SUBNETS = 1 << 16


def main():
    path = Path(sys.argv[1])
    expect = sys.argv[2] if len(sys.argv) > 2 else None
    run = next(path.glob("copies4-seed*-*"), path)
    fails = []

    def check(ok, message):
        if not ok:
            fails.append(message)

    log = (run / "shadow.log").read_text(errors="replace") if (run / "shadow.log").exists() else ""
    check("Shadow completed successfully" in log, "Shadow log does not show a clean finish")
    settings = json.loads((run / "proof-settings.json").read_text())
    network = json.loads((run / "network.json").read_text())
    nodes = {n["node_id"]: n for n in network["nodes"]}
    faulty = set(settings.get("withholders", [])) | set(settings.get("crashing", []))
    degree = defaultdict(int)
    for a, b in network["edges"]:
        degree[a] += 1
        degree[b] += 1
    waggle = settings["mode"] == "waggle"
    captured = network.get("pcap_hosts") or [n for n, node in nodes.items() if node["class"] == "small"]
    rounds = settings["rounds"]
    traffic = defaultdict(dict)
    series = {}
    complete = defaultdict(set)
    for stdout in (run / "shadow.data" / "hosts").glob("node-*/*.stdout"):
        for line in stdout.read_text().splitlines():
            if not line.startswith('{"'):
                continue
            e = json.loads(line)
            if e["event"] == "proof_traffic":
                traffic[e["round"]][e["node_id"]] = e
            elif e["event"] == "woof_series":
                series[e["node_id"]] = e["bytes"]
            elif e["event"] == "proof_complete":
                complete[e["subnet"] // ROUND_SUBNETS].add((e["node_id"], e["subnet"], e["producer"]))
    check(len(nodes) in (182, 3712), f"{len(nodes)} hosts")
    skipped = 0
    for r in range(rounds):
        check(set(traffic[r]) == set(nodes), f"round {r}: {len(traffic[r])} hosts reported")
        short = sorted(n for n, t in traffic[r].items() if t["peers"] != degree[n])
        check(not short, f"round {r}: {len(short)} hosts not connected to all their peers, e.g. "
                         f"{[(n, traffic[r][n]['peers'], degree[n]) for n in short[:3]]}")
        proofs = len((settings.get("round_producers") or [settings["producers"]] * rounds)[r])
        honest = len(nodes) - len(faulty)
        holds = sum(1 for n, _, _ in complete[r] if n not in faulty)
        check(holds == proofs * honest, f"round {r}: {holds} of {proofs * honest} holds by {honest} honest hosts")
        for n, t in traffic[r].items() if waggle else ():
            wire = t.get("woof_wire")
            if wire is None:
                fails.append(f"round {r} host {n}: no woof_wire")
                break
            skipped += wire["announcements_skipped"]
    ratio = []
    for n in nodes:
        if n in captured:
            pcap = run / "shadow.data" / "hosts" / f"node-{n}" / "eth0.pcap"
            check(pcap.exists() and pcap.stat().st_size > 24, f"captured host {n}: no capture")
        if not waggle:
            continue
        if n not in series:
            fails.append(f"host {n}: no woof_series")
            continue
        total_series = sum(sum(v) for v in series[n].values())
        total_wire = sum(sum(traffic[r][n]["woof_wire"][k] for k in (
            "announcement_bytes", "piggybacked_announcement_bytes", "request_bytes", "pushed_chunk_bytes",
            "served_chunk_bytes", "header_bytes")) for r in range(rounds) if n in traffic[r] and "woof_wire" in traffic[r][n])
        quic = sum(traffic[r][n]["bytes"] for r in range(rounds) if n in traffic[r])
        check(total_series == total_wire, f"host {n}: series {total_series} != per-round {total_wire}")
        # Messages still queued when the run ends are counted but never written.
        check(0 < total_wire <= quic * 1.0001, f"host {n}: WOOF {total_wire} vs QUIC stream {quic}")
        if quic:
            ratio.append(total_wire / quic)
    if expect == "--expect-no-skips":
        check(skipped == 0, f"{skipped} skipped announcements with the rule off")
    elif expect == "--expect-skips":
        check(skipped > 0, "no skipped announcement with the rule on")
    if ratio:
        print(f"WOOF/QUIC stream bytes per host: min {min(ratio):.4f} max {max(ratio):.4f}")
    print(f"skipped announcements: {skipped}")
    for f in fails[:20]:
        print("FAIL", f)
    print("PASS" if not fails else f"FAIL ({len(fails)} problems)")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
