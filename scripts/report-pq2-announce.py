#!/usr/bin/env python3
"""One HTML page on announcement uplink in the pq-devnet-2 runs.

    report-pq2-announce.py REPORT_DIR [--code=TEXT] RUN_DIR...

--code names the leansim commits the runs were made with (default: this checkout's HEAD).

REPORT_DIR holds what collect-pq2-announce.py wrote for the same RUN_DIRs
(pq2-announce.json, small-uplink.csv); the page goes to REPORT_DIR/index.html.
Bytes are means per host per slot over slots 1-5: the run ends 9.8 s after slot 6's
first release, before every small host holds every slot-6 proof, so slot 6 counts only
as holds at the end of the run. The only timing reported is when hosts held all 64 proofs
of a slot. Slot-6 hold counts are cached in REPORT_DIR/slot6-holds.json, keyed by run
directory name, and read from there when a run directory is not on this machine.
"""
import csv
import glob
import html
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROUND_SUBNETS = 1 << 16
SLOTS = 5
SLOT_S = 12
SMALL_UPLINK_BYTES_PER_SLOT = 15e6 / 8 * SLOT_S
KINDS = (("announcement", "Announcements", "#e34948"), ("request", "Requests", "#f2a541"),
         ("push", "Pushed chunks", "#2a78d6"), ("serve", "Served chunks", "#7fb3ea"),
         ("header", "Headers (signature)", "#898781"))
CLASSES = ("small", "large", "supernode")
ORDER = ("no-skip", "skip", "stale-6", "stale-6+skip", "stale-6+cover")
NAMES = {"no-skip": "All peers", "skip": "All peers + EIP-8529", "stale-6+cover": "Stale-6 + stricter rule",
         "stale-6": "Stale-6", "stale-6+skip": "Stale-6 + EIP-8529"}
ARMS = {"WOOF": "WOOF (push 250 ms, request delay 100 ms)",
        "A&P": "Announce and pull (push 0 ms, request delay 0 ms)"}


# Validators per class on the pq-devnet-2 network: 126 supernodes with 500 and one with 416,
# 30 large hosts with 64, 25 small hosts with 8. Within a class every host has the same
# count (but the one supernode), so host percentiles are validator percentiles.
VALIDATORS = {"supernode": 63416, "large": 1920, "small": 200}


def run_name(run_dir):
    run = Path(run_dir)
    return run.parent.name if run.name.startswith("copies") else run.name


def slot6_holds(run_dir, cache):
    """(holds, expected) of slot-6 proofs at the end of the run."""
    run = Path(run_dir)
    if not run.exists():
        return tuple(cache[run_name(run_dir)])
    settings = json.loads((run / "proof-settings.json").read_text())
    hosts = len(json.loads((run / "network.json").read_text())["nodes"])
    held = set()
    for stdout in glob.glob(str(run / "shadow.data/hosts/*/*.stdout")):
        with open(stdout) as f:
            for line in f:
                if '"proof_complete"' in line:
                    e = json.loads(line)
                    if e["subnet"] // ROUND_SUBNETS == 5:
                        held.add((e["node_id"], e["subnet"], e["producer"]))
    return len(held), len(settings["round_producers"][5]) * hosts


def mean(rows, f):
    return sum(f(r) for r in rows) / len(rows)


def main():
    out = Path(sys.argv[1])
    runs = json.loads((out / "pq2-announce.json").read_text())
    run_dirs = [a for a in sys.argv[2:] if not a.startswith("--code=")]
    code = next((a.split("=", 1)[1] for a in sys.argv[2:] if a.startswith("--code=")), None)
    assert len(run_dirs) == len(runs), "give the run directories collect-pq2-announce.py read, in order"
    commit = code or subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=Path(__file__).parent,
                            capture_output=True, text=True).stdout.strip()
    rows = {}
    cache_path = out / "slot6-holds.json"
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    for run, run_dir in zip(runs, run_dirs):
        key = (run["arm"], run["rule"])
        assert run["rule"] in ORDER, f"no announce rule {run['rule']} in this report"
        assert key not in rows, f"two runs for {key}"
        slots = run["rounds"][:SLOTS]
        stat = {}
        for c in CLASSES:
            per = [s["classes"][c] for s in slots]
            stat[c] = {
                "kinds": {k: mean(per, lambda e: e["bytes_per_host"][k]) / 1e6 for k, _, _ in KINDS},
                "woof": mean(per, lambda e: e["woof_bytes_per_host"]) / 1e6,
                "announcements": mean(per, lambda e: e["announcements_per_host"]),
                "skipped": mean(per, lambda e: e["announcements_skipped_per_host"]),
            }
        small = [s["classes"]["small"]["pcap"] for s in slots]
        stat["small"]["ip"] = mean(small, lambda p: p["ip_bytes_sent_per_host"]) / 1e6
        stat["small"]["saturated"] = mean(small, lambda p: p["buckets_at_90pct_uplink_share"])
        stat["slot6"] = slot6_holds(run_dir, cache)
        cache[run_name(run_dir)] = stat["slot6"]
        stat["held"] = {c: [s["classes"][c]["held"]["4"] for s in slots] for c in CLASSES}
        last = run["rounds"][5]["classes"]
        # Supernodes differ in validators (500 and 416); none missed slot 6 in these runs.
        assert last["supernode"]["held"]["4"]["reached"] == last["supernode"]["held"]["4"]["hosts"], key
        stat["slot6_validators"] = sum(
            VALIDATORS[c] - (last[c]["held"]["4"]["hosts"] - last[c]["held"]["4"]["reached"])
            * (VALIDATORS[c] // last[c]["held"]["4"]["hosts"]) for c in CLASSES)
        stat["run"] = run_dir
        rows[key] = stat
    series = defaultdict(lambda: defaultdict(list))
    with open(out / "small-uplink.csv") as f:
        for r in csv.DictReader(f):
            if int(r["round"]) <= SLOTS:
                series[(r["arm"], r["rule"])][int(r["ms_after_first_release"])].append(float(r["ip_bytes_sent_mean"]))
    keys = [(arm, rule) for arm in ARMS for rule in ORDER if (arm, rule) in rows]
    figures = {}
    for arm in ARMS:
        arm_keys = [k for k in keys if k[0] == arm]
        labels = [NAMES[k[1]] for k in arm_keys][::-1]
        traces = [{"type": "bar", "orientation": "h", "name": name, "y": labels,
                   "x": [round(rows[k]["small"]["kinds"][kind], 2) for k in arm_keys][::-1],
                   "marker": {"color": color}, "hovertemplate": "%{x:.2f} MB<extra>" + name + "</extra>"}
                  for kind, name, color in KINDS]
        figures[f"bytes-{arm}"] = {"data": traces, "layout": {
            "barmode": "stack", "height": 110 + 46 * len(arm_keys),
            "margin": {"l": 170, "r": 20, "t": 30, "b": 40},
            "xaxis": {"title": {"text": "MB written per small host per slot (mean of slots 1-5)"}, "rangemode": "tozero"},
            "legend": {"orientation": "h", "y": -0.35, "traceorder": "normal"},
            "shapes": [{"type": "line", "x0": SMALL_UPLINK_BYTES_PER_SLOT / 1e6, "x1": SMALL_UPLINK_BYTES_PER_SLOT / 1e6,
                        "y0": 0, "y1": 1, "yref": "paper", "line": {"dash": "dash", "color": "#222"}}],
            "annotations": [{"x": SMALL_UPLINK_BYTES_PER_SLOT / 1e6, "y": 1, "yref": "paper", "yanchor": "bottom",
                             "text": "15 Mbit/s × 12 s = 22.5 MB", "showarrow": False, "font": {"size": 11}}]}}
        palette = ["#e34948", "#f2a541", "#2a78d6", "#3aa76d", "#7b4fc9"]
        lines = []
        for i, k in enumerate(arm_keys):
            pts = sorted(series[k].items())
            lines.append({"type": "scatter", "mode": "lines", "name": NAMES[k[1]],
                          "x": [ms / 1000 for ms, _ in pts],
                          "y": [round(sum(v) / len(v) * 8 / 0.1 / 1e6, 2) for _, v in pts],
                          "line": {"color": palette[ORDER.index(k[1])], "width": 2, "shape": "hv"}})
        figures[f"uplink-{arm}"] = {"data": lines, "layout": {
            "height": 360, "margin": {"l": 60, "r": 20, "t": 10, "b": 50},
            "xaxis": {"title": {"text": "s after the slot's first release (7.2 s into the slot; slot ends at 4.8 s)"},
                      "range": [-0.5, 12]},
            "yaxis": {"title": {"text": "IP Mbit/s sent per small host"}, "range": [0, 16.5]},
            "legend": {"orientation": "h", "y": -0.25},
            "shapes": [{"type": "line", "x0": -1, "x1": 13, "y0": 15, "y1": 15, "line": {"dash": "dash", "color": "#222"}},
                       {"type": "line", "x0": 4.8, "x1": 4.8, "y0": 0, "y1": 1, "yref": "paper",
                        "line": {"dash": "dot", "color": "#898781"}}]}}

    def table(arm):
        head = ("<tr><th>Announce rule</th>" + "".join(f"<th>{c} announce MB</th>" for c in CLASSES)
                + "".join(f"<th>{c} all WOOF MB</th>" for c in CLASSES)
                + "<th>small IP sent MB</th><th>small 100 ms buckets ≥90% of uplink</th>"
                + "<th>slot-6 holds at run end</th></tr>")
        body = []
        for k in (k for k in keys if k[0] == arm):
            s = rows[k]
            held, expected = s["slot6"]
            body.append("<tr><td>" + html.escape(NAMES[k[1]]) + "</td>"
                        + "".join(f"<td>{s[c]['kinds']['announcement']:.2f}</td>" for c in CLASSES)
                        + "".join(f"<td>{s[c]['woof']:.2f}</td>" for c in CLASSES)
                        + f"<td>{s['small']['ip']:.2f}</td><td>{100 * s['small']['saturated']:.0f}%</td>"
                        + f"<td>{held:,} of {expected:,}</td></tr>")
        return f'<div class="table-scroll"><table>{head}{"".join(body)}</table></div>'

    def k_table():
        out_rows = []
        for k in (k for k in keys if k[1] == "no-skip"):
            for c in CLASSES:
                a = rows[k][c]["announcements"]
                out_rows.append(f"<tr><td>{html.escape(k[0])}</td><td>{c}</td><td>{a:,.0f}</td>"
                                f"<td>{a / (64 * 181):.1f}</td><td>{rows[k][c]['kinds']['announcement']:.1f}</td></tr>")
        return ("<div class=\"table-scroll\"><table><tr><th>Arm</th><th>Class</th><th>Announcements per host per slot</th>"
                "<th>k = per proof per peer</th><th>MB</th></tr>" + "".join(out_rows) + "</table></div>")

    cache_path.write_text(json.dumps(cache, indent=1, sort_keys=True))

    def held_table():
        def span(values):
            lo, hi = min(values) / 1e3, max(values) / 1e3
            return f"{lo:.1f}" if f"{lo:.1f}" == f"{hi:.1f}" else f"{lo:.1f}–{hi:.1f}"
        head = ("<tr><th rowspan=\"2\">Arm</th><th rowspan=\"2\">Announce rule</th>"
                + "".join(f"<th colspan=\"2\">{c} ({VALIDATORS[c]:,} validators)</th>" for c in CLASSES)
                + "<th rowspan=\"2\">validators holding all 64 slot-6 proofs at run end</th></tr><tr>"
                + "<th>p50 s</th><th>p95 s</th>" * len(CLASSES) + "</tr>")
        body = []
        for k in keys:
            s = rows[k]
            cells = "".join(f"<td>{span([h['p50_ms'] for h in s['held'][c]])}</td>"
                            f"<td>{span([h['p95_ms'] for h in s['held'][c]])}</td>" for c in CLASSES)
            assert all(h["reached"] == h["hosts"] for c in CLASSES for h in s["held"][c]), k
            body.append(f"<tr><td>{html.escape(k[0])}</td><td>{html.escape(NAMES[k[1]])}</td>{cells}"
                        f"<td>{s['slot6_validators']:,} of {sum(VALIDATORS.values()):,}</td></tr>")
        return f'<div class="table-scroll"><table class="held">{head}{"".join(body)}</table></div>'

    sections = []
    for arm, title in ARMS.items():
        if not any(k[0] == arm for k in keys):
            continue
        height = figures[f"bytes-{arm}"]["layout"]["height"]
        sections.append(f"""
<h2>{html.escape(title)}</h2>
<p class="caption">One bar per announce rule: what a small host (15 Mbit/s up) wrote to its WOOF streams per slot, by
message type, mean over its 25 small hosts and slots 1-5. Bytes are the encoded Waggle messages (object id, metadata,
chunk, header) before QUIC, UDP and IP headers. The dashed line is what the link can send in one slot; bytes beyond it
wait in the queue and go out in the next slot.</p>
<div id="bytes-{arm}" class="chart" style="height:{height}px"></div>
<p class="caption">Small hosts' sent IP bytes per 100 ms after the slot's first release, mean over the 25 small hosts
and slots 1-5, from packet captures. The dashed line is the 15 Mbit/s uplink (where the all-peers lines sit, hidden under it); the dotted line is the
end of the slot.</p>
<div id="uplink-{arm}" class="chart" style="height:360px"></div>
<p class="caption">Per host per slot, mean over slots 1-5. "Announce MB" counts announcement-only messages and
announcements carried on chunk messages. "Slot-6 holds" counts (host, proof) pairs held when the run ends, 9.8 s after
slot 6's first release; every arm holds every proof in slots 1-5.</p>
{table(arm)}""")

    figures_json = json.dumps(figures).replace("<", "\\u003c")
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Announcement uplink on a pq-devnet-2-shaped network</title>
<script src="https://cdn.plot.ly/plotly-2.35.2.min.js"></script>
<style>
body {{ font: 15px/1.5 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; color: #1d1d1f; background: #fff;
       max-width: 1100px; margin: 0 auto; padding: 24px 20px 60px; }}
h1 {{ font-size: 26px; margin-bottom: 4px; }} h2 {{ font-size: 20px; margin-top: 40px; border-top: 1px solid #ddd; padding-top: 24px; }}
.lead {{ color: #444; }} .caption {{ color: #555; font-size: 13.5px; }}
.chart {{ width: 100%; }}
.table-scroll {{ overflow-x: auto; }}
table {{ border-collapse: collapse; font-size: 13.5px; margin: 8px 0 16px; }}
th, td {{ border-bottom: 1px solid #e3e3e3; padding: 5px 9px; text-align: right; white-space: nowrap; }}
th:first-child, td:first-child, table.held td:nth-child(2) {{ text-align: left; }}
table.held th {{ text-align: center; }} th {{ background: #f6f6f6; font-weight: 600; }}
code {{ background: #f3f3f3; padding: 1px 4px; border-radius: 3px; font-size: 13px; }}
ul {{ padding-left: 22px; }}
</style></head><body>
<h1>Announcement uplink on a pq-devnet-2-shaped network</h1>
<p class="lead">leansim in Shadow, seed 42, proof traffic only (no attestations, no proving or verification time).
182 hosts in a full mesh (181 peers each): 127 supernodes (1 Gbit/s), 30 large (50 Mbit/s up, 100 down), 25 small
(15 Mbit/s up, 50 down). Each slot 16 committees × 4 aggregators release 64 proofs of 174,600 B in 64 chunks, at 7.2,
7.8, 8.4 and 9.0 s into the slot; 6 slots per run. Wire sizes follow Lighthouse: 48 B object id, 2,607 B header.</p>

<h2>Why small hosts' uplink floods</h2>
<p>A host announces a proof's <code>have</code> bitmap to every peer each time it changed, at most once per 50 ms. One
announcement is 69 B (48 B id, 16 B of bitmaps, framing). Per slot:</p>
<p><code>announcement bytes = 64 proofs × 181 peers × k × 69 B = 0.8 MB × k</code></p>
<p>where k is how many times a host announces one proof to one peer. A 15 Mbit/s uplink sends 22.5 MB per 12 s slot,
so announcements alone fill it at k ≈ 28. k is roughly how long a proof's chunks take to arrive divided by 50 ms:
supernodes receive a proof in a short burst, small hosts receive it over seconds on a shared 50 Mbit/s downlink, so
almost every 50 ms window brings a new chunk and another round to all 181 peers.</p>
{k_table()}
<p class="caption">Measured with every peer announced to and the EIP-8529 rule off, mean over slots 1-5.</p>

<h2>Announce rules compared</h2>
<ul>
<li><b>All peers</b>: after <code>have</code> changed, every peer not yet told it (current behaviour, as Lighthouse).</li>
<li><b>+ EIP-8529</b> (PR 12792 at 1a7fbdc): omit the announcement to a peer known to hold every chunk, known from
what it announced, what it sent us and what we sent it.</li>
<li><b>Stale-6</b>: every 50 ms, at most 6 peers per proof that have not been told the current <code>have</code>,
in turn from a random first peer; every peer hears the latest <code>have</code> within 31 rounds (1.55 s); idle once
all are told.</li>
<li><b>+ stricter rule</b> (the reverted EIP-8529 draft, bb18399; announce and pull only): omit the announcement to a
peer known to hold every chunk we hold. The producer still pushes each of its chunks to 2 peers.</li>
</ul>
{''.join(sections)}

<h2>When validators held all 64 proofs</h2>
<p class="caption">Time after the slot's first release (7.2 s into the slot; the slot ends at 4.8 s) at which a host
held all 4 proofs of all 16 committees, as the median (p50) and 95th percentile (p95) over the hosts of a class. Each
cell is the range over slots 1-5. Every host of a class runs the same number of validators (but one supernode with
416), so these are also percentiles over the class's validators; supernodes run 96.8% of all validators. In slots 1-5
every validator held all 64 proofs in every arm. Proof traffic only: no attestation load.</p>
{held_table()}

<h2>Method and limits</h2>
<ul>
<li>leansim <code>feature/pq2-announce-skip</code>, {html.escape(commit)}; one seed (42) per arm.
QUIC idle timeout 300 s in every arm, so no host loses a peer (with libp2p-quic's 10 s default, saturated small hosts
dropped about half their peers, and leansim does not redial).</li>
<li>Every run passes the gate: all 182 hosts report 181 peers in every slot, every host holds every proof of slots
1-5, and each host's per-type WOOF bytes equal its QUIC stream bytes.</li>
<li>Slot 6 is cut off by the end of the run (80 s); it appears only as holds at the end.</li>
<li>Not modelled: attestation traffic, proving and verification CPU time, churn, peer scoring.</li>
<li>Results are from a simulator with Lighthouse's message sizes and announce rule; they are not a measurement of
Lighthouse.</li>
</ul>
<script id="figures" type="application/json">{figures_json}</script>
<script>
const figures = JSON.parse(document.getElementById('figures').textContent);
for (const [id, fig] of Object.entries(figures)) {{
  fig.layout.font = {{family: '-apple-system, Segoe UI, Helvetica, Arial, sans-serif', size: 12}};
  fig.layout.paper_bgcolor = '#fff'; fig.layout.plot_bgcolor = '#fff';
  Plotly.newPlot(id, fig.data, fig.layout, {{responsive: true, displaylogo: false}});
}}
</script>
</body></html>
"""
    (out / "index.html").write_text(page)
    print(out / "index.html")


if __name__ == "__main__":
    main()
