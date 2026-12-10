#!/usr/bin/env python3
"""One HTML page on the stale-N announce sweep (announce and pull, EIP-8529 rule on).

    report-pq2-sweep.py REPORT_DIR [--code=TEXT] COLLECT_JSON...

Each COLLECT_JSON is a pq2-announce.json that collect-pq2-announce.py wrote for one run of
the sweep. Per run, every metric is a mean over slots 1-5 (slot 6 is cut off by the end of
the run and counts only as holds at the end); per (N, interval) the page shows the mean and
the min-max over seeds. The pick: among combinations whose every seed delivered every proof
of slots 1-5, those whose mean small-host p95 time to all 64 proofs is within TOLERANCE_MS of
the best, the one with the fewest small-host IP bytes sent. The page goes to
REPORT_DIR/index.html, the per-combination table to REPORT_DIR/sweep.csv.
"""
import csv
import html
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

SLOTS = 5
TOLERANCE_MS = 100
CLASSES = ("small", "large", "supernode")
VALIDATORS = {"supernode": 63416, "large": 1920, "small": 200}
PER_HOST = {"supernode": 500, "large": 64, "small": 8}
SMALL_UPLINK_BYTES_PER_SLOT = 15e6 / 8 * 12
COLOURS = {25: "#e34948", 50: "#2a78d6", 100: "#3aa76d", 200: "#7b4fc9"}
TICKS = [1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 64, 181]


def run_metrics(run):
    slots = run["rounds"][:SLOTS]
    assert len(slots) == SLOTS, run["run"]
    avg = lambda f: sum(f(s) for s in slots) / SLOTS
    m = {"complete": all(s["classes"][c]["held"]["4"]["reached"] == s["classes"][c]["held"]["4"]["hosts"]
                         for s in slots for c in CLASSES)}
    for c in CLASSES:
        m[f"{c}_ann"] = avg(lambda s: s["classes"][c]["bytes_per_host"]["announcement"])
        m[f"{c}_woof"] = avg(lambda s: s["classes"][c]["woof_bytes_per_host"])
        m[f"{c}_p50"] = avg(lambda s: s["classes"][c]["held"]["4"]["p50_ms"])
        m[f"{c}_p95"] = avg(lambda s: s["classes"][c]["held"]["4"]["p95_ms"])
    m["small_serve"] = avg(lambda s: s["classes"]["small"]["bytes_per_host"]["serve"])
    m["small_ip"] = avg(lambda s: s["classes"]["small"]["pcap"]["ip_bytes_sent_per_host"])
    m["small_sat"] = avg(lambda s: s["classes"]["small"]["pcap"]["buckets_at_90pct_uplink_share"])
    last = run["rounds"][SLOTS]["classes"]
    # Hosts holding all 64 slot-6 proofs at the end, times validators per host (one supernode
    # runs 416, not 500, so a missing supernode makes this an upper bound by at most 84).
    m["slot6_validators"] = min(sum(last[c]["held"]["4"]["reached"] * PER_HOST[c] for c in CLASSES),
                                sum(VALIDATORS.values()))
    return m


def main():
    out = Path(sys.argv[1])
    code = next((a.split("=", 1)[1] for a in sys.argv[2:] if a.startswith("--code=")), None)
    paths = [a for a in sys.argv[2:] if not a.startswith("--code=")]
    commit = code or subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                                    cwd=Path(__file__).parent).stdout.strip()
    runs = defaultdict(dict)
    for p in paths:
        for run in json.loads(Path(p).read_text()):
            assert run["arm"] == "A&P" and run["rule"].startswith("stale-") and "+skip" in run["rule"], (p, run["rule"])
            key = (run["announce_peers"], run["announce_interval_ms"])
            assert run["seed"] not in runs[key], (key, run["seed"])
            runs[key][run["seed"]] = run_metrics(run)
    seeds = sorted({s for r in runs.values() for s in r})
    peers = sorted({k[0] for k in runs})
    intervals = sorted({k[1] for k in runs})

    def stat(key, name):
        values = [m[name] for m in runs[key].values()]
        return sum(values) / len(values), min(values), max(values)

    rows = {}
    for key in runs:
        rows[key] = {name: stat(key, name) for name in next(iter(runs[key].values())) if name != "complete"}
        rows[key]["complete"] = all(m["complete"] for m in runs[key].values())
        rows[key]["seeds"] = len(runs[key])
    full = [k for k in rows if rows[k]["complete"] and rows[k]["seeds"] == len(seeds)]
    best_p95 = min(rows[k]["small_p95"][0] for k in full)
    candidates = sorted((k for k in full if rows[k]["small_p95"][0] <= best_p95 + TOLERANCE_MS),
                        key=lambda k: rows[k]["small_ip"][0])
    pick = candidates[0]

    with (out / "sweep.csv").open("w", newline="") as f:
        names = [n for n in rows[pick] if n not in ("complete", "seeds")]
        w = csv.writer(f)
        w.writerow(["announce_peers", "announce_interval_ms", "seeds", "complete"]
                   + [f"{n}_{s}" for n in names for s in ("mean", "min", "max")])
        for k in sorted(rows):
            w.writerow([*k, rows[k]["seeds"], rows[k]["complete"]]
                       + [round(v, 4) for n in names for v in rows[k][n]])

    figures = {}

    def lines(fid, metric, title, unit, scale):
        data = []
        for ms in intervals:
            ks = [(n, ms) for n in peers if (n, ms) in rows]
            mean = [rows[k][metric][0] / scale for k in ks]
            data.append({"type": "scatter", "mode": "lines+markers", "name": f"{ms} ms",
                         "x": [k[0] for k in ks], "y": mean, "line": {"color": COLOURS.get(ms, "#555"), "width": 2},
                         "marker": {"size": 6},
                         "error_y": {"type": "data", "symmetric": False, "thickness": 1, "width": 3,
                                     "array": [rows[k][metric][2] / scale - v for k, v in zip(ks, mean)],
                                     "arrayminus": [v - rows[k][metric][1] / scale for k, v in zip(ks, mean)]},
                         "hovertemplate": f"N=%{{x}}, {ms} ms: %{{y:.3f}} {unit}<extra></extra>"})
        figures[fid] = {"data": data, "layout": {
            "title": {"text": title, "font": {"size": 14}, "x": 0},
            "xaxis": {"type": "log", "title": "peers per round (N)", "tickvals": TICKS, "ticktext": [str(t) for t in TICKS]},
            "yaxis": {"title": unit, "rangemode": "tozero"},
            "legend": {"title": {"text": "round interval"}, "orientation": "h", "y": -0.25},
            "margin": {"t": 40, "l": 60, "r": 20, "b": 90}, "height": 380}}
        return f'<div class="chart" id="{fid}"></div>'

    def by_rate(fid, metric, title, unit, scale):
        data = []
        for ms in intervals:
            ks = [(n, ms) for n in peers if (n, ms) in rows]
            data.append({"type": "scatter", "mode": "markers", "name": f"{ms} ms",
                         "x": [k[0] * 1000 / ms for k in ks], "y": [rows[k][metric][0] / scale for k in ks],
                         "text": [f"N={k[0]}" for k in ks], "marker": {"size": 8, "color": COLOURS.get(ms, "#555")},
                         "hovertemplate": "%{text}, " + f"{ms} ms" + ": %{x:.0f}/s, %{y:.3f} " + unit + "<extra></extra>"})
        figures[fid] = {"data": data, "layout": {
            "title": {"text": title, "font": {"size": 14}, "x": 0},
            "xaxis": {"type": "log", "title": "announcement rate N ÷ interval (peers per second, per proof)"},
            "yaxis": {"title": unit, "rangemode": "tozero"},
            "legend": {"title": {"text": "round interval"}, "orientation": "h", "y": -0.25},
            "margin": {"t": 40, "l": 60, "r": 20, "b": 90}, "height": 380}}
        return f'<div class="chart" id="{fid}"></div>'

    def heatmap(fid, metric, title, unit, scale, fmt):
        z = [[rows[(n, ms)][metric][0] / scale if (n, ms) in rows else None for n in peers] for ms in intervals]
        text = [[(fmt.format(v) if v is not None else "") for v in r] for r in z]
        figures[fid] = {"data": [{"type": "heatmap", "z": z, "x": [str(n) for n in peers],
                                  "y": [f"{ms} ms" for ms in intervals], "text": text, "texttemplate": "%{text}",
                                  "colorscale": [[0, "#f7fbff"], [0.5, "#7fb3ea"], [1, "#e34948"]],
                                  "colorbar": {"title": unit},
                                  "hovertemplate": "N=%{x}, %{y}: %{text} " + unit + "<extra></extra>"}],
                         "layout": {"title": {"text": title, "font": {"size": 14}, "x": 0},
                                    "xaxis": {"title": "peers per round (N)", "type": "category"},
                                    "yaxis": {"title": "round interval", "type": "category"},
                                    "margin": {"t": 40, "l": 80, "r": 20, "b": 60}, "height": 300}}
        return f'<div class="chart" id="{fid}"></div>'

    def fmt_s(v):
        return f"{v / 1e3:.2f}"

    def fmt_mb(v):
        return f"{v / 1e6:.2f}"

    def table():
        head = ("<tr><th>N</th><th>interval</th><th>small IP sent MB</th><th>small announce MB</th>"
                "<th>small WOOF MB</th><th>small uplink ≥90%</th><th>small p50 s</th><th>small p95 s</th>"
                "<th>large p95 s</th><th>supernode p95 s</th><th>slot-6 validators (min)</th><th>seeds</th></tr>")
        body = []
        for k in sorted(rows, key=lambda k: (k[1], k[0])):
            r = rows[k]
            mark = ' class="pick"' if k == pick else (' class="cand"' if k in candidates else "")
            flag = "" if r["complete"] else " ⚠"
            body.append(
                f"<tr{mark}><td>{k[0]}</td><td>{k[1]} ms</td><td>{fmt_mb(r['small_ip'][0])}</td>"
                f"<td>{fmt_mb(r['small_ann'][0])}</td><td>{fmt_mb(r['small_woof'][0])}</td>"
                f"<td>{r['small_sat'][0]:.0%}</td><td>{fmt_s(r['small_p50'][0])}</td>"
                f"<td>{fmt_s(r['small_p95'][0])} <span class=\"rng\">{fmt_s(r['small_p95'][1])}–{fmt_s(r['small_p95'][2])}</span></td>"
                f"<td>{fmt_s(r['large_p95'][0])}</td><td>{fmt_s(r['supernode_p95'][0])}</td>"
                f"<td>{int(r['slot6_validators'][1]):,}</td><td>{r['seeds']}{flag}</td></tr>")
        return f'<div class="table-scroll"><table>{head}{"".join(body)}</table></div>'

    p = rows[pick]
    incomplete = sorted(k for k in rows if not rows[k]["complete"])
    short = sorted(k for k in rows if rows[k]["seeds"] < len(seeds))
    small = "".join([
        lines("small-p95", "small_p95", "Small hosts: p95 time to all 64 proofs", "s", 1e3),
        lines("small-ip", "small_ip", "Small hosts: IP bytes sent per slot", "MB", 1e6),
        lines("small-ann", "small_ann", "Small hosts: announcement bytes per slot", "MB", 1e6),
        lines("small-sat", "small_sat", "Small hosts: share of 100 ms intervals at ≥90% of uplink", "share", 1),
        lines("small-serve", "small_serve", "Small hosts: served chunk bytes per slot", "MB", 1e6),
        lines("small-woof", "small_woof", "Small hosts: WOOF bytes sent per slot", "MB", 1e6)])
    rate = "".join([
        by_rate("rate-p95", "small_p95", "Small hosts: p95 time to all 64 proofs", "s", 1e3),
        by_rate("rate-ip", "small_ip", "Small hosts: IP bytes sent per slot", "MB", 1e6)])
    others = "".join([
        lines("large-p95", "large_p95", "Large hosts: p95 time to all 64 proofs", "s", 1e3),
        lines("large-woof", "large_woof", "Large hosts: WOOF bytes sent per slot", "MB", 1e6),
        lines("super-p95", "supernode_p95", "Supernodes: p95 time to all 64 proofs", "s", 1e3),
        lines("super-woof", "supernode_woof", "Supernodes: WOOF bytes sent per slot", "MB", 1e6)])
    heat = "".join([
        heatmap("heat-p95", "small_p95", "Small hosts: mean p95 time to all 64 proofs", "s", 1e3, "{:.2f}"),
        heatmap("heat-ip", "small_ip", "Small hosts: mean IP bytes sent per slot", "MB", 1e6, "{:.2f}")])
    figures_json = json.dumps(figures).replace("<", "\\u003c")
    cand_list = ", ".join(f"N={k[0]} at {k[1]} ms" for k in candidates)
    warn = ""
    if incomplete:
        warn += ("<p><b>Incomplete</b> (some validator missed a proof of slots 1-5 in some seed; never picked): "
                 + ", ".join(f"N={k[0]} at {k[1]} ms" for k in incomplete) + ".</p>")
    if short:
        warn += ("<p><b>Fewer than all seeds</b>: " + ", ".join(f"N={k[0]} at {k[1]} ms" for k in short) + ".</p>")
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Stale-N announce sweep on a pq-devnet-2-shaped network</title>
<script src="https://cdn.plot.ly/plotly-2.35.2.min.js"></script>
<style>
body {{ font: 15px/1.5 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; color: #1d1d1f; background: #fff;
       max-width: 1100px; margin: 0 auto; padding: 24px 20px 60px; }}
h1 {{ font-size: 26px; margin-bottom: 4px; }} h2 {{ font-size: 20px; margin-top: 40px; border-top: 1px solid #ddd; padding-top: 24px; }}
.lead {{ color: #444; }} .caption {{ color: #555; font-size: 13.5px; }}
.chart {{ width: 100%; }} .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px 20px; }}
@media (max-width: 800px) {{ .grid {{ grid-template-columns: 1fr; }} }}
.table-scroll {{ overflow-x: auto; }}
table {{ border-collapse: collapse; font-size: 13px; margin: 8px 0 16px; }}
th, td {{ border-bottom: 1px solid #e3e3e3; padding: 4px 8px; text-align: right; white-space: nowrap; }}
th {{ background: #f6f6f6; font-weight: 600; text-align: center; }}
tr.pick td {{ background: #e6f0fb; font-weight: 600; }} tr.cand td {{ background: #f4f8fd; }}
.rng {{ color: #888; font-size: 11.5px; font-weight: 400; }}
.pickbox {{ border: 1px solid #2a78d6; border-radius: 6px; padding: 10px 16px; background: #f4f8fd; }}
code {{ background: #f3f3f3; padding: 1px 4px; border-radius: 3px; font-size: 13px; }}
ul {{ padding-left: 22px; }}
</style></head><body>
<h1>Stale-N announce sweep on a pq-devnet-2-shaped network</h1>
<p class="lead">Announce and pull (push window 0 ms, request delay 0 ms), EIP-8529 rule on, leansim in Shadow, proof
traffic only. 182 hosts in a full mesh (181 peers each): 127 supernodes (1 Gbit/s), 30 large (50 Mbit/s up, 100 down),
25 small (15 Mbit/s up, 50 down). Each slot 64 proofs of 174,600 B in 64 chunks, released 7.2-9.0 s into the slot.
{len(peers)} values of N × {len(intervals)} round intervals × {len(seeds)} seeds ({', '.join(map(str, seeds))}).</p>

<h2>The rule swept</h2>
<p><b>Stale-N at interval T</b>: every T, a host announces each proof's <code>have</code> to at most N peers that have
not been told the current <code>have</code>, in turn from a random first peer per proof, and stops once every peer has
been told. Peers known to hold all 64 chunks are skipped (EIP-8529) and do not count toward N. T is also the wait from
a relay's first new chunk to its first announcement; producers and new connections announce at once. N = 181 tells
every out-of-date peer each round, which is the all-peers behaviour.</p>

<h2>Pick</h2>
<div class="pickbox"><p><b>N = {pick[0]} at {pick[1]} ms</b>: small hosts send {fmt_mb(p['small_ip'][0])} MB per slot
({p['small_ip'][0] / SMALL_UPLINK_BYTES_PER_SLOT:.0%} of a 15 Mbit/s uplink), of which {fmt_mb(p['small_ann'][0])} MB
announcements; small-host p95 time to all 64 proofs {fmt_s(p['small_p95'][0])} s
(seeds {fmt_s(p['small_p95'][1])}–{fmt_s(p['small_p95'][2])} s); large {fmt_s(p['large_p95'][0])} s,
supernodes {fmt_s(p['supernode_p95'][0])} s.</p>
<p class="caption">Rule: among combinations whose every seed delivered every proof of slots 1-5, those whose mean
small-host p95 time to all 64 proofs is within {TOLERANCE_MS} ms of the best ({fmt_s(best_p95)} s); of these, the one
with the fewest small-host IP bytes sent. Within the tolerance: {cand_list}. Differences inside the seed ranges are not
resolved by {len(seeds)} seeds.</p></div>
{warn}

<h2>Small hosts against N × interval</h2>
<p class="caption">Means over seeds.</p>
{heat}

<h2>What sets the result: the announcement rate</h2>
<p class="caption">The same means plotted against N ÷ interval, how many peers a host tells about a proof per second
while it has news. Combinations with the same rate land on top of each other (N=1 at 25 ms, N=2 at 50 ms, N=4 at
100 ms, N=8 at 200 ms), except where the interval's wait before a relay's first announcement adds delay (low N at
200 ms). Below the best rate a small host announces less but is asked to serve more chunks, because peers hear of few
holders and pull from the ones they heard of; above it, announcements fill the uplink.</p>
<div class="grid">{rate}</div>

<h2>Small hosts (15 Mbit/s up)</h2>
<p class="caption">Mean over seeds of each run's mean over slots 1-5; bars are the min-max over seeds. Time is after the
slot's first release (7.2 s into the slot; the slot ends at 4.8 s), at which a host held all 4 proofs of all 16
committees, as the 95th percentile over the hosts of the class.</p>
<div class="grid">{small}</div>

<h2>Large hosts and supernodes</h2>
<div class="grid">{others}</div>

<h2>All combinations</h2>
<p class="caption">Means over seeds; the small-host p95 shows the seed range in grey. Highlighted: the pick (dark) and
the other combinations within the tolerance. "Slot-6 validators" is the lowest over seeds of validators whose host held
all 64 slot-6 proofs when the run ended, 9.8 s after slot 6's first release, of 65,536. ⚠ marks a combination where some
validator missed a proof of slots 1-5. Also in <code>sweep.csv</code>.</p>
{table()}

<h2>Method and limits</h2>
<ul>
<li>leansim, {html.escape(commit)}. QUIC idle timeout 300 s, so no host loses a peer; Lighthouse's rule of not pushing a
chunk back to the peer it came from is on; producers push each chunk to 2 peers.</li>
<li>Every run passes the gate: 181 peers per host in every slot, per-type WOOF bytes equal QUIC stream bytes.</li>
<li>Slot 6 is cut off by the end of the run (80 s); it appears only as holds at the end.</li>
<li>{len(seeds)} seeds per combination. The seed also changes which hosts produce proofs each slot.</li>
<li>Not modelled: attestation traffic, proving and verification CPU time, churn, peer scoring. Results are from a
simulator with Lighthouse's message sizes; they are not a measurement of Lighthouse.</li>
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
    print("pick", pick, "candidates", candidates, "incomplete", incomplete, "short", short)


if __name__ == "__main__":
    main()
