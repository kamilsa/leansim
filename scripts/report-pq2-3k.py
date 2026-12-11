#!/usr/bin/env python3
"""One HTML page: the five proof transports on 3,712 hosts, next to the same arms on 182.

    report-pq2-3k.py REPORT_DIR [--code=TEXT] [--slot=N] COLLECT_JSON...

Each COLLECT_JSON is a pq2-announce.json from collect-pq2-announce.py. Runs are told apart by
host count (the run's "hosts") and arm. Every metric is from slot N of one run alone (default 2:
the 3,712-host runs have 2 slots, as 6 do not fit in memory, and slot 1 carries start-up
effects; the 182-host runs have 6 and are read at the same slot). On 182 hosts the stale-N arms also show the range over
the sweep's seeds when more than one seed is given.
Writes REPORT_DIR/index.html and REPORT_DIR/scale.csv.
"""
import csv
import html
import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

SLOT = 2
CLASSES = ("small", "large", "supernode")
CLASS_NAMES = {"small": "Small (15 Mbit/s up)", "large": "Large (50 Mbit/s up)", "supernode": "Supernodes (1 Gbit/s)"}
# (arm, rule as the collector labels it, with the 50 ms interval suffix dropped)
ARMS = [("GossipSub", "gossipsub"), ("WOOF", "skip"), ("A&P", "skip"), ("A&P", "stale-6+skip"), ("A&P", "stale-4+skip")]
NAMES = {("GossipSub", "gossipsub"): "GossipSub", ("WOOF", "skip"): "WOOF", ("A&P", "skip"): "A&P, all peers",
         ("A&P", "stale-6+skip"): "A&P stale-6", ("A&P", "stale-4+skip"): "A&P stale-4"}
COLOURS = ["#7b4fc9", "#e34948", "#f08c2e", "#2a78d6", "#3aa76d"]
# Supernodes announce to every peer, the other classes stale-N (3,712 hosts only).
SUP_ARMS = [("A&P", "stale-4+skip"), ("A&P", "stale-4+skip+all:supernode"), ("A&P", "stale-6+skip"),
            ("A&P", "stale-6+skip+all:supernode"), ("A&P", "skip")]
NAMES.update({("A&P", "stale-4+skip+all:supernode"): "A&P stale-4, supernodes all peers",
              ("A&P", "stale-6+skip+all:supernode"): "A&P stale-6, supernodes all peers"})
SUP_COLOURS = ["#3aa76d", "#1b6b40", "#2a78d6", "#123f80", "#f08c2e"]
ALL_ARMS = ARMS + [k for k in SUP_ARMS if k not in ARMS]
# Request caps on small and large hosts (3,712 hosts only): rules named on the fly.
CAP_RULE = re.compile(r"(stale-\d+)\+skip(\+all:supernode)?(?:\+cap:(\d+|-)/(\d+|-):([a-z/]+))?(\+oldest)?")
CAP_COLOURS = {"plain": "#3aa76d", "sup": "#1b6b40", "B": "#f08c2e", "P": "#e34948", "BP": "#7b4fc9",
               "oldest": "#9aa0a6", "control": "#2a78d6"}


def cap_parts(key):
    """(stale rule, supernodes on all peers, total cap, per-peer cap, oldest first) of a capped
    or oldest-first rule, else None."""
    m = CAP_RULE.fullmatch(key[1])
    if key[0] != "A&P" or not m or not (m[3] or m[6]):
        return None
    cap = lambda v: None if v in (None, "-") else int(v)
    return m[1], bool(m[2]), cap(m[3]), cap(m[4]), bool(m[6])


def cap_kind(key):
    _, sup, total, per_peer, oldest = cap_parts(key)
    if oldest:
        return "oldest"
    if not sup:
        return "control"
    return ("B" if total else "") + ("P" if per_peer else "")


def register(key):
    """Adds a capped or oldest-first arm to NAMES; other unknown arms stay unknown."""
    parts = cap_parts(key)
    if key in NAMES or not parts:
        return
    stale, sup, total, per_peer, oldest = parts
    name = f"A&P {stale}" + (", supernodes all peers" if sup else "")
    caps = [f"B={total:,}" if total else "", f"P={per_peer}" if per_peer else ""]
    if any(caps):
        name += ", cap " + ", ".join(c for c in caps if c)
    NAMES[key] = name + (", oldest proof first" if oldest else "")
SCALE_COLOURS = {182: "#9db7d9", 3712: "#1f4e8c"}
SMALL_UPLINK_BYTES_PER_SLOT = 15e6 / 8 * 12
# A gap in small-host p95 under this is not called a ranking with one seed (182-host seed
# spread was ~0.1 s).
RESOLVED_MS = 200


def arm_key(run):
    rule = run["rule"].replace("@50ms", "")
    register((run["arm"], rule))
    return run["arm"], rule


def run_metrics(run):
    assert len(run["rounds"]) >= SLOT, run["run"]
    slots = [run["rounds"][SLOT - 1]]
    avg = lambda f: f(slots[0])
    m = {"complete": all(s["classes"][c]["held"]["4"]["reached"] == s["classes"][c]["held"]["4"]["hosts"]
                         for s in slots for c in CLASSES)}
    waggle = run["arm"] != "GossipSub"
    for c in CLASSES:
        m[f"{c}_p50"] = avg(lambda s: s["classes"][c]["held"]["4"]["p50_ms"])
        m[f"{c}_p95"] = avg(lambda s: s["classes"][c]["held"]["4"]["p95_ms"])
        m[f"{c}_quic"] = avg(lambda s: s["classes"][c]["quic_stream_bytes_per_host"])
        m[f"{c}_ann"] = avg(lambda s: s["classes"][c]["bytes_per_host"]["announcement"]) if waggle else None
        m[f"{c}_hosts"] = slots[0]["classes"][c]["hosts"]
        m[f"{c}_missing"] = [s["classes"][c]["held"]["4"]["hosts"] - s["classes"][c]["held"]["4"]["reached"]
                             for s in slots]
    m["small_ip"] = avg(lambda s: s["classes"]["small"]["pcap"]["ip_bytes_sent_per_host"])
    m["small_recv"] = slots[0]["classes"]["small"]["pcap"].get("ip_bytes_received_per_host")
    m["small_down"] = slots[0]["classes"]["small"]["pcap"].get("buckets_at_90pct_downlink_share")
    m["small_req"] = slots[0]["classes"]["small"].get("requests_per_host")
    m["small_timeouts"] = slots[0]["classes"]["small"].get("request_timeouts_per_host")
    m["supernode_annhdr"] = (avg(lambda s: s["classes"]["supernode"]["bytes_per_host"]["announcement"]
                                 + s["classes"]["supernode"]["bytes_per_host"]["header"]) if waggle else None)
    m["small_sat"] = avg(lambda s: s["classes"]["small"]["pcap"]["buckets_at_90pct_uplink_share"])
    m["small_pcaps"] = slots[0]["classes"]["small"]["pcap"]["hosts"]
    for c in ("small", "large"):
        m[f"{c}_req"] = slots[0]["classes"][c].get("requests_per_host")
        m[f"{c}_timeouts"] = slots[0]["classes"][c].get("request_timeouts_per_host")
        m[f"{c}_outstanding"] = slots[0]["classes"][c].get("outstanding")
    m["small_serve"] = avg(lambda s: s["classes"]["small"]["bytes_per_host"]["serve"]) if waggle else None
    series = [s["classes"]["small"]["pcap"]["mean_ip_bytes_per_100ms"] for s in slots]
    m["small_series"] = [sum(col) / len(col) for col in zip(*series)]
    return m


def arm_order(key):
    if key in ALL_ARMS:
        return ALL_ARMS.index(key)
    return len(ALL_ARMS) + ["B", "P", "BP", "oldest", "control"].index(cap_kind(key))


def cap_page(one, figures):
    """The request-cap section: capped arms against plain stale-4 and supernodes on all peers."""
    plain, sup = ("A&P", "stale-4+skip"), ("A&P", "stale-4+skip+all:supernode")
    capped = sorted((k for h, k in one if h == 3712 and cap_parts(k)), key=arm_order)
    if not capped or (3712, plain) not in one or (3712, sup) not in one:
        return ""
    p, s = one[3712, plain], one[3712, sup]
    arms = [(plain, "plain"), (sup, "sup")] + [(k, cap_kind(k)) for k in capped]
    figures["cap-p95"] = {"data": [
        {"type": "bar", "name": NAMES[k], "x": [CLASS_NAMES[c] for c in CLASSES],
         "y": [one[3712, k][f"{c}_p95"] / 1e3 for c in CLASSES], "marker": {"color": CAP_COLOURS[kind]},
         "hovertemplate": "%{x}: %{y:.2f} s<extra>" + NAMES[k] + "</extra>"} for k, kind in arms],
        "layout": {"title": {"text": f"p95 time to all 64 proofs, 3,712 hosts, slot {SLOT}", "font": {"size": 14},
                             "x": 0},
                   "barmode": "group", "yaxis": {"title": "s", "rangemode": "tozero"},
                   "legend": {"orientation": "h", "y": -0.18}, "margin": {"t": 40, "l": 60, "r": 20, "b": 120},
                   "height": 460}}
    later = lambda d: f"{abs(d) / 1e3:.2f} s {'later' if d >= 0 else 'sooner'}"
    verdicts = []
    for k in capped:
        m = one[3712, k]
        if cap_kind(k) == "control":
            worst = max(CLASSES, key=lambda c: m[f"{c}_p95"] - p[f"{c}_p95"])
            ok = m["complete"] and m[f"{worst}_p95"] - p[f"{worst}_p95"] <= RESOLVED_MS
            verdicts.append(
                f"<li><b>{html.escape(NAMES[k])}</b> (control): against plain stale-4, small hosts "
                f"{later(m['small_p95'] - p['small_p95'])}, large {later(m['large_p95'] - p['large_p95'])}, "
                f"supernodes {later(m['supernode_p95'] - p['supernode_p95'])}. "
                f"<b>{'The caps cost plain stale-4 nothing resolved' if ok else 'The caps slow plain stale-4'}</b>."
                f"</li>")
            continue
        gain = p["supernode_p95"] - m["supernode_p95"]
        cost = m["small_p95"] - p["small_p95"]
        ok = gain >= RESOLVED_MS and cost <= RESOLVED_MS and m["complete"]
        verdicts.append(
            f"<li><b>{html.escape(NAMES[k])}</b>: supernodes {later(-gain)} than plain stale-4 "
            f"({fmt_s(p['supernode_p95'])} → {fmt_s(m['supernode_p95'])} s), small hosts {later(cost)} "
            f"({fmt_s(p['small_p95'])} → {fmt_s(m['small_p95'])} s), large hosts {fmt_s(p['large_p95'])} → "
            f"{fmt_s(m['large_p95'])} s; every proof delivered: {'yes' if m['complete'] else 'no'}. "
            f"<b>{'Passes' if ok else 'Fails'}</b>.</li>")
    num = lambda v: "–" if v is None else f"{v:,.0f}"
    pct = lambda v: "–" if v is None else f"{v:.0%}"
    rows = []
    for k, _ in arms:
        m = one[3712, k]
        o = m["small_outstanding"] or {}
        rows.append(
            f"<tr><td>{html.escape(NAMES[k])}</td><td>{fmt_s(m['small_p95'])}</td><td>{fmt_s(m['large_p95'])}</td>"
            f"<td>{fmt_s(m['supernode_p95'])}</td><td>{num(m['small_req'])}</td><td>{num(m['small_timeouts'])}</td>"
            f"<td>{num(o.get('total', {}).get('mean'))}</td><td>{num(o.get('total', {}).get('p95'))}</td>"
            f"<td>{num(o.get('total', {}).get('peak_median'))}</td><td>{num(o.get('max_peer', {}).get('p95'))}</td>"
            f"<td>{fmt_mb(m['small_recv'])}</td><td>{pct(m['small_down'])}</td>"
            f"<td>{'yes' if m['complete'] else '⚠ no'}</td></tr>")
    table = ("<div class=\"table-scroll\"><table><tr><th rowspan=2>Arm</th><th colspan=3>p95 s</th>"
             "<th colspan=8>Small hosts</th><th rowspan=2>Every proof<br>delivered</th></tr>"
             "<tr><th>Small</th><th>Large</th><th>Super</th><th>Requests</th><th>Timed out</th>"
             "<th>Outst. mean</th><th>Outst. p95</th><th>Outst. peak</th><th>To one peer p95</th>"
             "<th>IP MB received</th><th>≥90% down</th></tr>" + "".join(rows) + "</table></div>")
    caps = [cap_parts(k) for k in capped if cap_kind(k) == "BP"] or [cap_parts(k) for k in capped]
    total = next((c[2] for c in caps if c[2]), None)
    per_peer = next((c[3] for c in caps if c[3]), None)
    po = p["small_outstanding"] or {}
    basis = ""
    if po:
        basis = (f" In plain stale-4, small hosts had {po['total']['p95']:,} requests outstanding at the 95th percentile "
                 f"of 100 ms samples (mean {po['total']['mean']:,.0f}, typical peak {po['total']['peak_median']:,}) "
                 f"and at most {po['max_peer']['p95']} to one peer (p95); B = {total:,} and P = {per_peer} were set "
                 f"from these.")
    return f"""
<h2>Request caps on small and large hosts</h2>
<p>Small hosts lose when supernodes announce to all peers because they request too much at once (see above). Here
small and large hosts cap their outstanding chunk requests, the ones sent and not yet answered or timed out: at most
B in total and at most P to any one peer across proofs, on top of the existing limit of one request per peer and proof.
A request stops counting at its timeout (about 0.54 s), as in Lighthouse. When the budget is short, the proofs the host
heard of first request first; a chunk a cap held back is asked for on the next 25 ms tick. Supernodes are not capped.
{basis} "Oldest proof first" is the existing rule that requests only the oldest unfinished proof of each committee,
with no cap. The control runs plain stale-4 with the caps. Outstanding requests are sampled every 100 ms (the most seen
in the interval) from the slot's first release until the host holds all 64 proofs. 3,712 hosts, slot {SLOT}, seed 42.
</p>
<div class="pickbox"><ul>{"".join(verdicts)}</ul>
<p class="caption">An arm passes when supernode p95 is at least {RESOLVED_MS / 1000:.1f} s better than plain stale-4,
small-host p95 is no more than {RESOLVED_MS / 1000:.1f} s worse than plain stale-4, and every host holds every proof.
One seed: a difference under {RESOLVED_MS / 1000:.1f} s is not resolved.</p></div>
<div class="chart" id="cap-p95"></div>
{table}
"""


def fmt_s(ms):
    return f"{ms / 1000:.2f}"


def fmt_mb(b):
    return "" if b is None else f"{b / 1e6:.2f}"


def main():
    out = Path(sys.argv[1])
    code = next((a.split("=", 1)[1] for a in sys.argv[2:] if a.startswith("--code=")), None)
    global SLOT
    SLOT = int(next((a.split("=", 1)[1] for a in sys.argv[2:] if a.startswith("--slot=")), SLOT))
    paths = [a for a in sys.argv[2:] if not a.startswith("--")]
    commit = code or subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                                    cwd=Path(__file__).parent).stdout.strip()
    runs = defaultdict(list)
    hops = {}
    for path in paths:
        for run in json.loads(Path(path).read_text()):
            key = arm_key(run)
            assert key in NAMES, f"{run['run']}: no arm {key} on this page"
            runs[run["hosts"], key].append((run["seed"], run_metrics(run), run))
            if run["hosts"] == 3712:
                hops = run["hops"]
    out.mkdir(parents=True, exist_ok=True)
    scales = (182, 3712)
    # One seed per (scale, arm) for the comparison: 42; the 182-host seed mean is shown beside it.
    one = {}
    seeds_182 = {}
    for (hosts, key), entries in runs.items():
        by_seed = {s: m for s, m, _ in entries}
        assert 42 in by_seed, f"no seed 42 for {hosts} hosts, {key}"
        one[hosts, key] = by_seed[42]
        if hosts == 182 and len(by_seed) > 1:
            seeds_182[key] = by_seed
    missing = [(h, NAMES[k]) for h in scales for k in ARMS if (h, k) not in one]
    keys = [k for k in ARMS if (3712, k) in one]
    figures = {}

    def bars(fid, metric, title, unit, scale, classes=None, note=None):
        data = []
        for hosts in scales:
            ks = [k for k in keys if (hosts, k) in one]
            data.append({"type": "bar", "name": f"{hosts:,} hosts", "x": [NAMES[k] for k in ks],
                         "y": [None if one[hosts, k][metric] is None else one[hosts, k][metric] / scale for k in ks],
                         "marker": {"color": SCALE_COLOURS[hosts]},
                         "hovertemplate": "%{x}: %{y:.2f} " + unit + f" ({hosts:,} hosts)<extra></extra>"})
        layout = {"title": {"text": title, "font": {"size": 14}, "x": 0}, "barmode": "group",
                  "yaxis": {"title": unit, "rangemode": "tozero"},
                  "legend": {"orientation": "h", "y": -0.18}, "margin": {"t": 40, "l": 60, "r": 20, "b": 70},
                  "height": 360}
        if note:
            layout["shapes"] = [{"type": "line", "xref": "paper", "x0": 0, "x1": 1, "y0": note[0], "y1": note[0],
                                 "line": {"color": "#888", "dash": "dot", "width": 1}}]
            layout["annotations"] = [{"xref": "paper", "x": 1, "y": note[0], "text": note[1], "showarrow": False,
                                      "xanchor": "right", "yanchor": "bottom", "font": {"size": 11, "color": "#666"}}]
        figures[fid] = {"data": data, "layout": layout}
        return f'<div class="chart" id="{fid}"></div>'

    timing = "".join(bars(f"p95-{c}", f"{c}_p95", f"{CLASS_NAMES[c]}: p95 time to all 64 proofs", "s", 1e3)
                     for c in CLASSES) + bars("p50-small", "small_p50", "Small: p50 time to all 64 proofs", "s", 1e3)
    uplink = "".join([
        bars("small-ip", "small_ip", "Small: IP bytes sent per slot", "MB", 1e6,
             note=(SMALL_UPLINK_BYTES_PER_SLOT / 1e6, "15 Mbit/s × 12 s")),
        bars("small-sat", "small_sat", "Small: share of 100 ms intervals at ≥90% of uplink", "share", 1),
        bars("small-ann", "small_ann", "Small: announcement bytes per slot (Waggle arms)", "MB", 1e6),
        bars("small-serve", "small_serve", "Small: served chunk bytes per slot (Waggle arms)", "MB", 1e6),
        bars("large-quic", "large_quic", "Large: QUIC stream bytes sent per slot", "MB", 1e6),
        bars("super-quic", "supernode_quic", "Supernodes: QUIC stream bytes sent per slot", "MB", 1e6)])
    # Small-host uplink over the slot at 3,712 hosts.
    data = []
    for i, k in enumerate(ARMS):
        if (3712, k) not in one:
            continue
        s = one[3712, k]["small_series"]
        data.append({"type": "scatter", "mode": "lines", "name": NAMES[k], "x": [j / 10 for j in range(len(s))],
                     "y": [v * 8 * 10 / 1e6 for v in s], "line": {"color": COLOURS[i], "width": 2, "shape": "hv"}})
    figures["series"] = {"data": data, "layout": {
        "title": {"text": f"Small hosts at 3,712 hosts: IP uplink in slot {SLOT}, mean over captured hosts",
                  "font": {"size": 14}, "x": 0},
        "xaxis": {"title": "s after the slot's first release"}, "yaxis": {"title": "Mbit/s (100 ms buckets)",
                                                                           "rangemode": "tozero"},
        "shapes": [{"type": "line", "xref": "paper", "x0": 0, "x1": 1, "y0": 15, "y1": 15,
                    "line": {"color": "#888", "dash": "dot", "width": 1}}],
        "legend": {"orientation": "h", "y": -0.2}, "margin": {"t": 40, "l": 60, "r": 20, "b": 80}, "height": 400}}

    def cell(v, f=fmt_s):
        return "<td>–</td>" if v is None else f"<td>{f(v)}</td>"

    def table():
        head = ("<tr><th rowspan=2>Arm</th><th rowspan=2>Hosts</th><th colspan=5>Small</th><th colspan=2>Large</th>"
                f"<th colspan=2>Supernodes</th><th rowspan=2>Slot {SLOT}<br>complete</th></tr>"
                "<tr><th>p50 s</th><th>p95 s</th><th>IP MB</th><th>≥90% up</th><th>ann. MB</th>"
                "<th>p95 s</th><th>QUIC MB</th><th>p95 s</th><th>QUIC MB</th></tr>")
        body = []
        for k in keys:
            for hosts in scales:
                if (hosts, k) not in one:
                    continue
                m = one[hosts, k]
                extra = ""
                if hosts == 182 and k in seeds_182:
                    vals = [v["small_p95"] for v in seeds_182[k].values()]
                    extra = (f' <span class="rng">({len(vals)} seeds: {fmt_s(min(vals))}–{fmt_s(max(vals))})</span>')
                body.append(f'<tr class="s{hosts}"><td>{html.escape(NAMES[k]) if hosts == 182 else ""}</td>'
                            f"<td>{hosts:,}</td>{cell(m['small_p50'])}<td>{fmt_s(m['small_p95'])}{extra}</td>"
                            f"{cell(m['small_ip'], fmt_mb)}<td>{m['small_sat']:.0%}</td>{cell(m['small_ann'], fmt_mb)}"
                            f"{cell(m['large_p95'])}{cell(m['large_quic'], fmt_mb)}"
                            f"{cell(m['supernode_p95'])}{cell(m['supernode_quic'], fmt_mb)}"
                            f"<td>{'yes' if m['complete'] else '⚠ no'}</td></tr>")
        return f'<div class="table-scroll"><table>{head}{"".join(body)}</table></div>'

    # Ranking at 3,712 hosts by small-host p95, with gaps under RESOLVED_MS marked.
    ranked = sorted(keys, key=lambda k: one[3712, k]["small_p95"])
    rank_items = []
    for i, k in enumerate(ranked):
        gap = "" if i == 0 else one[3712, k]["small_p95"] - one[3712, ranked[i - 1]]["small_p95"]
        note = "" if i == 0 else (f" (+{gap / 1000:.2f} s" + (", not resolved by one seed)" if gap < RESOLVED_MS
                                                                else ")"))
        rank_items.append(f"<li><b>{html.escape(NAMES[k])}</b>: {fmt_s(one[3712, k]['small_p95'])} s, "
                          f"{fmt_mb(one[3712, k]['small_ip'])} MB sent{note}</li>")
    s4, s6 = ("A&P", "stale-4+skip"), ("A&P", "stale-6+skip")
    verdict = ""
    if (3712, s4) in one and (3712, s6) in one and (182, s4) in one and (182, s6) in one:
        g3 = one[3712, s6]["small_p95"] - one[3712, s4]["small_p95"]
        g1 = one[182, s6]["small_p95"] - one[182, s4]["small_p95"]
        b3 = one[3712, s4]["small_ip"] - one[3712, s6]["small_ip"]
        word = ("holds" if g3 >= RESOLVED_MS else "is not resolved by one seed" if g3 > -RESOLVED_MS else "reverses")
        verdict = (f"<p><b>Stale-4 against stale-6:</b> small hosts reach all 64 proofs {abs(g3) / 1000:.2f} s "
                   f"{'sooner' if g3 >= 0 else 'later'} with stale-4 at 3,712 hosts (182 hosts, seed 42: "
                   f"{abs(g1) / 1000:.2f} s {'sooner' if g1 >= 0 else 'later'}), sending {abs(b3) / 1e6:.2f} MB "
                   f"{'more' if b3 >= 0 else 'less'} per slot. "
                   f"The 182-host result {word} at 3,712 hosts.</p>")
    hop_line = ""
    if hops:
        hop_line = ("Hop distance from a proof's producer, share of (host, proof) pairs: "
                    + "; ".join(f"{CLASS_NAMES[c].split(' (')[0].lower()} "
                                + ", ".join(f"{float(v):.1%} at {d}" for d, v in hops[c].items() if d != "0" and v >= 0.0005)
                                for c in CLASSES) + ".")
    warn = ""
    if missing:
        warn += "<p><b>Missing runs</b>: " + ", ".join(f"{n} on {h:,} hosts" for h, n in missing) + ".</p>"
    incomplete = [(h, k) for (h, k), m in one.items() if not m["complete"]]
    if incomplete:
        def detail(m):
            return ", ".join(f"{m[c + '_missing'][0]} {c}" for c in CLASSES if m[c + "_missing"][0])
        warn += (f"<p><b>Hosts that did not hold all 64 slot-{SLOT} proofs when the 3,712-host runs ended</b> "
                 f"(12.8 s after the slot's first release): "
                 + "; ".join(f"{html.escape(NAMES[k])} on {h:,} hosts ({detail(one[h, k])})"
                             for h, k in sorted(incomplete, key=lambda e: arm_order(e[1])))
                 + ". Their times count as later than every host that did.</p>")
    with (out / "scale.csv").open("w", newline="") as handle:
        writer = csv.writer(handle)
        cols = ["small_p50", "small_p95", "small_ip", "small_sat", "small_ann", "small_serve", "large_p50", "large_p95",
                "large_quic", "supernode_p50", "supernode_p95", "supernode_quic", "complete"]
        writer.writerow(["arm", "hosts", "seed", *cols])
        for (hosts, k), entries in sorted(runs.items(), key=lambda e: (e[0][0], arm_order(e[0][1]))):
            for seed, m, _ in sorted(entries, key=lambda e: e[0]):
                writer.writerow([NAMES[k], hosts, seed, *[m[c] for c in cols]])
    ann_line = ""
    all_peers = ("A&P", "skip")
    if (3712, all_peers) in one and (3712, s4) in one and (3712, s6) in one:
        ann_line = (f"At 3,712 hosts in slot {SLOT}, a small host sent {fmt_mb(one[3712, all_peers]['small_ann'])} MB of "
                    f"announcements with all peers, {fmt_mb(one[3712, s6]['small_ann'])} MB with stale-6 and "
                    f"{fmt_mb(one[3712, s4]['small_ann'])} MB with stale-4, out of a 15 Mbit/s uplink's "
                    f"{SMALL_UPLINK_BYTES_PER_SLOT / 1e6:.1f} MB per 12 s slot. ")
    sup_section = ""
    pc = one[3712, keys[0]]["small_pcaps"] if keys else 0
    sup_keys = [k for k in SUP_ARMS if (3712, k) in one]
    if any("all:" in k[1] for k in sup_keys):
        data = []
        for i, k in enumerate(SUP_ARMS):
            if (3712, k) in one:
                data.append({"type": "bar", "name": NAMES[k], "x": [CLASS_NAMES[c] for c in CLASSES],
                             "y": [one[3712, k][f"{c}_p95"] / 1e3 for c in CLASSES],
                             "marker": {"color": SUP_COLOURS[i]},
                             "hovertemplate": "%{x}: %{y:.2f} s<extra>" + NAMES[k] + "</extra>"})
        figures["sup-p95"] = {"data": data, "layout": {
            "title": {"text": f"p95 time to all 64 proofs, 3,712 hosts, slot {SLOT}", "font": {"size": 14}, "x": 0},
            "barmode": "group", "yaxis": {"title": "s", "rangemode": "tozero"},
            "legend": {"orientation": "h", "y": -0.18}, "margin": {"t": 40, "l": 60, "r": 20, "b": 90}, "height": 420}}
        verdicts = []
        for n in (4, 6):
            plain, mixed = ("A&P", f"stale-{n}+skip"), ("A&P", f"stale-{n}+skip+all:supernode")
            if (3712, plain) not in one or (3712, mixed) not in one:
                continue
            p, m = one[3712, plain], one[3712, mixed]
            gain = p["supernode_p95"] - m["supernode_p95"]
            cost = m["small_p95"] - p["small_p95"]
            holds = gain >= RESOLVED_MS and cost <= RESOLVED_MS and m["complete"]
            verdicts.append(
                f"<li><b>Stale-{n}</b>: supernodes {abs(gain) / 1e3:.2f} s {'sooner' if gain >= 0 else 'later'} "
                f"({fmt_s(p['supernode_p95'])} → {fmt_s(m['supernode_p95'])} s), small hosts {abs(cost) / 1e3:.2f} s "
                f"{'later' if cost >= 0 else 'sooner'} ({fmt_s(p['small_p95'])} → {fmt_s(m['small_p95'])} s), large hosts "
                f"{fmt_s(p['large_p95'])} → {fmt_s(m['large_p95'])} s; every proof delivered: "
                f"{'yes' if m['complete'] else 'no'}. <b>{'The theory holds' if holds else 'The theory does not hold'}"
                f"</b> by the rule below.</li>")
        rows = []
        for k in sup_keys:
            m = one[3712, k]
            pct = lambda v: "–" if v is None else f"{v:.0%}"
            rows.append(f"<tr><td>{html.escape(NAMES[k])}</td><td>{fmt_s(m['small_p95'])}</td>"
                        f"<td>{fmt_s(m['large_p95'])}</td><td>{fmt_s(m['supernode_p95'])}</td>"
                        f"<td>{fmt_mb(m['small_ip'])}</td><td>{pct(m['small_sat'])}</td>"
                        f"<td>{fmt_mb(m['small_recv'])}</td><td>{pct(m['small_down'])}</td>"
                        f"<td>{fmt_mb(m['supernode_quic'])}</td><td>{fmt_mb(m['supernode_annhdr'])}</td>"
                        f"<td>{'yes' if m['complete'] else '⚠ no'}</td></tr>")
        sup_table = ("<div class=\"table-scroll\"><table><tr><th rowspan=2>Arm</th><th colspan=3>p95 s</th>"
                     "<th colspan=4>Small hosts</th><th colspan=2>Supernodes, MB sent</th><th rowspan=2>Every proof<br>"
                     "delivered</th></tr><tr><th>Small</th><th>Large</th><th>Super</th><th>IP MB sent</th>"
                     "<th>≥90% up</th><th>IP MB received</th><th>≥90% down</th><th>QUIC</th>"
                     "<th>Ann. + header</th></tr>" + "".join(rows) + "</table></div>")
        why = ""
        p4, m4 = one.get((3712, ("A&P", "stale-4+skip"))), one.get((3712, ("A&P", "stale-4+skip+all:supernode")))
        ap = one.get((3712, ("A&P", "skip")))
        if p4 and m4 and ap and m4["small_timeouts"] is not None and p4["small_timeouts"] is not None:
            why = f"""<p><b>Why small hosts lose.</b> Not their uplink: it is at 90% or more in
{m4['small_sat']:.0%} of 100 ms intervals with supernodes on all peers, against {p4['small_sat']:.0%} with stale-4.
Their downlink fills instead ({fmt_mb(m4['small_recv'])} MB received in the 12 s against {fmt_mb(p4['small_recv'])} MB;
at 90% or more in {m4['small_down']:.0%} of intervals against {p4['small_down']:.0%}). A host pulls each missing chunk
from a peer that announced it, one outstanding request per peer and proof, and sends a request again after about 0.54 s
without the chunk. Told by about 140 supernode peers at once, a small host asks for most of its missing chunks at once:
64 proofs of 174.6 KB is 11 MB, more than 1.7 s of a 50 Mbit/s downlink, so replies queue past the timeout, the chunks
are asked for again elsewhere, and both copies arrive. Per small host: {m4['small_req']:,.0f} requests, of which
{m4['small_timeouts']:,.0f} timed out, for 4,096 chunks needed; with stale-4 {p4['small_req']:,.0f} and
{p4['small_timeouts']:,.0f}; with all peers announcing to all peers {ap['small_req']:,.0f} and {ap['small_timeouts']:,.0f}.
Under stale-N a host hears of holders a few at a time, which paces its requests. The same overload, not the small hosts'
own announcements, is most of why all peers is slow for small hosts.</p>"""
        sup_section = f"""
<h2>Supernodes announce to all peers</h2>
<p>The theory: supernodes have a 1 Gbit/s uplink, so they can announce to every peer (still skipping peers known to hold
all 64 chunks, EIP-8529) without hurting themselves, while large and small hosts keep stale-N. Supernodes should then
learn where chunks are about as fast as with all peers, and small hosts keep the light uplink of stale-N. Here the
2,590 supernodes announce to all peers and the 1,122 other hosts use stale-4 or stale-6, each against the run where every
host uses that stale rule and the run where every host announces to all peers. 3,712 hosts, slot {SLOT}, seed 42.</p>
<div class="pickbox"><ul>{"".join(verdicts)}</ul>
<p class="caption">The theory holds when supernode p95 improves by at least {RESOLVED_MS / 1000:.1f} s, small-host p95 is
no more than {RESOLVED_MS / 1000:.1f} s worse, and every host holds every proof. One seed: a difference under
{RESOLVED_MS / 1000:.1f} s is not resolved.</p></div>
<div class="chart" id="sup-p95"></div>
<p class="caption">Small hosts' bytes from packet captures of {pc} small hosts, over the 12 s from the slot's first
release; ≥90% up/down: share of 100 ms intervals at 90% or more of the 15 Mbit/s uplink or 50 Mbit/s downlink.
Supernodes: QUIC stream bytes sent, and the part that is announcements and chunk headers (WOOF counters).</p>
{sup_table}
{why}
"""
    cap_section = cap_page(one, figures)
    figures_json = json.dumps(figures).replace("</", "<\\/")
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Proof transports on a pq-devnet-2-shaped network at 3,712 hosts</title>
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
td:first-child {{ text-align: left; font-weight: 600; }}
th {{ background: #f6f6f6; font-weight: 600; text-align: center; }}
tr.s3712 td {{ background: #f4f8fd; }}
.rng {{ color: #888; font-size: 11.5px; font-weight: 400; }}
.pickbox {{ border: 1px solid #2a78d6; border-radius: 6px; padding: 10px 16px; background: #f4f8fd; }}
code {{ background: #f3f3f3; padding: 1px 4px; border-radius: 3px; font-size: 13px; }}
ul {{ padding-left: 22px; }}
</style></head><body>
<h1>Proof transports on a pq-devnet-2-shaped network at 3,712 hosts</h1>
<p class="lead">leansim in Shadow, proof traffic only (no attestations), one seed (42). The pq-devnet-2 classes scaled
×20.4: 2,590 supernodes (1 Gbit/s), 612 large hosts (50 Mbit/s up, 100 down), 510 small hosts (15 Mbit/s up, 50 down),
200 random peers per host (100 dialled, 100 accepted). Next to each arm: the same arm on the
182-host devnet shape (full mesh, 181 peers). Each slot 64 proofs of 174,600 B, released 7.2–9.0 s into the slot.
All numbers are from slot {SLOT} alone, on both sizes.</p>

<h2>What stale-N is</h2>
<p>In announce and pull (A&amp;P), a proof's producer pushes each of its 64 chunks to 2 peers; every other copy moves by
pull. A host tells its peers which chunks of a proof it holds (its <code>have</code>, one bit per chunk), and a peer
requests the chunks it lacks from hosts that announced them. The arms differ only in whom a host tells, and when:</p>
<ul>
<li><b>All peers</b>: at most 50 ms after a host gets new chunks of a proof, it announces its current <code>have</code>
to every peer. Each new chunk changes <code>have</code>, so a host repeats this many times per proof, each time to all
200 peers.</li>
<li><b>Stale-N</b>: a peer is <i>stale</i> for a proof when the last <code>have</code> this host told it differs from
the current one. Every 50 ms, for each proof, the host announces to at most N stale peers, going round its peers in a
fixed order that starts at a random peer for each proof and continues where the last round stopped. It goes quiet once
no peer is stale; a new chunk makes every peer stale again and the rounds resume. One full pass over 200 peers takes 50
rounds (2.5 s) at N = 4 and 34 rounds (1.7 s) at N = 6.</li>
</ul>
<p>In both, a relay waits up to 50 ms after its first chunk of a proof before announcing; producers, and peers that have
just connected, are told at once. Under EIP-8529's rule, on in every Waggle arm here, a host sends no announcement to a
peer it knows holds all 64 chunks, and with stale-N such a peer does not count toward N.</p>
<p>Why it matters: {ann_line}Peers still learn of every holder, only later and spread over time. Hearing of holders a
few at a time also keeps a host from requesting all its missing chunks at once, which on a 50 Mbit/s downlink makes
replies outlast the request timeout (see "Supernodes announce to all peers"). N = 4 at 50 ms was the pick of the 182-host sweep (12 values of N ×
4 intervals × 3 seeds); stale-6 is the rule used before the sweep.</p>

<h2>Result</h2>
<div class="pickbox">
<p>Small-host p95 time to all 64 proofs at 3,712 hosts, fastest first:</p>
<ol>{"".join(rank_items)}</ol>
{verdict}
<p class="caption">One seed: a gap under {RESOLVED_MS / 1000:.1f} s is not called a ranking (on 182 hosts, seeds moved
small-host p95 by about 0.1 s).</p></div>
{warn}
{sup_section}
{cap_section}
<h2>Time to all 64 proofs</h2>
<p class="caption">Slot {SLOT}: the time after the slot's first release at which a host held all 4 proofs of
all 16 committees, as a percentile over the class's hosts. The slot ends 4.8 s after the first release.</p>
<div class="grid">{timing}</div>

<h2>Uplink</h2>
<p class="caption">Per host, slot {SLOT}. Small hosts: IP bytes from packet captures of {pc} randomly
drawn small hosts at 3,712 hosts (all 25 at 182). Large hosts and supernodes: bytes written to QUIC streams (no
captures). Announcement and served-chunk bytes are WOOF counters, which GossipSub does not have.</p>
<div class="grid">{uplink}</div>
<div class="chart" id="series"></div>

<h2>All numbers</h2>
<p class="caption">Seed 42 on both network sizes; the 182-host stale-N rows also give the range of the sweep's seeds.
IP MB: small hosts' IP bytes sent per slot; ≥90% up: share of 100 ms intervals at 90% or more of the 15 Mbit/s uplink.
Also in <code>scale.csv</code>.</p>
{table()}

<h2>Method and limits</h2>
<ul>
<li>leansim, {html.escape(commit)}. QUIC idle timeout 300 s in every arm. Every run passes the gate's other checks:
each host keeps all its peers in every slot, and on Waggle arms the per-type WOOF bytes equal the QUIC stream bytes.
Hosts that missed proofs are listed under the result.</li>
<li>Network: hosts of a class keep the devnet's regions and latencies (ethshadow's location latencies plus the class's
added latency at each end). The 200-peer graph is random: {hop_line} On 182 hosts every host is one hop from every
producer.</li>
<li>Waggle arms: EIP-8529's rule (no announcement to a peer known to hold every chunk) on in all four; Lighthouse's rule of
not pushing a chunk back to the peer it came from on. WOOF: producers push to 2 peers, relays push for 250 ms, requests
after 100 ms. A&amp;P: producers push to 2 peers, no relay push, requests at once. Stale-N as described at the top.</li>
<li>GossipSub: one 174,600 B message per proof, Lighthouse's default network load: mesh 5 (3–10), outbound minimum 2,
heartbeat 1 s, no flood publish, IDONTWANT above 1,000 B. Differences from Lighthouse: <code>gossip_lazy</code> stays
at libp2p's 6 (Lighthouse 3), <code>history_length</code> at libp2p's 5 heartbeats (Lighthouse 12), and messages are
signed (Lighthouse: anonymous).</li>
<li>One seed per arm and size; the seed also picks which hosts produce proofs each slot. Nearly all producers
are supernodes, as on the devnet.</li>
<li>Each 3,712-host run has 2 slots (35 s simulated), because each host keeps every proof it has seen (about 18 MiB per
host per slot) and 6 slots would need about 520 GiB. Only slot {SLOT} is reported, on both sizes: the first slot carries
start-up effects. Memory: about 140 GiB with all connections up, then about 63 GiB more per slot in
the stale arms (each host keeps every proof's chunks and per-peer state). Peaks: stale-4 271 GiB, stale-6 274, A&amp;P all
peers 308, GossipSub 146, WOOF 393 (WOOF ran under its own 420 GiB cap; the others under 330 GiB).</li>
<li>Not modelled: attestation traffic, proving and verification CPU time, churn, peer scoring. A simulator with
Lighthouse's message sizes, not a measurement of Lighthouse.</li>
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
    for k in ranked:
        print(NAMES[k], fmt_s(one[3712, k]["small_p95"]), fmt_mb(one[3712, k]["small_ip"]))


if __name__ == "__main__":
    main()
