"""Build ../staggered-proofs-report.html and ../staggered-proofs-data.json from
staggered-rows.json and staggered-template.html. Style and chart helpers are copied from
../proof-propagation-report.html so both pages look the same. Every number in the prose is
computed here, and every qualitative claim is asserted against the rows.

    python3 leansim-html/reports/build/build_staggered.py
"""
import json
import re
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parent
rows = {r["key"]: r for r in json.loads((HERE / "staggered-rows.json").read_text())["rows"]}
fault_doc = json.loads((HERE / "faults-rows.json").read_text())
fault_rows = {(r["faults"], r["key"]): r for r in fault_doc["rows"]}
proof_page = (OUT / "proof-propagation-report.html").read_text()

LABEL = {
    "woof": "WOOF as is",
    "segmented": "Segmented announce and pull",
    "segmented_ordered": "Segmented announce and pull, ordered requests",
    "ap_waggle": "Announce and pull on Waggle",
    "woof_requests_ordered": "WOOF, requests ordered (section 2 only)",
    "woof_both_ordered": "WOOF, requests and pushes ordered",
}
COLOR = {"woof": "#009E73", "woof_both_ordered": "#E69F00", "segmented": "#0072B2", "segmented_ordered": "#8e5ea2",
         "ap_waggle": "#56B4E9"}
TABLE = ["woof", "woof_both_ordered", "segmented", "segmented_ordered", "ap_waggle"]
FLAGS = {
    "woof": "--modes waggle",
    "woof_requests_ordered": "--modes waggle --waggle-oldest-first",
    "woof_both_ordered": "--modes waggle --waggle-oldest-first --waggle-ordered-pushes",
    "segmented": "--modes waggle --waggle-ordered-pushes --waggle-push-window-ms 0 --waggle-request-delay-ms 0",
    "segmented_ordered": "--modes waggle --waggle-oldest-first --waggle-ordered-pushes --waggle-push-window-ms 0 "
                         "--waggle-request-delay-ms 0",
    "ap_waggle": "--modes announce_pull_waggle",
}
CHUNKS = 64
SIGNATURE_BYTES = 2400

# --- Matched runs: same network, connections and producers; complete delivery; staggered schedule.
for key, r in rows.items():
    assert r["topology"] == rows["woof"]["topology"] and r["roster"] == rows["woof"]["roster"], key
    assert r["nodes"] == r["ready"] == 3713 and r["proofs"] == 64 and r["proof_bytes"] == 200000, key
    assert r["deliveries"][0] == r["deliveries"][1], key
    assert all(r["held_k"][str(k)]["hosts"] == 3713 for k in range(1, 5)), key
    s = r["settings"]
    assert (s["aggregator_delay_ms"], s["release_ms"], s["slot_ms"], s["rounds"], s["chunks"]) == (600, 10200, 12000, 2, CHUNKS), key
    expected = {"woof": {}, "woof_requests_ordered": {"waggle_oldest_first": True},
                "woof_both_ordered": {"waggle_oldest_first": True, "waggle_ordered_pushes": True},
                "segmented": {"waggle_ordered_pushes": True, "waggle_push_window_ms": 0, "waggle_request_delay_ms": 0},
                "segmented_ordered": {"waggle_oldest_first": True, "waggle_ordered_pushes": True,
                                      "waggle_push_window_ms": 0, "waggle_request_delay_ms": 0},
                "ap_waggle": {}}[key]
    assert {k: v for k, v in s.items() if k.startswith("waggle_")} == expected, (key, s)
    assert s["mode"] == ("announce_pull_waggle" if key == "ap_waggle" else "waggle"), key


def sec(ms):
    """Seconds with two decimals, rounded half up from integer ms (what the table shows)."""
    return Decimal(ms) / 1000


def s2(ms):
    return sec(ms).quantize(Decimal("0.01"), ROUND_HALF_UP)


def p95(key, k):
    return rows[key]["held_k"][str(k)]["p95_ms"]


def last(key):
    return rows[key]["held_k"]["4"]["last_ms"]


def mb(key):
    return rows[key]["mean_sent_bytes"] / 1e6


def mb1(key):
    return Decimal(str(mb(key))).quantize(Decimal("0.1"), ROUND_HALF_UP)


def held_pieces(key):
    r = rows[key]
    return (r["nodes"] - 1) * r["proofs"] * CHUNKS  # every host but the producer, every proof


def msgs_per_piece(key):
    w = rows[key]["woof_push"]
    return (w["pushes"] + w["replies"]) / held_pieces(key)


def sig_share(key):
    r = rows[key]
    return r["chunks_signed"] * SIGNATURE_BYTES / (r["mean_sent_bytes"] * r["nodes"])


V = {}
SEG = ("segmented", "segmented_ordered")

# Summary: a segmented row is the best at every k and for the last host.
for k in range(1, 5):
    best = min(TABLE, key=lambda a: p95(a, k))
    assert best in SEG, (k, best)
assert min(TABLE, key=last) == "segmented"
assert min(TABLE, key=lambda a: p95(a, 1)) == "segmented_ordered"
assert min(TABLE, key=lambda a: p95(a, 2)) == "segmented_ordered"
assert min(TABLE, key=lambda a: p95(a, 3)) == "segmented"
assert min(TABLE, key=lambda a: p95(a, 4)) == "segmented"
V["seg_o_k1"] = s2(p95("segmented_ordered", 1))
V["seg_k4"] = s2(p95("segmented", 4))
V["seg_last"] = s2(last("segmented"))
V["seg_o_last"] = s2(last("segmented_ordered"))
lo, hi = sorted([mb1("segmented"), mb1("segmented_ordered")])
V["seg_mb_range"] = f"{lo} to {hi}"
# "about a third less than WOOF", "a fifth more than announce and pull", for both segmented rows.
for key in SEG:
    assert 0.30 <= 1 - mb(key) / mb("woof") <= 0.36, key
    assert 0.18 <= mb(key) / mb("ap_waggle") - 1 <= 0.24, key
V["seg_vs_woof_mb"] = "about a third"
V["seg_vs_ap_mb"] = "a fifth"

# Section 2: the ordering steps on WOOF.
for name, key in (("woof", "woof"), ("woof_ro", "woof_requests_ordered"), ("woof_bo", "woof_both_ordered")):
    V[f"{name}_k1"] = s2(p95(key, 1))
    V[f"{name}_k4"] = s2(p95(key, 4))
    V[f"{name}_last"] = s2(last(key))
assert p95("woof", 1) > p95("woof_requests_ordered", 1) > p95("woof_both_ordered", 1)
assert p95("woof", 4) < p95("woof_requests_ordered", 4) < p95("woof_both_ordered", 4)
assert last("woof") < min(last("woof_requests_ordered"), last("woof_both_ordered"))
V["ap_last"] = s2(last("ap_waggle"))

# Section 3: segmented (unordered) ahead of WOOF and A&P at every k; differences of the shown values.
for other, name in (("woof", "seg_vs_woof_k"), ("ap_waggle", "seg_vs_ap_k")):
    diffs = [s2(p95(other, k)) - s2(p95("segmented", k)) for k in range(1, 5)]
    assert all(d > 0 for d in diffs), (other, diffs)
    V[name] = " / ".join(str(d) for d in diffs)
assert last("segmented") < last("woof") < last("ap_waggle")
# Ordering requests: faster for k = 1, 2, slower for k = 3, 4 and the last host.
gains = [s2(p95("segmented", k)) - s2(p95("segmented_ordered", k)) for k in (1, 2)]
costs = [s2(p95("segmented_ordered", k)) - s2(p95("segmented", k)) for k in (3, 4)]
assert all(g > 0 for g in gains) and all(c > 0 for c in costs) and last("segmented_ordered") > last("segmented")
V["ord_gain_k1"], V["ord_gain_k2"] = gains
V["ord_cost_k3"], V["ord_cost_k4"] = costs
# Pushes: only the producers push, each piece to two peers.
for key in SEG:
    w = rows[key]["woof_push"]
    assert w["pushes"] == rows[key]["proofs"] * CHUNKS * 2, key
    assert sum(w["pushed_to_relay"][1:]) == 0 and w["pushed_to_relay"][0] == held_pieces(key), key
V["seg_pushes"] = f"{rows['segmented']['woof_push']['pushes']:,}"
V["seg_msgs"] = f"{msgs_per_piece('segmented'):.2f}"
V["woof_msgs"] = f"{msgs_per_piece('woof'):.2f}"
assert msgs_per_piece("segmented") < 1.02 and msgs_per_piece("woof") > 1.4
V["woof_bo_msgs"] = f"{msgs_per_piece('woof_both_ordered'):.2f}"
assert msgs_per_piece("woof_both_ordered") > 1.3
# Both sides with ordered requests: segmented (ordered) against WOOF with ordered requests and pushes.
d_bo = [s2(p95("woof_both_ordered", k)) - s2(p95("segmented_ordered", k)) for k in range(1, 5)]
assert all(d > 0 for d in d_bo), d_bo
V["seg_o_vs_bo_k"] = " / ".join(str(d) for d in d_bo)
assert last("segmented_ordered") > last("woof_both_ordered")
V["seg_o_vs_bo_last"] = s2(last("segmented_ordered")) - s2(last("woof_both_ordered"))
V["woof_bo_mb"] = mb1("woof_both_ordered")
V["seg_o_mb"] = mb1("segmented_ordered")
V["n_rows"] = "five"
assert len(TABLE) == 5
V["seg_sig"] = f"{100 * sig_share('segmented'):.1f}"
V["woof_sig"] = f"{100 * sig_share('woof'):.1f}"
assert rows["ap_waggle"]["chunks_signed"] in (0, None)

# Table, charts, appendix.
cells = []
for key in TABLE:
    vals = [s2(p95(key, k)) for k in range(1, 5)] + [s2(last(key)), mb1(key)]
    cells.append(f'<tr><td><i class="sw" style="background:{COLOR[key]}"></i>{LABEL[key]}</td>'
                 + "".join(f"<td>{v}</td>" for v in vals) + "</tr>")
V["table_rows"] = "\n".join(cells)
V["chart_k"] = json.dumps([{"name": "", "color": COLOR[k], "values": [float(s2(p95(k, i))) for i in range(1, 5)]}
                           for k in TABLE])
assert all(1 <= p95(k, i) / 1000 <= 4.5 for k in TABLE for i in range(1, 5)), "chart axis is 1 to 4.5 s"
SHORT = {"woof": "WOOF as is", "woof_both_ordered": "WOOF, ordered", "segmented": "segmented",
         "segmented_ordered": "segmented, ordered", "ap_waggle": "announce and pull"}
V["chart_mb"] = json.dumps([{"label": SHORT[k],
                             "value": float(mb1(k)), "color": COLOR[k]} for k in TABLE])
app = []
for key in ("woof", "woof_both_ordered", "segmented", "segmented_ordered", "ap_waggle", "woof_requests_ordered"):
    r = rows[key]
    app.append(f"<tr><td>{LABEL[key]}</td><td><code>{FLAGS[key]}</code></td><td><code>{r['commit'][:7]}</code></td>"
               f"<td><code>{r['binary'][:16]}…</code></td></tr>")
V["appendix_rows"] = "\n".join(app)

# Section 4: 1% of hosts withholding or crashing. Times are over the hosts that do neither.
FAULTS = ("withholding", "crashing")
assert set(fault_rows) == {(f, k) for f in FAULTS for k in TABLE} | {("none", "ap_waggle")}
HONEST = 3713 - 38
assert len({(r["commit"], r["binary"]) for r in fault_rows.values()}) == 1  # one build ran them all
for (fault, key), r in fault_rows.items():
    if fault == "none":
        assert r["faulty_hosts"] == 0 and r["hosts_measured"] == 3713 and r["deliveries"][0] == r["deliveries"][1]
        continue
    # 38 hosts are 1% of 3,713 rounded up; every other host held all four proofs of every committee.
    assert r["faulty_hosts"] == 38 == -(-3713 // 100) and r["hosts_measured"] == HONEST == 3675, (fault, key)
    assert all(r["held_k"][str(k)]["hosts"] == HONEST for k in range(1, 5)), (fault, key)
    summary = r["fault_summary"]
    assert summary["honest_hosts"] == HONEST and (summary["withholders"], summary["crashing"]) == ((38, 0) if fault == "withholding" else (0, 38))
    if fault == "crashing":
        # Crash 1 s after position 0's broadcast (22.2 s into the run); peers held the connections about 10 s.
        assert summary["crash_ms"] == 23200 == rows[key]["release_ms"] + 1000 and summary["crash_logged_ms"] == [23200, 23200]
        assert 9900 <= summary["connection_kept_ms_p50"] <= 10200 and summary["connection_kept_ms_min"] > 9000, (key, summary)


def fault_free(key):
    """The row without faults that a fault row is compared with: for announce and pull, the 1 s rerun."""
    return fault_rows[("none", key)] if key == "ap_waggle" else rows[key]


def fault_mb(r):
    return r["mb_sent_per_host"] if "mb_sent_per_host" in r else r["mean_sent_bytes"] / 1e6


fault_cells, rises = [], []
for key in TABLE:
    free = fault_free(key)
    vals = []
    for r in [free] + [fault_rows[(f, key)] for f in FAULTS]:
        vals += [s2(r["held_k"]["1"]["p95_ms"]), s2(r["held_k"]["4"]["p95_ms"])]
        assert abs(fault_mb(r) / fault_mb(free) - 1) < 0.03, (key, fault_mb(r), fault_mb(free))
        rises += [s2(r["held_k"][str(k)]["p95_ms"]) - s2(free["held_k"][str(k)]["p95_ms"]) for k in range(1, 5)]
    label = LABEL[key] + (", 1 s timeout" if key == "ap_waggle" else "")
    fault_cells.append(f'<tr><td><i class="sw" style="background:{COLOR[key]}"></i>{label}</td>'
                       + "".join(('<td class="g">' if i % 2 == 0 else "<td>") + f"{v}</td>" for i, v in enumerate(vals)) + "</tr>")
V["fault_table_rows"] = "\n".join(fault_cells)
V["fault_max_rise"] = max(rises)  # over one to four proofs, both kinds of fault
assert Decimal("0.4") < max(rises) < Decimal("0.6")
# The 1 s timeout row without faults is not section 3's row (10 s timeout).
assert fault_rows[("none", "ap_waggle")]["held_k"]["4"]["p95_ms"] != p95("ap_waggle", 4)
V["fault_commit"] = fault_rows[("none", "ap_waggle")]["commit"][:7]
V["fault_binary"] = fault_rows[("none", "ap_waggle")]["binary"][:16]
assert rows["segmented"]["commit"] == rows["segmented_ordered"]["commit"]
V["commit_short"] = rows["segmented"]["commit"][:7]
V["updated"] = "3 December 2026"

style_match = re.search(r"<style>.*?</style>", proof_page, re.S)
assert style_match
style = style_match.group(0)
helpers = proof_page[proof_page.index("function hbar"):proof_page.index("\n\n\nfunction vstack")]
assert helpers.count("function lines(") == 1 and helpers.count("function hbar(") == 1
V["style"] = style
V["helpers"] = helpers

page = (HERE / "staggered-template.html").read_text()
names = set(re.findall(r"\{\{(\w+)\}\}", page))
assert names == set(V), (names - set(V), set(V) - names)
page = re.sub(r"\{\{(\w+)\}\}", lambda m: str(V[m.group(1)]), page)
assert "{{" not in page
(OUT / "staggered-proofs-report.html").write_text(page)

data = {
    "description": "Staggered committee proofs (pq spec, 0.6 s apart): seed 42, 3,713 hosts, second release. "
                   "held_k[k].p95_ms = ms from position 0's broadcast until 95% of hosts hold k proofs of every "
                   "committee; held_k['4'].last_ms = last host; mean_sent_bytes = QUIC stream bytes per host.",
    "rows": [{"key": k, "label": LABEL[k], "flags": FLAGS[k], **{f: rows[k][f] for f in (
        "commit", "binary", "topology", "roster", "settings", "nodes", "proofs", "proof_bytes", "deliveries",
        "held_k", "mean_sent_bytes", "chunks_signed", "chunks_unsigned", "woof_push")}} for k in LABEL],
    "fault_rows_description": fault_doc["source"],
    "fault_rows": [{"label": LABEL[r["key"]], **r} for r in fault_doc["rows"]],
}
(OUT / "staggered-proofs-data.json").write_text(json.dumps(data, indent=1) + "\n")
print("wrote", OUT / "staggered-proofs-report.html", len(page), "bytes")
for k in TABLE:
    print(f"{LABEL[k]:48s}", [str(s2(p95(k, i))) for i in range(1, 5)], s2(last(k)), mb1(k))
print({k: v for k, v in V.items() if k not in ("style", "helpers", "table_rows", "appendix_rows", "chart_k", "chart_mb")})
