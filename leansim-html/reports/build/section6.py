#!/usr/bin/env python3
"""Add section 6 (announce and pull on Waggle) to the proof propagation report.

Base: the report and data file as merged in 30024b3 (sections 1-8, section 5 staggered).
Inputs, all audited on p2psims (feature/waggle-announce-pull, c513d26):
  waggle-pull-rows.json   staggered schedule, by collect-waggle-pull.py from output-waggle-pull
  together-rows.json      all four producers at 6 s / 18 s, by collect-together.py from
                          output-waggle-pull-together; request-response matched section 4 host for host
  woof-together-rows.json WOOF's held_k for section 4's runs (same hosts, links, connections, producers)
Output: ../proof-propagation-report.html and ../proof-propagation-data.json, with the
pieces-on-Waggle strategy named WOOF throughout (woof.py).

Every number in the new prose is computed here, and the claims it makes are asserted.
Run from anywhere: python3 leansim-html/reports/build/section6.py
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from woof import rename_data, rename_html  # noqa: E402
REPORTS = HERE.parent
ROOT = REPORTS.parent.parent
BASE = "30024b3"
BINARY = "d9655fa594393f51dfa76b9fd7d6d99821232cb2a3c76c3da3341636e28073f6"
HOSTS = 3713
RR, WG = "announce_pull", "announce_pull_waggle"
RR_COLOR, WG_COLOR = "#E69F00", "#56B4E9"


def git_show(path):
    return subprocess.run(["git", "show", f"{BASE}:{path}"], cwd=ROOT, check=True,
                          capture_output=True, text=True).stdout


def mean(xs):
    return sum(xs) / len(xs)


s2 = lambda x: f"{x:.2f}"
f1 = lambda x: f"{x:.1f}"
f0 = lambda x: f"{x:.0f}"
pr = lambda xs, fmt=s2: f"{fmt(xs[0])} / {fmt(xs[1])}"

# ---- Data and audit.
raw = json.loads((HERE / "waggle-pull-rows.json").read_text())
assert raw["problems"] == [] and raw["binary"] == BINARY
rows = raw["rows"]
assert len(rows) == 8 and {(r["mode"], r["seed"], r["slot"]) for r in rows} == {
    (m, s, t) for m in (RR, WG) for s in (42, 43) for t in (1, 2)}
for r in rows:
    assert all(r["held_k"][str(k)]["hosts"] == HOSTS for k in (1, 2, 3, 4))
    assert [r["held_k"][str(k)]["release_offset_ms"] for k in (1, 2, 3, 4)] == [0, 600, 1200, 1800]
    if r["mode"] == WG:
        w = r["waggle_pull"]
        # One fetch and one proof per delivery: nothing timed out, nothing came twice.
        assert w["fetches_sent"] == w["proofs_sent"] == 64 * (HOSTS - 1)
        assert w["fetch_timeouts"] == w["duplicate_proofs"] == w["queue_full"] == 0
        assert w["announces_dropped"] == w["fetches_unanswered"] == w["proofs_rejected"] == 0
    else:
        assert r["waggle_pull"] is None


traw = json.loads((HERE / "together-rows.json").read_text())
assert traw["problems"] == [] and traw["binary"] == BINARY
trows = traw["rows"]
assert len(trows) == 8 and {(r["mode"], r["seed"], r["slot"]) for r in trows} == {
    (m, s, t) for m in (RR, WG) for s in (42, 43) for t in (1, 2)}
for r in trows:
    assert all(r["held_k"][str(k)]["hosts"] == HOSTS for k in (1, 2, 3, 4))
    assert [r["held_k"][str(k)]["release_offset_ms"] for k in (1, 2, 3, 4)] == [0, 0, 0, 0]
    if r["mode"] == WG:
        w = r["waggle_pull"]
        assert w["fetches_sent"] == w["proofs_sent"] == 64 * (HOSTS - 1)
        assert w["fetch_timeouts"] == w["duplicate_proofs"] == w["queue_full"] == 0
        assert w["announces_dropped"] == w["fetches_unanswered"] == w["proofs_rejected"] == 0
WOOF = "woof"
for r in json.loads((HERE / "woof-together-rows.json").read_text())["rows"]:
    assert all(r["held_k"][str(k)]["hosts"] == HOSTS and r["held_k"][str(k)]["release_offset_ms"] == 0 for k in (1, 2, 3, 4))
    trows.append({"mode": WOOF, **r})
assert len(trows) == 12
SCHEDULES = {"stagger": rows, "together": trows}


def row(mode, seed, slot, sched="stagger"):
    return next(r for r in SCHEDULES[sched] if (r["mode"], r["seed"], r["slot"]) == (mode, seed, slot))


def k(mode, kk, slot=2, key="p95_ms", sched="stagger"):
    """Per seed (42, 43), seconds."""
    return [row(mode, seed, slot, sched)["held_k"][str(kk)][key] / 1000 for seed in (42, 43)]


def mb(mode, slot=2, sched="stagger"):
    return [row(mode, seed, slot, sched)["mb"] for seed in (42, 43)]


def gain(kk, slot=2, key="p95_ms", sched="stagger", a=RR, b=WG):
    return mean(k(a, kk, slot, key, sched)) - mean(k(b, kk, slot, key, sched))

# The request-response arm is section 5's staggered announce-and-pull run (the audit compared
# receivers files host for host); check the published numbers agree as well.
data = json.loads(git_show("leansim-html/reports/proof-propagation-data.json"))
s5 = {r["seed"]: r for r in data["staggered"]["rows"] if (r["strategy"], r["schedule"]) == ("announce_pull", "stagger")}
for i, seed in enumerate((42, 43)):
    for kk in (1, 2, 3, 4):
        assert abs(s5[seed][f"k{kk}"]["p95"] - k(RR, kk)[i]) < 1e-9
    assert abs(s5[seed]["mb"] - mb(RR)[i]) < 1e-3

# ---- Claims behind the prose.
# Waggle is ahead at every k, in both slots and both seeds.
for slot in (1, 2):
    for kk in (1, 2, 3, 4):
        assert all(w < r for w, r in zip(k(WG, kk, slot), k(RR, kk, slot))), (slot, kk)
assert 0.5 < gain(1) < 0.55 and 0.65 < gain(4) < 0.7
assert min(gain(kk) for kk in (1, 2, 3, 4)) > 0.5 and max(gain(kk) for kk in (1, 2, 3, 4)) < 0.7
assert 0.6 < gain(1, 1) < 0.65 and 0.35 < gain(4, 1) < 0.45
# Median host, one proof.
assert 0.4 < gain(1, key="p50_ms") < 0.5
# Fewer bytes, in both seeds and slots.
mb_cut = 100 * (1 - mean(mb(WG)) / mean(mb(RR)))
assert all(w < r for slot in (1, 2) for w, r in zip(mb(WG, slot), mb(RR, slot))) and 2 < mb_cut < 2.2
# Last host: earlier for all four proofs in both seeds; for one proof only in seed 43.
last1, last4 = k(WG, 1, key="last_ms"), k(WG, 4, key="last_ms")
assert all(w < r for w, r in zip(last4, k(RR, 4, key="last_ms")))
assert last1[0] > k(RR, 1, key="last_ms")[0] and last1[1] < k(RR, 1, key="last_ms")[1]
# Against section 5's staggered arms: the fastest first proof of every committee in both seeds,
# while Waggle pieces stay ahead for all four.
others = [r for r in data["staggered"]["rows"] if r["schedule"] == "stagger"]
for i, seed in enumerate((42, 43)):
    assert k(WG, 1)[i] < min(r["k1"]["p95"] for r in others if r["seed"] == seed)
    pieces = next(r for r in others if (r["strategy"], r["seed"]) == ("waggle", seed))
    assert pieces["k4"]["p95"] < k(WG, 4)[i]
pieces4 = [next(r for r in others if (r["strategy"], r["seed"]) == ("waggle", s))["k4"]["p95"] for s in (42, 43)]
pieces_mb = [next(r for r in others if (r["strategy"], r["seed"]) == ("waggle", s))["mb"] for s in (42, 43)]
# Together: the request-response arm and WOOF are section 4's runs; check the published numbers.
for strategy, mode in (("announce_pull", RR), ("waggle", WOOF)):
    for i, seed in enumerate((42, 43)):
        for slot in (1, 2):
            pub = next(r for r in data["rows"] if (r["strategy"], r["copies"], r["seed"], r["round"]) == (strategy, 4, seed, slot))
            assert abs(pub["p95"] - k(mode, 1, slot, sched="together")[i]) < 1e-9
            assert abs(pub["mb"] - mb(mode, slot, "together")[i]) < 1e-3
T: dict = {"sched": "together"}
# Waggle ahead of request-response at every k, both slots and seeds; smaller gain than staggered in slot 2.
for slot in (1, 2):
    for kk in (1, 2, 3, 4):
        assert all(w < r for w, r in zip(k(WG, kk, slot, **T), k(RR, kk, slot, **T))), (slot, kk)
assert 0.3 < gain(1, **T) < 0.31 and 0.53 < gain(4, **T) < 0.54
assert all(gain(kk, **T) < gain(kk) for kk in (1, 2, 3, 4))
assert 0.54 < gain(1, 1, **T) < 0.55 and 0.82 < gain(4, 1, **T) < 0.83
assert all(gain(kk, 1, **T) > gain(kk, **T) for kk in (1, 2, 3, 4))  # "slot 1 gained more"
mb_cut_t = 100 * (1 - mean(mb(WG, **T)) / mean(mb(RR, **T)))
assert 2 < mb_cut_t < 2.2
# Last host for all four proofs: no clear winner (Waggle sooner in seed 42, later in seed 43).
lt_rr, lt_wg = k(RR, 4, key="last_ms", **T), k(WG, 4, key="last_ms", **T)
assert lt_wg[0] < lt_rr[0] and lt_wg[1] > lt_rr[1]
# Against WOOF: A&P on Waggle ahead for 1-3 proofs, behind for 4 in both seeds (slot 2).
vs = lambda kk, slot=2, key="p95_ms", sched="together": gain(kk, slot, key, sched, a=WG, b=WOOF)  # negative = A&P ahead
for kk in (1, 2, 3):
    assert all(a < w for a, w in zip(k(WG, kk, **T), k(WOOF, kk, **T))), kk
assert all(a > w for a, w in zip(k(WG, 4, **T), k(WOOF, 4, **T)))
assert -1.15 < vs(1) < -1.1 and 0.18 < vs(4) < 0.2
# Median: A&P on Waggle ahead at every k; last host: WOOF ahead from 2 proofs on, both seeds.
assert all(vs(kk, key="p50_ms") < 0 for kk in (1, 2, 3, 4))
for kk in (2, 3, 4):
    assert all(a > w for a, w in zip(k(WG, kk, key="last_ms", **T), k(WOOF, kk, key="last_ms", **T)))
# Slot 1: ahead only for the first proof; 1.25 s behind for all four.
assert vs(1, 1) < 0 and all(vs(kk, 1) > 0 for kk in (2, 3, 4)) and 1.2 < vs(4, 1) < 1.3
# Staggered: the same order against WOOF (section 5's rows), both seeds.
woof_st = {s: next(r for r in data["staggered"]["rows"] if (r["strategy"], r["schedule"], r["seed"]) == ("waggle", "stagger", s))
           for s in (42, 43)}
for i, s in enumerate((42, 43)):
    assert all(k(WG, kk)[i] < woof_st[s][f"k{kk}"]["p95"] for kk in (1, 2, 3))
    assert k(WG, 4)[i] > woof_st[s]["k4"]["p95"]
woof_spread = mean(k(WOOF, 4, **T)) - mean(k(WOOF, 1, **T))
assert 0.3 < woof_spread < 0.4
woof_cut = 100 * (1 - mean(mb(WG, **T)) / mean(mb(WOOF, **T)))
assert 45 < woof_cut < 47
announces_per_host = [row(WG, s, 2)["waggle_pull"]["announces_sent"] / HOSTS / 64 for s in (42, 43)]
peers = [row(WG, s, 2)["mean_connected_peers"] for s in (42, 43)]
assert all(abs(a - p) < 0.5 for a, p in zip(announces_per_host, peers))


# ---- Section 6.
WOOF_COLOR = "#009E73"
# New text says WOOF directly: woof.py renames only the phrases of the older text.
NAMES = {RR: "Request-response", WG: "Waggle", WOOF: "WOOF"}


def table(sched="stagger", modes=(RR, WG)):
    out = []
    for key, what in (("p95_ms", "95th-percentile host"), ("last_ms", "last host")):
        for mode in modes:
            cells = "".join(f"<td>{pr(k(mode, kk, key=key, sched=sched))}</td>" for kk in (1, 2, 3, 4))
            last = f"<td>{pr(mb(mode, sched=sched), f1)}</td>" if key == "p95_ms" else "<td>–</td>"
            out.append(f"<tr><td>{NAMES[mode]}, {what}</td>{cells}{last}</tr>")
    return "\n".join(out)


def series(slot, sched="stagger", modes=(RR, WG)):
    # With three lines the end labels of Waggle and WOOF would overlap; those charts use the legend only.
    style = {RR: ("req.-resp.", RR_COLOR), WG: ("Waggle", WG_COLOR), WOOF: ("WOOF", WOOF_COLOR)}
    labels = WOOF not in modes
    return [{"name": style[m][0] if labels else "", "color": style[m][1], "dash": False,
             "values": [round(mean(k(m, kk, slot, sched=sched)), 2) for kk in (1, 2, 3, 4)]} for m in modes]


assert max(v for sched in SCHEDULES for slot in (1, 2) for se in series(slot, sched, (RR, WG) if sched == "stagger" else (RR, WG, WOOF))
           for v in se["values"]) < 6

SECTION = f"""<h2 id="waggle-pull">6. Announce and pull on Waggle</h2>
<p>Announce and pull sends each announcement and each request as a request-response exchange on a new QUIC stream.
Opening the stream costs nothing, but libp2p's protocol negotiation (multistream-select) waits one round trip for the
peer to confirm the protocol before the request goes out. Waggle opens one stream per peer and topic when it
subscribes and keeps it, so after that a message is just a frame on an open stream. We ran the same announce-and-pull
policy on one Waggle topic.</p>
<ul>
<li><b>Same policy.</b> A host that holds a proof announces it to every peer. A host that lacks it fetches the whole
proof from the first peer that announced it, then from the next if that fails; both arms share this code. On Waggle a
message is an announcement, a request or the proof, with no acknowledgement and no "missing" reply. A request with no
proof back after 10 s goes to the next announcer, as on request-response.</li>
<li><b>What should change.</b> Reading the code, a hop costs about 3.5 round trips before the proof starts to arrive
on request-response (negotiate and announce, negotiate and request, then the reply) and about 1.5 on Waggle. We did not
log hops, so this is our reading of the code, not a measurement. One topic also means that the proofs a host sends to
one peer go out one after another on one stream, where request-response sends each on its own stream.</li>
<li><b>Two schedules.</b> Four producers per committee, seeds 42 and 43. <i>Staggered</i> is section 5's: position
<i>p</i> broadcasts 7.2&nbsp;+&nbsp;0.6<i>p</i> s into the slot, slot 2 starting at 15 s. <i>Together</i> is section
4's: all four producers at 6 s and 18 s. Rerun with this binary, the request-response arm matched section 5's and
section 4's announce-and-pull runs host for host. Both arms delivered every proof to every host in every run.</li>
</ul>
<h3 id="waggle-pull-staggered">Staggered</h3>
<div class="two">
<figure><p class="chart-title">Slot 2</p><div id="c-wp"></div></figure>
<figure><p class="chart-title">Slot 1</p><div id="c-wp1"></div></figure>
</div>
<div class="legend"><span><i style="background:{RR_COLOR}"></i>announce and pull, request-response</span><span><i style="background:{WG_COLOR}"></i>announce and pull, Waggle</span></div>
<p class="small">Seconds from position 0's broadcast until 95% of hosts hold <i>k</i> proofs of every committee, mean of
two seeds. Only slot 2 is in the table.</p>
<div class="scroll"><table><tr><th>Slot 2 (s)</th><th>1 proof</th><th>2 proofs</th><th>3 proofs</th><th>4 proofs</th><th>MB sent<br>per host</th></tr>
{table()}
</table></div>
<p class="small">Seed 42 / seed 43, seconds from position 0's broadcast.</p>
<div class="finding"><b>On Waggle, announce and pull got the first proof of every committee to 95% of hosts
{s2(gain(1))} s sooner and all four {s2(gain(4))} s sooner</b>, faster at every <i>k</i> in both seeds, while sending
{f1(mb_cut)}% fewer bytes (means of the two seeds, before rounding). Every request was answered by the first peer asked: no request timed out and no proof
arrived twice.</div>
<ul>
<li><b>The median host gained less</b> on the first proof, {s2(gain(1, key="p50_ms"))} s
({pr(k(RR, 1, key="p50_ms"))} against {pr(k(WG, 1, key="p50_ms"))} s).</li>
<li><b>The last host</b> got all four proofs sooner on Waggle in both seeds ({pr(k(RR, 4, key="last_ms"))} against
{pr(last4)} s); for the first proof it was later in seed 42 and sooner in seed 43.</li>
<li><b>Slot 1 gained as well</b>: {s2(gain(1, 1))} s for the first proof and {s2(gain(4, 1))} s for all four.</li>
<li><b>Against the other strategies of section 5</b>, staggered: announce and pull on Waggle had the fastest first proof
of every committee in both seeds. Waggle pieces still got all four proofs to 95% of hosts sooner
({pr(pieces4)} s against {pr(k(WG, 4))} s for announce and pull on Waggle), at {pr(pieces_mb, f1)} MB per host
against {pr(mb(WG), f1)} MB.</li>
<li><b>Bytes.</b> Waggle sends no acknowledgements and no per-message protocol negotiation. A host announces every
proof to each of its peers, {pr(announces_per_host, f1)} announcements per host and proof, about its number of
connections.</li>
</ul>
<p class="small">The gain comes from the stream setup, the missing acknowledgements and the different stream
scheduling together; these runs do not separate them. Setting libp2p's lazy negotiation (<code>V1Lazy</code>) on
request-response would remove the negotiation round trips alone and is not tested here.</p>

<h3 id="waggle-pull-together">All four together</h3>
<p>Here all four producers of a committee broadcast at the same instant, 6 s into the run and again at 18 s, as in
section 4. Times are from that instant. WOOF's rows are section 4's runs on the same hosts, connections and producers;
section 4 gave only its first proof, and the others come from the same host logs.</p>
<div class="two">
<figure><p class="chart-title">Slot 2 (18 s)</p><div id="c-wpt"></div></figure>
<figure><p class="chart-title">Slot 1 (6 s)</p><div id="c-wpt1"></div></figure>
</div>
<div class="legend"><span><i style="background:{RR_COLOR}"></i>announce and pull, request-response</span><span><i style="background:{WG_COLOR}"></i>announce and pull, Waggle</span><span><i style="background:{WOOF_COLOR}"></i>WOOF</span></div>
<p class="small">Seconds from the broadcast until 95% of hosts hold <i>k</i> proofs of every committee, mean of two
seeds. Only slot 2 is in the table.</p>
<div class="scroll"><table><tr><th>Slot 2 (s)</th><th>1 proof</th><th>2 proofs</th><th>3 proofs</th><th>4 proofs</th><th>MB sent<br>per host</th></tr>
{table("together", (RR, WG, WOOF))}
</table></div>
<p class="small">Seed 42 / seed 43, seconds from the broadcast at 18 s.</p>
<div class="finding"><b>Released together, Waggle was still ahead of request-response at every <i>k</i></b>, in both
seeds and slots, by {s2(gain(1, **T))} s for the first proof and {s2(gain(4, **T))} s for all four in slot 2, less than
with the staggered schedule. It again sent {f1(mb_cut_t)}% fewer bytes, and again no request timed out and no proof
arrived twice.</div>
<ul>
<li><b>The last host</b> for all four proofs had no clear winner: {pr(lt_rr)} s on request-response against
{pr(lt_wg)} s on Waggle.</li>
<li><b>Slot 1 gained more</b>: {s2(gain(1, 1, **T))} s for the first proof and {s2(gain(4, 1, **T))} s for all four.</li>
</ul>
<div class="finding note"><b>Against WOOF, announce and pull on Waggle won the first three proofs and lost the
fourth.</b> In slot 2 its 95th-percentile host held one proof of every committee {s2(-vs(1))} s sooner and all four
{s2(vs(4))} s later. WOOF's last host held all four after {pr(k(WOOF, 4, key="last_ms", **T))} s, announce and pull's
after {pr(lt_wg)} s. Announce and pull sent {f0(woof_cut)}% fewer bytes.</div>
<ul>
<li><b>The median host</b> was ahead on announce and pull at every <i>k</i>, by {s2(-vs(1, key="p50_ms"))} s for one
proof and {s2(-vs(4, key="p50_ms"))} s for four.</li>
<li><b>In slot 1</b> announce and pull was ahead only for the first proof, and {s2(vs(4, 1))} s behind for all
four.</li>
<li><b>WOOF needs little more time for four proofs than for one</b> ({s2(woof_spread)} s at the 95th percentile): it
moves the pieces of all 64 proofs at once. Announce and pull moves each proof whole, one per request. That is our
reading, not a measurement.</li>
<li><b>Staggered, the order was the same</b>: announce and pull on Waggle ahead of WOOF for one to three proofs and
behind for all four, in both seeds (section 5 has WOOF's staggered numbers).</li>
</ul>
<p class="small">WOOF ran on the binary of section 4 (<code>fdbd667ee63d5e6b…</code>), the two announce-and-pull arms
on this section's; the hosts, links, connections, producers and release times are the same.</p>

"""


def replace_once(text, old, new):
    assert text.count(old) == 1, old[:80]
    return text.replace(old, new)


html = git_show("leansim-html/reports/proof-propagation-report.html")
html = replace_once(html, '<h2 id="bytes">6. How many bytes each strategy sends</h2>',
                    SECTION + '<h2 id="bytes">7. How many bytes each strategy sends</h2>')
html = replace_once(html, '<h2 id="mesh">7. A smaller GossipSub mesh</h2>', '<h2 id="mesh">8. A smaller GossipSub mesh</h2>')
html = replace_once(html, '<h2 id="conclusion">8. Conclusion</h2>', '<h2 id="conclusion">9. Conclusion</h2>')
html = replace_once(
    html,
    "<code>feature/seacast-proofs</code> and <code>feature/staggered-proofs</code> · updated 27 November 2026",
    "<code>feature/seacast-proofs</code>, <code>feature/staggered-proofs</code> and "
    "<code>feature/waggle-announce-pull</code> · updated 30 November 2026")
html = replace_once(
    html, "0.50 to 0.73 s longer.</p>",
    f"0.50 to 0.73 s longer. <b>Running announce and pull on Waggle</b> instead of a request-response stream per\n"
    f"message (section 6) got the first proof to 95% of hosts {s2(gain(1))} s sooner and all four {s2(gain(4))} s sooner,\n"
    f"with {f1(mb_cut)}% fewer bytes, and {s2(gain(1, **T))} and {s2(gain(4, **T))} s sooner with all four producers releasing\n"
    f"together. Against WOOF it was ahead for one to three proofs per committee and behind for all four.</p>")
html = replace_once(
    html, "<code>announce_pull</code>, <code>gossipsub</code>, <code>eip8411</code> (pieces on GossipSub), "
          "<code>waggle</code>, <code>seacast</code>",
    "<code>announce_pull</code>, <code>gossipsub</code>, <code>eip8411</code> (pieces on GossipSub), "
    "<code>waggle</code>, <code>seacast</code>, <code>announce_pull_waggle</code> (section 6)")
html = replace_once(
    html, "Two runs at a time, each on 24 logical CPUs.</p>\n",
    f"""Two runs at a time, each on 24 logical CPUs.</p>
<p>Section 6 runs on branch <code>feature/waggle-announce-pull</code> with binary <code>{BINARY[:16]}…</code>, which
adds the mode <code>announce_pull_waggle</code> (<code>src/node/subnet_proof_waggle_pull.rs</code>): one Waggle topic,
messages of up to the proof plus 1 KiB, up to 1,024 messages queued per peer, and the 10 s request timeout of the
request-response arm. Settings as for section 5's staggered runs, <code>--modes announce_pull announce_pull_waggle</code>; for the
runs with all four together, <code>--release-ms 6000 --aggregator-delay-ms 0</code>.
Its host logs also count requests, proofs sent, timeouts and duplicate proofs. A 16-host smoke run passed first. One run
per seed, each on 24 logical CPUs. This section is generated by <code>build/section6.py</code> from
<code>build/waggle-pull-rows.json</code>, <code>build/together-rows.json</code> and
<code>build/woof-together-rows.json</code>.</p>
""")
html = replace_once(
    html, "lines('c-st-sc', ['1', '2', '3', '4'], st.seacast, stopt);\n",
    "lines('c-st-sc', ['1', '2', '3', '4'], st.seacast, stopt);\n"
    "const wpopt = { ymin: 0, ymax: 6, ystep: 2, xlabel: 'proofs per committee held' };\n"
    f"lines('c-wp', ['1', '2', '3', '4'], {json.dumps(series(2))}, wpopt);\n"
    f"lines('c-wp1', ['1', '2', '3', '4'], {json.dumps(series(1))}, wpopt);\n"
    f"lines('c-wpt', ['1', '2', '3', '4'], {json.dumps(series(2, 'together', (RR, WG, WOOF)))}, wpopt);\n"
    f"lines('c-wpt1', ['1', '2', '3', '4'], {json.dumps(series(1, 'together', (RR, WG, WOOF)))}, wpopt);\n")
# Earlier sections refer to the bytes and mesh sections only by anchor, never by number.
assert "section 6" not in git_show("leansim-html/reports/proof-propagation-report.html")
(REPORTS / "proof-propagation-report.html").write_text(rename_html(html))

rename_data(data)
data["announce_pull_waggle"] = {
    "about": "Section 6: announce and pull over request-response and over one Waggle topic, under section 5's staggered "
             "schedule ('rows', seconds from position 0's broadcast) and with all four producers together at 6 s and "
             "18 s ('together', seconds from the broadcast; also WOOF from section 4's runs). held_k as in 'staggered'.",
    "setup": {"branch": "feature/waggle-announce-pull", "commit": "c513d26", "binary_sha256_prefix": BINARY[:16],
              "fetch_timeout_s": 10, "waggle_send_queue": 1024, "copies": 4, "aggregator_delay_ms": 600,
              "position0_release_ms": [10200, 22200]},
    "rows": [{"mode": r["mode"], "seed": r["seed"], "slot": r["slot"], "mb": round(r["mb"], 4),
              **{f"k{kk}": {"p50": r["held_k"][str(kk)]["p50_ms"] / 1000, "p95": r["held_k"][str(kk)]["p95_ms"] / 1000,
                            "last": r["held_k"][str(kk)]["last_ms"] / 1000} for kk in (1, 2, 3, 4)},
              "waggle_pull": r["waggle_pull"]} for r in rows],
    "together": [{"mode": r["mode"], "seed": r["seed"], "slot": r["slot"], "mb": round(r["mb"], 4),
                  **{f"k{kk}": {"p50": r["held_k"][str(kk)]["p50_ms"] / 1000, "p95": r["held_k"][str(kk)]["p95_ms"] / 1000,
                                "last": r["held_k"][str(kk)]["last_ms"] / 1000} for kk in (1, 2, 3, 4)},
                  "waggle_pull": r.get("waggle_pull")} for r in trows],
}
(REPORTS / "proof-propagation-data.json").write_text(json.dumps(data, indent=1, ensure_ascii=False))
print("together gain", [round(gain(kk, **T), 3) for kk in (1, 2, 3, 4)], "vs WOOF", [round(vs(kk), 3) for kk in (1, 2, 3, 4)])
print("gain p95 s", [round(gain(kk), 3) for kk in (1, 2, 3, 4)], "slot1", [round(gain(kk, 1), 3) for kk in (1, 2, 3, 4)],
      "bytes cut %", round(mb_cut, 2))
