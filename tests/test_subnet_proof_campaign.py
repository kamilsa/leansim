import json
import runpy
import tempfile
import unittest
import unittest.mock
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

CAMPAIGN = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts" / "subnet-proof-campaign.py"))
COLLECT = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts" / "collect-pq2-announce.py"))


class SubnetProofCampaignTest(unittest.TestCase):
    def test_mixed_placement_keeps_the_existing_overlay_and_uses_validator_producers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "map.csv").write_text(
                "peer_key,node_type,validator_count\n" +
                "".join(f"large{i},validator,10\n" for i in range(4)) +
                "".join(f"relay{i},no_validator,0\n" for i in range(5))
            )
            config = path / "network.toml"
            config.write_text('run_id = "fixture"\nnode_map = "map.csv"\nall_hosts = true\n'
                              'validator_count = 32\nsubnet_count = 2\nlocal_aggregators_per_subnet = 0\n'
                              'subnet_subscriptions_per_node = 2\npeer_count = 4\nsupernode_by_validator_count = 10\n'
                              '[network_defaults]\nuplink_mbps = 50\ndownlink_mbps = 100\nlatency_ms = 50\n')
            args = SimpleNamespace(network_config=config, subnets=2, seconds=15, proof_bytes=200_000,
                                   idontwant_bytes=1000)
            exp, nodes, _, proofs, edges = CAMPAIGN["make_case"](args, 42, 2)
            self.assertEqual(len(nodes), 9)
            self.assertEqual(len(edges), 18)
            self.assertEqual({n["uplink_mbps"] for n in nodes}, {50, 1000})
            self.assertEqual(exp["validator_count"], 32)
            self.assertEqual(len(proofs), 4)
            self.assertEqual(proofs[:2], CAMPAIGN["make_case"](args, 42, 1)[3])
            self.assertEqual(len({proof["producer"] for proof in proofs}), 4)
            for proof in proofs:
                self.assertIn(proof["subnet"], nodes[proof["producer"]]["signing_subnets"])

            # Subnet peering is derived from the original mesh target. Overriding
            # the runtime mesh must not regenerate those seed connections.
            config.write_text(config.read_text().replace('peer_count = 4\n',
                              'random_peer_count = 0\ngossipsub_mesh_n = 8\npublish_subnet_peer_count = 8\n'))
            baseline = CAMPAIGN["make_case"](args, 42, 2)
            args.gossip_mesh = (3, 4, 6)
            exp, *unchanged = CAMPAIGN["make_case"](args, 42, 2)
            self.assertEqual(tuple(unchanged), baseline[1:])
            self.assertEqual(exp, dict(baseline[0], gossipsub_mesh_n_low=3,
                                       gossipsub_mesh_n=4, gossipsub_mesh_n_high=6))

    def test_all_arms_share_the_network_and_producers(self):
        args = SimpleNamespace(nodes=16, subnets=4, seconds=15, proof_bytes=200_000, dials=3,
                               idontwant_bytes=1000, release_ms=5000, stagger_ms=0,
                               commitment_lead_ms=500, chunks=64, rounds=2, slot_ms=12000)
        case = CAMPAIGN["make_case"](args, 42, 2)
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / mode for mode in CAMPAIGN["MODES"]]
            for path in paths:
                CAMPAIGN["generate"](path, path.name, case, args)
            first = paths[0]
            settings = []
            for path in paths:
                for file in ("network.json", "topology.gml", "node-0.toml"):
                    self.assertEqual((first / file).read_bytes(), (path / file).read_bytes())
                config = json.loads((path / "proof-settings.json").read_text())
                self.assertEqual(config.pop("mode"), path.name)
                settings.append(config)
            self.assertTrue(all(setting == settings[0] for setting in settings))
            self.assertEqual(len(settings[0]["producers"]), 8)

    def test_readiness_uses_first_complete_proof_per_subnet_and_counts_misses(self):
        exp = {"subnet_count": 2, "geo_seed": 42, "aggregate_proof_bytes": 100}
        nodes = [{"node_id": node, "seed_addrs": []} for node in range(3)]
        proofs = [{"subnet": s, "producer": p} for s, p in [(0, 0), (0, 1), (1, 2)]]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            CAMPAIGN["json_write"](path / "network.json", {"experiment": exp, "edges": [], "nodes": nodes})
            CAMPAIGN["json_write"](path / "proof-settings.json", {"mode": "gossipsub", "producers": proofs})
            events = {
                0: [("proof_release", 0, 0, 5000), ("proof_complete", 0, 0, 5000), ("proof_complete", 1, 2, 7000)],
                1: [("proof_release", 0, 1, 5000), ("proof_complete", 0, 1, 5000)],
                2: [("proof_release", 1, 2, 6000), ("proof_complete", 1, 2, 6000),
                    ("proof_complete", 0, 0, 5500), ("proof_complete", 0, 1, 8000)],
            }
            for node, entries in events.items():
                host = path / "shadow.data" / "hosts" / f"node-{node}"
                host.mkdir(parents=True)
                rows = [dict(event=kind, node_id=node, subnet=s, producer=p, ms=ms) for kind, s, p, ms in entries]
                rows.append(dict(event="proof_traffic", node_id=node, bytes=200, peers=0, pending_fetches=0))
                (host / "leansim.1.stdout").write_text("\n".join(map(json.dumps, rows)))
            result = CAMPAIGN["summarize"](path)
            self.assertEqual(result["ready"], 2)
            self.assertEqual(result["ready_p50_ms"], 1000)
            self.assertEqual(result["ready_last_ms"], 2000)
            self.assertEqual(result["ready_by_ms"][1000], 1)
            self.assertEqual(result["distinct_deliveries"], 3)
            self.assertEqual(result["bytes_over_one_copy_per_delivery"], 1)

    def test_each_round_is_summarized_from_its_own_release_and_traffic(self):
        exp = {"subnet_count": 1, "geo_seed": 42, "aggregate_proof_bytes": 100}
        nodes = [{"node_id": node, "seed_addrs": []} for node in range(2)]
        later = CAMPAIGN["ROUND_SUBNETS"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            CAMPAIGN["json_write"](path / "network.json", {"experiment": exp, "edges": [], "nodes": nodes})
            CAMPAIGN["json_write"](path / "proof-settings.json", {
                "mode": "waggle", "producers": [{"subnet": 0, "producer": 0}], "rounds": 2, "slot_ms": 12000})
            events = {
                0: [("proof_release", 0, 6000), ("proof_complete", 0, 6000),
                    ("proof_release", later, 18000), ("proof_complete", later, 18000)],
                1: [("proof_complete", 0, 9000), ("proof_complete", later, 18500)],
            }
            for node, entries in events.items():
                host = path / "shadow.data" / "hosts" / f"node-{node}"
                host.mkdir(parents=True)
                rows = [dict(event=kind, node_id=node, subnet=s, producer=0, ms=ms) for kind, s, ms in entries]
                rows += [dict(event="proof_traffic", node_id=node, round=r, bytes=b, peers=1, pending_fetches=0)
                         for r, b in ((0, 300), (1, 100))]
                (host / "leansim.1.stdout").write_text("\n".join(map(json.dumps, rows)))
            result = CAMPAIGN["summarize"](path)
            self.assertEqual([r["ready_last_ms"] for r in result["rounds"]], [3000, 500])
            self.assertEqual((result["round"], result["release_ms"], result["ready_last_ms"]), (1, 18000, 500))
            self.assertEqual(result["bytes_over_one_copy_per_delivery"], 2)
            self.assertTrue((path / "receivers-round1.csv").exists())

    def test_waggle_pull_counters_are_summed_per_round_and_absent_elsewhere(self):
        exp = {"subnet_count": 1, "geo_seed": 42, "aggregate_proof_bytes": 100}
        nodes = [{"node_id": node, "seed_addrs": []} for node in range(2)]
        for mode, counters in (("announce_pull_waggle", True), ("announce_pull", False)):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                CAMPAIGN["json_write"](path / "network.json", {"experiment": exp, "edges": [], "nodes": nodes})
                CAMPAIGN["json_write"](path / "proof-settings.json",
                                       {"mode": mode, "producers": [{"subnet": 0, "producer": 0}]})
                for node in range(2):
                    host = path / "shadow.data" / "hosts" / f"node-{node}"
                    host.mkdir(parents=True)
                    rows = [dict(event="proof_complete", node_id=node, subnet=0, producer=0, ms=6000 + node)]
                    if node == 0:
                        rows.append(dict(event="proof_release", node_id=0, subnet=0, producer=0, ms=6000))
                    traffic: dict[str, object] = dict(event="proof_traffic", node_id=node, bytes=100, peers=1, pending_fetches=0)
                    if counters:
                        traffic["waggle_pull"] = {"fetch_timeouts": node, "duplicate_proofs": 2 * node}
                    rows.append(traffic)
                    (host / "leansim.1.stdout").write_text("\n".join(map(json.dumps, rows)))
                result = CAMPAIGN["summarize"](path)
                self.assertEqual(result["waggle_pull"],
                                 {"fetch_timeouts": 1, "duplicate_proofs": 2} if counters else None)

    def test_woof_push_counters_are_summed_per_bucket(self):
        events = [None, {"pushed_to_relay": [1, 2, 3], "pushes": 5, "replies": 1},
                  {"pushed_to_relay": [0, 4, 0], "pushes": 2, "replies": 0}]
        self.assertEqual(CAMPAIGN["sum_woof_push"](events),
                         {"pushed_to_relay": [1, 6, 3], "pushes": 7, "replies": 1})
        self.assertIsNone(CAMPAIGN["sum_woof_push"]([None, None]))

    def test_waggle_fanout_is_written_only_for_woof(self):
        exp = {"subnet_count": 1}
        case = (exp, [], None, [{"subnet": 0, "producer": 0}], [])
        for fanout, mode, expected in ((4, "waggle", 4), (4, "announce_pull", None), (None, "waggle", None)):
            extra = [] if fanout is None else ["--waggle-fanout", str(fanout), "--waggle-push-window-ms", "500",
                                               "--waggle-oldest-first", "--waggle-ordered-pushes",
                                               "--waggle-request-delay-ms", "0"]
            args = CAMPAIGN["build_parser"]().parse_args(["out", "--nodes", "16", "--subnets", "1"] + extra)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a"
                original = CAMPAIGN["SHADOW"]
                try:
                    CAMPAIGN["generate"].__globals__["SHADOW"] = {**original, "write_topology": lambda *a: None,
                                                                 "write_shadow_yaml": lambda *a, **k: None,
                                                                 "LEANSIM_BIN_DOCKER": "x"}
                    CAMPAIGN["generate"](path, mode, case, args)
                finally:
                    CAMPAIGN["generate"].__globals__["SHADOW"] = original
                settings = json.loads((path / "proof-settings.json").read_text())
            self.assertEqual(settings.get("waggle_fanout"), expected, (fanout, mode))
            self.assertEqual(settings.get("waggle_push_window_ms"), expected and 500, (fanout, mode))
            self.assertEqual(settings.get("waggle_oldest_first"), expected and True, (fanout, mode))
            self.assertEqual(settings.get("waggle_ordered_pushes"), expected and True, (fanout, mode))
            # 0 is a real value, not "unset".
            self.assertEqual(settings.get("waggle_request_delay_ms"), expected and 0, (fanout, mode))

    def test_k_proofs_per_subnet_counts_own_proof_and_whole_population(self):
        # Subnet 0: producers 0 (position 0, at 5000) and 1 (position 1, at 5600).
        # Subnet 1: producers 2 (position 0) and 3 (position 1, at 5600).
        exp = {"subnet_count": 2, "geo_seed": 42, "aggregate_proof_bytes": 100}
        nodes = [{"node_id": node, "seed_addrs": []} for node in range(5)]
        proofs = [{"subnet": s, "producer": p} for s, p in [(0, 0), (1, 2), (0, 1), (1, 3)]]
        self.assertEqual(CAMPAIGN["positions"](proofs), [0, 0, 1, 1])
        release = {0: (0, 0, 5000), 1: (0, 1, 5600), 2: (1, 2, 5000), 3: (1, 3, 5600)}
        got = {  # node -> [(subnet, producer, ms)] besides its own
            0: [(1, 2, 5100), (0, 1, 5700), (1, 3, 5800)],
            1: [(0, 0, 5200), (1, 2, 5300), (1, 3, 5900)],
            2: [(0, 0, 5400), (0, 1, 6000), (1, 3, 6100)],
            3: [(0, 0, 5500), (1, 2, 5600), (0, 1, 6500)],
            4: [(0, 0, 5200), (1, 2, 5250)],  # never gets a second proof
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            CAMPAIGN["json_write"](path / "network.json", {"experiment": exp, "edges": [], "nodes": nodes})
            CAMPAIGN["json_write"](path / "proof-settings.json", {"mode": "gossipsub", "producers": proofs})
            for node in range(5):
                rows = []
                if node in release:
                    s, p, ms = release[node]
                    rows += [dict(event="proof_release", node_id=node, subnet=s, producer=p, ms=ms),
                             dict(event="proof_complete", node_id=node, subnet=s, producer=p, ms=ms)]
                rows += [dict(event="proof_complete", node_id=node, subnet=s, producer=p, ms=ms) for s, p, ms in got[node]]
                rows.append(dict(event="proof_traffic", node_id=node, bytes=1, peers=1, pending_fetches=0))
                host = path / "shadow.data" / "hosts" / f"node-{node}"
                host.mkdir(parents=True)
                (host / "leansim.1.stdout").write_text("\n".join(map(json.dumps, rows)))
            held = CAMPAIGN["summarize"](path)["held_k"]
        # k=1: per host the latest subnet's first proof: 100, 300, 400, 600, 250 ms after 5000.
        self.assertEqual(held[1]["hosts"], 5)
        self.assertEqual((held[1]["p50_ms"], held[1]["p95_ms"], held[1]["last_ms"]), (300, 600, 600))
        self.assertEqual(held[1]["p95_from_kth_release_ms"], 600)
        # k=2: 800, 900, 1100, 1500, never. Four of five hosts is below 95 %.
        self.assertEqual(held[2]["hosts"], 4)
        self.assertEqual(held[2]["release_offset_ms"], 600)
        self.assertEqual((held[2]["p50_ms"], held[2]["p95_ms"], held[2]["last_ms"]), (1100, None, 1500))
        self.assertIsNone(held[2]["p95_from_kth_release_ms"])

    def test_aggregator_delay_is_written_and_bounded_by_the_slot(self):
        parser = CAMPAIGN["build_parser"]()
        args = parser.parse_args(["out", "--copies", "4", "--aggregator-delay-ms", "600"])
        self.assertEqual(CAMPAIGN["latest_offset"](args), 1800)
        args = SimpleNamespace(nodes=16, subnets=4, seconds=40, proof_bytes=200_000, dials=3,
                               idontwant_bytes=1000, release_ms=10200, stagger_ms=0, aggregator_delay_ms=600,
                               commitment_lead_ms=500, chunks=64, rounds=2, slot_ms=12000)
        case = CAMPAIGN["make_case"](args, 42, 4)
        with tempfile.TemporaryDirectory() as tmp:
            CAMPAIGN["generate"](Path(tmp) / "a", "waggle", case, args)
            settings = json.loads((Path(tmp) / "a" / "proof-settings.json").read_text())
        self.assertEqual(settings["aggregator_delay_ms"], 600)
        per_subnet = defaultdict(list)
        for producer, position in zip(settings["producers"], CAMPAIGN["positions"](settings["producers"])):
            per_subnet[producer["subnet"]].append(position)
        self.assertEqual(dict(per_subnet), {s: [0, 1, 2, 3] for s in range(4)})

    def test_faulty_hosts_are_a_seeded_share_of_the_hosts_that_produce_no_proof(self):
        nodes = [{"node_id": node} for node in range(200)]
        producers = [{"subnet": 0, "producer": node} for node in range(0, 200, 10)]
        pick = lambda percent, seed=42: CAMPAIGN["faulty_hosts"](nodes, producers, seed, percent)
        self.assertEqual(pick(0), [])
        # 1 % of 200 hosts, none of them a producer; a share that is not whole rounds up.
        self.assertEqual(len(pick(1)), 2)
        self.assertEqual(len(pick(1.2)), 3)
        self.assertFalse(set(pick(50)) & {p["producer"] for p in producers})
        # A larger share adds hosts to a smaller one's, and another seed picks other hosts.
        self.assertLess(set(pick(1)), set(pick(10)))
        self.assertEqual(pick(10), pick(10))
        self.assertNotEqual(pick(10), pick(10, seed=43))
        # More faulty hosts than hosts that produce no proof is an error, not a smaller draw.
        self.assertEqual(len(pick(90)), 180)
        with self.assertRaises(SystemExit):
            pick(91)

    def test_faults_are_one_percent_when_asked_for_and_absent_otherwise(self):
        parse = CAMPAIGN["build_parser"]().parse_args
        plain = parse(["out"])
        self.assertEqual((plain.withholders, plain.crashes, plain.crash_offset_ms), (0, 0, 1000))
        self.assertEqual(parse(["out", "--withholders", "--crashes"]).withholders, 1)
        self.assertEqual(parse(["out", "--withholders", "--crashes"]).crashes, 1)
        self.assertEqual(parse(["out", "--crashes", "2.5"]).crashes, 2.5)
        base = dict(nodes=200, subnets=4, seconds=40, proof_bytes=200_000, dials=3, idontwant_bytes=1000,
                    release_ms=10200, stagger_ms=0, aggregator_delay_ms=600, commitment_lead_ms=500,
                    chunks=64, rounds=2, slot_ms=12000, crash_offset_ms=1000)
        case = CAMPAIGN["make_case"](SimpleNamespace(**base), 42, 4)
        producers = {p["producer"] for p in case[3]}
        written = {}
        with tempfile.TemporaryDirectory() as tmp:
            for name, faults in (("none", {}), ("withhold", {"withholders": 1.0}), ("crash", {"crashes": 1.0})):
                CAMPAIGN["generate"](Path(tmp) / name, "waggle", case, SimpleNamespace(**base, **faults))
                written[name] = json.loads((Path(tmp) / name / "proof-settings.json").read_text())
        # Fault-free settings carry no fault key, so they read as they did before faults existed.
        self.assertFalse({"withholders", "crashing", "crash_ms"} & set(written["none"]))
        self.assertEqual(len(written["withhold"]["withholders"]), 2)
        self.assertNotIn("crashing", written["withhold"])
        # The same hosts crash as withhold, one second into the last round's first release.
        self.assertEqual(written["crash"]["crashing"], written["withhold"]["withholders"])
        self.assertEqual(written["crash"]["crash_ms"], 10200 + 12000 + 1000)
        self.assertFalse(set(written["crash"]["crashing"]) & producers)
        for name in ("withhold", "crash"):
            rest = {k: v for k, v in written[name].items() if k not in ("withholders", "crashing", "crash_ms")}
            self.assertEqual(rest, written["none"])
        # No faulty host produces in a later round either: with 40% of 200 hosts, a draw that
        # left out only the first round's producers would take some of these 20.
        spare = sorted({n["node_id"] for n in case[1]} - producers)
        later = set(spare[::9][:20])
        rounds = [case[3], [{"subnet": 0, "producer": n} for n in sorted(later)]]
        with tempfile.TemporaryDirectory() as tmp:
            CAMPAIGN["generate"](Path(tmp) / "many", "waggle", (*case[:5], rounds),
                                 SimpleNamespace(**base, withholders=40.0))
            many = json.loads((Path(tmp) / "many" / "proof-settings.json").read_text())["withholders"]
        self.assertEqual(len(many), 80)
        self.assertFalse(set(many) & (producers | later))

    def test_times_are_over_honest_hosts_and_a_crashed_host_may_miss_a_round(self):
        # Host 0 produces. Host 2 withholds; host 3 crashes in round 1 before its count starts.
        exp = {"subnet_count": 1, "geo_seed": 42, "aggregate_proof_bytes": 100}
        nodes = [{"node_id": node, "seed_addrs": []} for node in range(4)]
        later = CAMPAIGN["ROUND_SUBNETS"]
        events = {
            0: [("proof_release", 0, 6000), ("proof_complete", 0, 6000),
                ("proof_release", later, 18000), ("proof_complete", later, 18000)],
            1: [("proof_complete", 0, 6400), ("proof_complete", later, 18700)],
            2: [("proof_complete", 0, 9000), ("proof_complete", later, 29000)],
            3: [("proof_complete", 0, 6100)],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            CAMPAIGN["json_write"](path / "network.json", {"experiment": exp, "edges": [], "nodes": nodes})
            CAMPAIGN["json_write"](path / "proof-settings.json", {
                "mode": "waggle", "producers": [{"subnet": 0, "producer": 0}], "rounds": 2, "slot_ms": 12000,
                "withholders": [2], "crashing": [3], "crash_ms": 17000})
            for node, entries in events.items():
                host = path / "shadow.data" / "hosts" / f"node-{node}"
                host.mkdir(parents=True)
                rows = [dict(event=kind, node_id=node, subnet=s, producer=0, ms=ms) for kind, s, ms in entries]
                rows += [dict(event="proof_traffic", node_id=node, round=r, bytes=100, peers=1, pending_fetches=0)
                         for r in ((0,) if node == 3 else (0, 1))]
                if node == 3:
                    rows.append(dict(event="proof_crash", node_id=3, ms=17000))
                if node in (0, 1):
                    rows.append(dict(event="proof_peer_lost", node_id=node, peer=3, ms=27000 + node * 100))
                (host / "leansim.1.stdout").write_text("\n".join(map(json.dumps, rows)))
            result = CAMPAIGN["summarize"](path)
            first_round = (path / "receivers.csv").read_text().splitlines()
            receivers = (path / "receivers-round1.csv").read_text().splitlines()
        # Only hosts 0 and 1 are timed: the withholder's 29 s and the crashed host do not count.
        self.assertEqual([r["held_k"][1]["hosts"] for r in result["rounds"]], [2, 2])
        self.assertEqual([r["held_k"][1]["last_ms"] for r in result["rounds"]], [400, 700])
        self.assertEqual([r["ready_last_ms"] for r in result["rounds"]], [400, 700])
        # Traffic is over every host that reported; the crashed host has no row values in round 1.
        self.assertEqual([r["quic_stream_bytes"] for r in result["rounds"]], [400, 300])
        self.assertEqual(receivers[-1], "3,,0,,")
        # The per-host file keeps every host's time, so a round before the crash reads as without faults.
        self.assertEqual(first_round[-2:], ["2,3000,1,100,1", "3,100,1,100,1"])
        self.assertEqual(result["faults"], {
            "withholders": 1, "crashing": 1, "honest_hosts": 2, "crash_ms": 17000, "crash_logged_ms": [17000, 17000],
            "connections_lost": 2, "connection_kept_ms_min": 10000, "connection_kept_ms_p50": 10000,
            "connection_kept_ms_max": 10100})

    def test_proofs_are_cut_into_16_chunks_by_default(self):
        args = CAMPAIGN["build_parser"]().parse_args(["out"])
        self.assertEqual(args.chunks, 16)
        self.assertEqual(args.proof_bytes, 200_000)

    def test_pq2_network_is_a_full_mesh_of_the_devnet_hosts_with_proportional_producers(self):
        args = CAMPAIGN["build_parser"]().parse_args(["out", "--pq2-network", "--rounds", "3", "--seconds", "50"])
        exp, nodes, _, producers, edges, rounds = CAMPAIGN["make_pq2_case"](args, 42, 4)
        classes = [(n["class"], n["validators"]) for n in nodes]
        self.assertEqual(classes, [("supernode", 500)] * 126 + [("supernode", 416)] + [("large", 64)] * 30
                         + [("small", 8)] * 25)
        self.assertEqual(sum(n["validators"] for n in nodes), 65536)
        self.assertEqual([(n["uplink_mbps"], n["downlink_mbps"]) for n in nodes[-1:]], [(15, 50)])
        # Every pair once, dialed by one end.
        self.assertEqual(len(edges), 182 * 181 // 2)
        self.assertEqual(sum(len(n["seed_addrs"]) for n in nodes), len(edges))
        # Small hosts in Europe and Australia: 2 + 165 + 40 + 40.
        europe = next(n for n in nodes if n["class"] == "small" and n["region"] == "europe")
        australia = next(n for n in nodes if n["class"] == "small" and n["region"] == "australia")
        self.assertEqual(CAMPAIGN["pq2_latency_ms"](europe, australia), 245)
        self.assertEqual(CAMPAIGN["pq2_latency_ms"](europe, europe), 82)
        # Per round 4 distinct hosts per committee; rounds differ; round 0 is `producers`.
        self.assertEqual(len(rounds), 3)
        self.assertEqual(producers, rounds[0])
        for r in rounds:
            for subnet in range(16):
                self.assertEqual(len({p["producer"] for p in r if p["subnet"] == subnet}), 4)
        self.assertNotEqual(rounds[0], rounds[1])
        self.assertEqual(rounds, CAMPAIGN["make_pq2_case"](args, 42, 4)[5])
        self.assertNotEqual(rounds, CAMPAIGN["make_pq2_case"](args, 43, 4)[5])

    def test_scaled_pq2_network_has_the_devnet_classes_x20_on_a_random_200_peer_graph(self):
        args = CAMPAIGN["build_parser"]().parse_args(["out", "--pq2-network", "--pq2-hosts", "3712", "--rounds", "2",
                                                      "--seconds", "50"])
        exp, nodes, _, producers, edges, rounds = CAMPAIGN["make_pq2_case"](args, 42, 4)
        counts = {}
        for n in nodes:
            counts[n["class"], n["validators"]] = counts.get((n["class"], n["validators"]), 0) + 1
        self.assertEqual(counts, {("supernode", 500): 2589, ("supernode", 492): 1, ("large", 64): 612,
                                  ("small", 8): 510})
        self.assertEqual(exp["validator_count"], 1_338_240)
        address = {n["listen_addr"]: n["node_id"] for n in nodes}
        accepts = [0] * len(nodes)
        for n in nodes:
            self.assertEqual(len(n["seed_addrs"]), 100)
            for a in n["seed_addrs"]:
                accepts[address[a]] += 1
        self.assertEqual(set(accepts), {100})
        # Each pair at most once, so every host has exactly 200 peers.
        self.assertEqual(len(edges), len(set(edges)), 3712 * 100)
        self.assertTrue(all(a < b for a, b in edges))
        # One latency-graph node per (class, region), shared by its hosts.
        places = {(n["class"], n["region"]): n["network_node"] for n in nodes}
        self.assertEqual(len(places), 18)
        self.assertEqual(sorted(places.values()), list(range(18)))
        self.assertEqual(edges, CAMPAIGN["make_pq2_case"](args, 42, 4)[4])
        self.assertNotEqual(edges, CAMPAIGN["make_pq2_case"](args, 43, 4)[4])

    def test_peer_graph_keeps_every_hosts_dials_and_accepts(self):
        dials = CAMPAIGN["pq2_peer_graph"](60, 10, 7)
        self.assertEqual(len(dials), 300)
        self.assertEqual(len({frozenset(d) for d in dials}), 300)
        for host in range(60):
            self.assertEqual(sum(a == host for a, _ in dials), 5)
            self.assertEqual(sum(b == host for _, b in dials), 5)
        self.assertTrue(all(a != b for a, b in dials))
        # The swaps leave the circulant start: most hosts' targets are not their ring successors.
        self.assertNotEqual(dials, CAMPAIGN["pq2_peer_graph"](60, 10, 8))

    def test_scaled_topology_has_one_graph_node_per_class_and_region(self):
        nodes = [{"node_id": i, "class": c, "region": r, "network_node": k}
                 for i, (k, c, r) in enumerate([(0, "large", "europe"), (1, "small", "europe"),
                                                (0, "large", "europe"), (2, "small", "australia")])]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "topology.gml"
            CAMPAIGN["write_pq2_topology"](path, nodes)
            text = path.read_text()
        self.assertEqual(text.count("  node ["), 3)
        self.assertEqual(text.count("  edge ["), 6)
        # small Europe to small Australia: 165 + 40 + 40; large Europe to itself: 2 + 15 + 15.
        self.assertIn('source 1\n    target 2\n    latency "245 ms"', text)
        self.assertIn('source 0\n    target 0\n    latency "32 ms"', text)

    def test_pcap_hosts_are_a_seeded_sample_only_when_a_count_is_given(self):
        nodes = [{"node_id": i, "class": "small" if i % 2 else "large"} for i in range(100)]
        every = CAMPAIGN["pcap_hosts"](nodes, ["small"], 42, 0)
        self.assertEqual(every, list(range(1, 100, 2)))
        sample = CAMPAIGN["pcap_hosts"](nodes, ["small"], 42, 10)
        self.assertEqual(len(sample), 10)
        self.assertTrue(set(sample) <= set(every))
        self.assertEqual(sample, CAMPAIGN["pcap_hosts"](nodes, ["small"], 42, 10))
        self.assertNotEqual(sample, CAMPAIGN["pcap_hosts"](nodes, ["small"], 43, 10))

    def test_announce_all_classes_lists_the_hosts_of_those_classes(self):
        args = CAMPAIGN["build_parser"]().parse_args(["out", "--pq2-network", "--waggle-announce-mode", "stale",
                                                      "--waggle-announce-peers", "4",
                                                      "--waggle-announce-all-classes", "supernode"])
        case = CAMPAIGN["make_pq2_case"](args, 42, 4)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a"
            original = CAMPAIGN["SHADOW"]
            try:
                CAMPAIGN["generate"].__globals__["SHADOW"] = {**original, "write_topology": lambda *a: None,
                                                             "write_shadow_yaml": lambda *a, **k: None,
                                                             "LEANSIM_BIN_DOCKER": "x"}
                CAMPAIGN["generate"](path, "waggle", case, args)
                CAMPAIGN["generate"](Path(tmp) / "g", "gossipsub", case, args)
            finally:
                CAMPAIGN["generate"].__globals__["SHADOW"] = original
            settings = json.loads((path / "proof-settings.json").read_text())
            gossip = json.loads((Path(tmp) / "g" / "proof-settings.json").read_text())
        supernodes = [n["node_id"] for n in case[1] if n["class"] == "supernode"]
        self.assertEqual(settings["waggle_announce_all_hosts"], supernodes)
        self.assertEqual(len(supernodes), 127)
        self.assertNotIn("waggle_announce_all_hosts", gossip)
        # Without the stale mode every host announces to all peers already: refused.
        argv = ["subnet-proof-campaign.py", "out", "--pq2-network", "--waggle-announce-all-classes", "supernode"]
        with unittest.mock.patch("sys.argv", argv), unittest.mock.patch("sys.stderr"), \
                self.assertRaises(SystemExit):
            CAMPAIGN["main"]()

    def test_request_caps_go_to_the_listed_classes_only_when_asked_for(self):
        def settings_for(extra):
            args = CAMPAIGN["build_parser"]().parse_args(["out", "--pq2-network", "--woof-wire-stats"] + extra)
            case = CAMPAIGN["make_pq2_case"](args, 42, 4)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a"
                original = CAMPAIGN["SHADOW"]
                try:
                    CAMPAIGN["generate"].__globals__["SHADOW"] = {**original, "write_topology": lambda *a: None,
                                                                 "write_shadow_yaml": lambda *a, **k: None,
                                                                 "LEANSIM_BIN_DOCKER": "x"}
                    CAMPAIGN["generate"](path, "waggle", case, args)
                finally:
                    CAMPAIGN["generate"].__globals__["SHADOW"] = original
                return case, json.loads((path / "proof-settings.json").read_text())
        case, settings = settings_for(["--waggle-max-outstanding", "600", "--waggle-max-outstanding-per-peer", "8",
                                       "--waggle-request-cap-classes", "small", "large",
                                       "--waggle-outstanding-series"])
        capped = [n["node_id"] for n in case[1] if n["class"] in ("small", "large")]
        self.assertEqual(settings["waggle_request_cap_hosts"], capped)
        self.assertEqual((settings["waggle_max_outstanding"], settings["waggle_max_outstanding_per_peer"]), (600, 8))
        self.assertTrue(settings["waggle_outstanding_series"])
        _, plain = settings_for([])
        for key in ("waggle_max_outstanding", "waggle_max_outstanding_per_peer", "waggle_request_cap_hosts",
                    "waggle_outstanding_series", "waggle_max_requests_per_peer"):
            self.assertNotIn(key, plain)
        _, four = settings_for(["--waggle-max-requests-per-peer", "4"])
        self.assertEqual(four["waggle_max_requests_per_peer"], 4)
        _, one = settings_for(["--waggle-max-requests-per-peer", "1"])
        self.assertNotIn("waggle_max_requests_per_peer", one)
        # Erasure coding is written only when asked for.
        self.assertNotIn("waggle_ec_data_chunks", plain)
        _, coded = settings_for(["--chunks", "128", "--waggle-ec-data-chunks", "64"])
        self.assertEqual((coded["chunks"], coded["waggle_ec_data_chunks"]), (128, 64))
        # The aggregator limit and the proof timeline too.
        self.assertNotIn("waggle_aggregator_requests_per_peer", plain)
        self.assertNotIn("woof_proof_timeline", plain)
        _, boosted = settings_for(["--waggle-aggregator-requests-per-peer", "16", "--woof-proof-timeline"])
        self.assertEqual(boosted["waggle_aggregator_requests_per_peer"], 16)
        self.assertTrue(boosted["woof_proof_timeline"])
        self.assertEqual(COLLECT["label"](boosted)[1], COLLECT["label"](plain)[1] + "+agg16")
        # The per-peer limit for listed classes only.
        case, sup = settings_for(["--waggle-max-requests-per-peer", "16",
                                  "--waggle-max-requests-per-peer-classes", "supernode"])
        nodes = {n["node_id"]: n for n in case[1]}
        self.assertEqual(sup["waggle_max_requests_per_peer_hosts"],
                         [i for i, n in nodes.items() if n["class"] == "supernode"])
        self.assertNotIn("waggle_max_requests_per_peer_hosts", four)
        self.assertEqual(COLLECT["label"](sup, nodes)[1], COLLECT["label"](plain, nodes)[1] + "+rpp16:supernode")
        self.assertEqual(COLLECT["label"](four, nodes)[1], COLLECT["label"](plain, nodes)[1] + "+rpp4")
        # Classes without a cap, and the series without the wire stats, are refused.
        for argv in (["out", "--pq2-network", "--waggle-request-cap-classes", "small"],
                     ["out", "--waggle-outstanding-series"],
                     ["out", "--waggle-max-requests-per-peer", "0"],
                     ["out", "--waggle-aggregator-requests-per-peer", "-1"],
                     ["out", "--pq2-network", "--waggle-max-requests-per-peer-classes", "supernode"],
                     ["out", "--modes", "waggle", "--chunks", "64", "--waggle-ec-data-chunks", "64"],
                     ["out", "--chunks", "128", "--waggle-ec-data-chunks", "64"]):
            with unittest.mock.patch("sys.argv", ["subnet-proof-campaign.py"] + argv), \
                    unittest.mock.patch("sys.stderr"), self.assertRaises(SystemExit):
                CAMPAIGN["main"]()

    def test_woof_wire_options_are_written_only_when_asked_for(self):
        exp = {"subnet_count": 1}
        case = (exp, [], None, [{"subnet": 0, "producer": 0}], [], [[{"subnet": 0, "producer": 0}]])
        on = ["--waggle-object-id-bytes", "48", "--waggle-header-bytes", "2607", "--waggle-send-queue", "1024",
              "--waggle-skip-complete-peers", "--waggle-skip-covering-peers", "--waggle-push-skips-received",
              "--woof-wire-stats",
              "--waggle-announce-mode", "stale", "--waggle-announce-peers", "6", "--quic-idle-timeout-ms", "300000",
              "--waggle-announce-interval-ms", "100"]
        for extra, mode, written in ((on, "waggle", True), ([], "waggle", False), (on, "announce_pull", False)):
            args = CAMPAIGN["build_parser"]().parse_args(["out", "--nodes", "16", "--subnets", "1"] + extra)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a"
                original = CAMPAIGN["SHADOW"]
                try:
                    CAMPAIGN["generate"].__globals__["SHADOW"] = {**original, "write_topology": lambda *a: None,
                                                                 "write_shadow_yaml": lambda *a, **k: None,
                                                                 "LEANSIM_BIN_DOCKER": "x"}
                    CAMPAIGN["generate"](path, mode, case, args)
                finally:
                    CAMPAIGN["generate"].__globals__["SHADOW"] = original
                settings = json.loads((path / "proof-settings.json").read_text())
            keys = {"waggle_object_id_bytes": 48, "waggle_header_bytes": 2607, "waggle_send_queue": 1024,
                    "waggle_skip_complete_peers": True, "waggle_skip_covering_peers": True,
                    "waggle_push_skips_received": True, "woof_wire_stats": True,
                    "waggle_announce_mode": "stale", "waggle_announce_peers": 6,
                    "waggle_announce_interval_ms": 100}
            for key, value in keys.items():
                self.assertEqual(settings.get(key), value if written else None, (key, mode, written))
            # The QUIC idle timeout applies to every mode.
            self.assertEqual(settings.get("quic_idle_timeout_ms"), 300000 if extra else None)
            self.assertEqual(settings["round_producers"], [[{"subnet": 0, "producer": 0}]])
