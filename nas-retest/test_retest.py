import json
import unittest
from pathlib import Path
from unittest.mock import patch

import retest


class CandidateTests(unittest.TestCase):
    def test_h3_samples_each_subnet_even_with_incumbent(self) -> None:
        endpoints = json.loads((Path(__file__).parents[1] / "admin/ips.json").read_text())
        old = {"protocol": "MASQUE_H3", "ip": "162.159.198.1", "port": 443}
        with patch.object(retest.random, "choice", side_effect=lambda seq: seq[0]):
            rows = retest.build_full_subnet_candidates(endpoints, {"jp": [old]})
        self.assertEqual(rows[0], dict(old, incumbent=True))
        fresh = [r for r in rows if r["protocol"] == "MASQUE_H3" and not r["incumbent"]]
        self.assertCountEqual(
            [retest.subnet24(r["ip"]) for r in fresh],
            {retest.subnet24(ip) for ip in endpoints["MASQUE"]["ips"]},
        )
        self.assertNotIn(old["ip"], [r["ip"] for r in fresh])

    def test_explicit_h3_pool_and_last_host(self) -> None:
        pool = {"ips": ["192.0.2.0/24", "192.0.2.1", "bad", "::1"], "ports": [500]}
        with patch.object(retest.random, "choice", side_effect=lambda seq: seq[-1]):
            rows = retest.build_full_subnet_candidates({"MASQUE_H3": pool}, {})
        self.assertEqual([(r["ip"], r["port"]) for r in rows], [("192.0.2.254", 500)])

    def test_shared_region_requires_both_landings(self) -> None:
        samples = {"sg": [30] * 5, "sg66": [60] * 4}
        names = ["sg", "sg66"]
        self.assertEqual(retest.shared_samples(names, samples), samples["sg66"])
        self.assertEqual(retest.shared_samples(names, {"sg": [30] * 5}), [])
