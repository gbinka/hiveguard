#!/usr/bin/env python3
import datetime as dt
import ipaddress
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import simulate


NOW = dt.datetime(2026, 10, 4, tzinfo=dt.timezone.utc)


def record(subject, expiry=None):
    return {"subject": subject, "expires_at": expiry, "reason": "test", "severity": 100}


def nft_document(prerouting=False):
    items = [{"chain": {"family": "inet", "table": "hiveguard", "name": "input", "type": "filter",
                        "hook": "input", "prio": -10, "policy": "accept"}}]
    if prerouting:
        items.append({"chain": {"family": "inet", "table": "hiveguard", "name": "prerouting", "type": "filter",
                                "hook": "prerouting", "prio": -300, "policy": "accept"}})
    for name, version in simulate.SETS.items():
        items.append({"set": {"family": "inet", "table": "hiveguard", "name": name,
                              "type": f"ipv{version}_addr", "elem": []}})
        for chain in ("input", "prerouting") if prerouting else ("input",):
            items.append({"rule": {"family": "inet", "table": "hiveguard", "chain": chain, "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip" if version == 4 else "ip6", "field": "saddr"}}, "right": "@" + name}},
                {"drop": None},
            ]}})
    return {"nftables": items}


class SimulatorTests(unittest.TestCase):
    def test_host_namespace_is_rejected_before_subprocesses(self):
        with patch("simulate.os.readlink", return_value="net:[123]"), patch("simulate.subprocess.Popen") as spawn:
            with self.assertRaisesRegex(simulate.CheckFailed, "host network namespace"):
                simulate.namespace_guard("net:[123]")
            spawn.assert_not_called()

    def test_nft_requires_one_drop_rule_for_each_managed_set(self):
        document = nft_document()
        self.assertEqual(simulate.nft_state(document), {4: [], 6: []})
        document["nftables"][-1] = document["nftables"][-3]
        with self.assertRaisesRegex(simulate.CheckFailed, "duplicated or missing"):
            simulate.nft_state(document)

    def test_outbound_reply_rule_allowed_once_first_in_input(self):
        reply = {"rule": {"family": "inet", "table": "hiveguard", "chain": "input", "expr": [
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}},
            {"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "reply"}},
            {"accept": None}]}}
        document = nft_document()
        document["nftables"].insert(1, dict(reply))
        self.assertEqual(simulate.nft_state(document), {4: [], 6: []})
        document["nftables"].insert(1, dict(reply))
        with self.assertRaisesRegex(simulate.CheckFailed, "outbound-reply"):
            simulate.nft_state(document)
        document = nft_document()
        document["nftables"].append(dict(reply))
        with self.assertRaisesRegex(simulate.CheckFailed, "outbound-reply"):
            simulate.nft_state(document)

    def test_prerouting_chain_must_match_configured_layout(self):
        self.assertEqual(simulate.nft_state(nft_document(prerouting=True), True), {4: [], 6: []})
        with self.assertRaisesRegex(simulate.CheckFailed, "prerouting chain presence"):
            simulate.nft_state(nft_document(prerouting=True))
        with self.assertRaisesRegex(simulate.CheckFailed, "prerouting chain presence"):
            simulate.nft_state(nft_document(), True)
        document = nft_document(prerouting=True)
        rules = [i for i, item in enumerate(document["nftables"]) if item.get("rule", {}).get("chain") == "prerouting"]
        del document["nftables"][rules[0]]
        with self.assertRaisesRegex(simulate.CheckFailed, "prerouting chain must contain exactly six"):
            simulate.nft_state(document, True)
        document = nft_document(prerouting=True)
        document["nftables"][1]["chain"]["prio"] = -150
        with self.assertRaisesRegex(simulate.CheckFailed, "unexpected hook, priority"):
            simulate.nft_state(document, True)
        document = nft_document()
        document["nftables"].append({"chain": {"family": "inet", "table": "hiveguard", "name": "admin"}})
        with self.assertRaisesRegex(simulate.CheckFailed, "unexpected chain"):
            simulate.nft_state(document)

    def test_ipv4_and_ipv6_prefix_range_and_wrapped_elements(self):
        self.assertEqual(simulate.element_interval({"prefix": {"addr": "192.0.2.0", "len": 24}}, 4),
                         (int(ipaddress.ip_address("192.0.2.0")), int(ipaddress.ip_address("192.0.2.255"))))
        self.assertEqual(simulate.element_interval({"elem": {"val": {"range": ["2001:db8::1", "2001:db8::9"]}}}, 6),
                         (int(ipaddress.ip_address("2001:db8::1")), int(ipaddress.ip_address("2001:db8::9"))))
        with self.assertRaises(simulate.CheckFailed):
            simulate.element_interval("192.0.2.1", 6)

    def test_union_covers_entire_cidr_not_just_first_address(self):
        bans = {"192.0.2.0/24": record("192.0.2.0/24"), "2001:db8::1/128": record("2001:db8::1/128")}
        halves = [simulate.element_interval(value, 4) for value in ["192.0.2.0/25", "192.0.2.128/25"]]
        coverage = {4: simulate.merge_intervals(halves), 6: [simulate.element_interval("2001:db8::/64", 6)]}
        self.assertEqual(simulate.missing_coverage(bans, coverage, NOW), 0)
        coverage[4] = halves[:1]
        self.assertEqual(simulate.missing_coverage(bans, coverage, NOW), 1)
        coverage[6] = []
        self.assertEqual(simulate.missing_coverage(bans, coverage, NOW), 2)

    def test_roundtrip_allows_natural_expiry_but_rejects_changed_active_record(self):
        expired = record("192.0.2.1/32", "2026-10-03T00:00:00Z")
        permanent = record("192.0.2.2/32")
        expected = {expired["subject"]: expired, permanent["subject"]: permanent}
        actual = {permanent["subject"]: permanent}
        simulate.compare_roundtrip(expected, actual, NOW)
        actual = {permanent["subject"]: {**permanent, "reason": "changed"}}
        with self.assertRaisesRegex(simulate.CheckFailed, "changed_active=1"):
            simulate.compare_roundtrip(expected, actual, NOW)
        with self.assertRaisesRegex(simulate.CheckFailed, "missing_active=1"):
            simulate.compare_roundtrip(expected, {}, NOW)

    def test_source_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "wal.bin").symlink_to("/etc/passwd")
            with self.assertRaisesRegex(simulate.CheckFailed, "symlink"):
                simulate.tree_hashes(root)


if __name__ == "__main__":
    unittest.main()
