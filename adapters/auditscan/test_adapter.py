#!/usr/bin/env python3
"""Tests for the AuditScan external analyzer adapter using a fake executable."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ADAPTER = os.path.join(HERE, "auditscan_analyzer.py")

FAKE = r'''
import json, os, sys
args = sys.argv[1:]
if len(args) >= 2 and args[1] == "--help":
    if args[0] == "attest":
        print("usage: auditscan attest [--out OUT] [--sign-key SIGN_KEY] source")
    elif args[0] == "verify":
        print("usage: auditscan verify [--public-key PUBLIC_KEY] [--integrity-only] [--json] file")
    elif args[0] == "scan":
        sys.stderr.write("scan must never be called by the adapter\n")
        sys.exit(9)
    sys.exit(0)
if args and args[0] == "attest":
    out = args[args.index("--out") + 1]
    if "--sign-key" not in args:
        sys.stderr.write("sign-key required by fake\n")
        sys.exit(2)
    bundle = {
        "schema": "auditscan/attestation/v2",
        "subject": {"engine_version": "0.1.0"},
        "findings": [{"id": "F1", "family": "Demo"}],
        "review_finding_ids": ["R1", "R2"],
        "review_candidates": 2,
    }
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh)
    sys.exit(0)
if args and args[0] == "verify":
    if "--public-key" in args:
        key = args[args.index("--public-key") + 1]
        ok = not key.endswith("wrong.pem")
        print(json.dumps({"ok": ok, "signed": True, "producer_verified": ok, "keyid": "k_test"}))
        sys.exit(0 if ok else 1)
    if "--integrity-only" in args:
        print(json.dumps({"ok": True, "signed": True, "producer_verified": False}))
        sys.exit(0)
sys.exit(3)
'''


class AdapterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fake = os.path.join(self.tmp.name, "fake_auditscan.py")
        with open(self.fake, "w", encoding="utf-8") as fh:
            fh.write(FAKE)
        self.artifact = os.path.join(self.tmp.name, "server")
        os.makedirs(self.artifact)

    def tearDown(self):
        self.tmp.cleanup()

    def invoke(self, options):
        payload = {"artifact_dir": self.artifact, "options": options}
        p = subprocess.run(
            [sys.executable, ADAPTER],
            input=json.dumps(payload),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_success_pinned_producer(self):
        out = self.invoke(
            {
                "auditscan_bin": [sys.executable, self.fake],
                "sign_key": "producer.pem",
                "public_key": "producer.pub.pem",
            }
        )
        self.assertEqual(out["schema"], "mcpproof-analyzer/v1")
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["analyzer"]["id"], "auditscan")
        self.assertEqual(out["analyzer"]["version"], "0.1.0")
        grades = [(e["grade"], e["kind"]) for e in out["evidence"]]
        self.assertIn(("advisory", "other"), grades)
        self.assertIn(("review_only", "other"), grades)
        self.assertTrue(any("producer_verified=true" in x for x in out["limitations"]))
        # Never auto-allow represented; every evidence item is advisory/review_only.
        self.assertTrue(all(e["grade"] in ("advisory", "review_only") for e in out["evidence"]))

    def test_unverified_without_public_key(self):
        out = self.invoke({"auditscan_bin": [sys.executable, self.fake], "sign_key": "producer.pem"})
        self.assertEqual(out["status"], "ok")
        self.assertTrue(any("producer_verified=false" in x for x in out["limitations"]))

    def test_wrong_public_key_fails(self):
        out = self.invoke(
            {
                "auditscan_bin": [sys.executable, self.fake],
                "sign_key": "producer.pem",
                "public_key": "wrong.pem",
            }
        )
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["failure"]["code"], "auditscan_verify_failed")

    def test_missing_binary_fails(self):
        out = self.invoke({"auditscan_bin": [os.path.join(self.tmp.name, "missing-bin")]})
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["evidence"], [])

    def test_missing_artifact_is_failure(self):
        payload = {"artifact_dir": "", "options": {}}
        p = subprocess.run(
            [sys.executable, ADAPTER],
            input=json.dumps(payload),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        out = json.loads(p.stdout)
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["failure"]["code"], "analyzer_input_error")


if __name__ == "__main__":
    unittest.main()
