#!/usr/bin/env python3
"""MCPProof external analyzer adapter for AuditScan (process boundary only).

Reads an analyzer input JSON document on stdin and writes a
mcpproof-analyzer/v1 output document on stdout. It never imports or copies
AuditScan code and never invokes `auditscan scan` (which requires a linked
account); only the account-free attest/verify path is used.

Options:
  auditscan_bin: executable path/cmd string or list of argv (default env
                 AUDITSCAN_BIN or "auditscan")
  sign_key:      Ed25519 private key PEM passed to attest --sign-key
  public_key:    producer public key PEM passed to verify --public-key
  timeout_ms:    optional subprocess timeout (default 30000)
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile


def failed(msg, code="adapter_error"):
    return {
        "schema": "mcpproof-analyzer/v1",
        "analyzer": {"id": "auditscan", "version": "unknown", "kind": "external"},
        "evidence": [],
        "limitations": [
            "AuditScan output is static advisory evidence and never auto-allows a tool call.",
            "Adapter failure is recorded as analyzer_failure and is optional evidence only.",
        ],
        "status": "failed",
        "failure": {"code": code, "message": msg[:400]},
    }


def bin_argv(options, script_dir):
    raw = options.get("auditscan_bin") or os.environ.get("AUDITSCAN_BIN") or "auditscan"
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if not isinstance(raw, str) or not raw.strip():
        return ["auditscan"]
    if script_dir and raw in ("auditscan", "auditscan.exe"):
        local = os.path.join(script_dir, raw)
        if os.path.exists(local):
            return [local]
    return [raw]


def run(argv, timeout):
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def help_text(argv, sub, timeout):
    try:
        p = run(argv + [sub, "--help"], timeout)
        return (p.stdout or "") + (p.stderr or "")
    except Exception:
        return ""


def evidence_id(prefix, text):
    return prefix + "_" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def map_bundle(bundle, producer_verified, producer_note):
    findings = bundle.get("findings") or []
    review_ids = bundle.get("review_finding_ids") or []
    review_candidates = bundle.get("review_candidates") or 0
    if not isinstance(findings, list):
        findings = []
    if not isinstance(review_ids, list):
        review_ids = []
    evidence = []
    for i, f in enumerate(findings[:100]):
        if not isinstance(f, dict):
            continue
        label = str(f.get("family") or f.get("id") or f.get("rule_id") or f"finding-{i}")
        summary = "AuditScan confirmed/supported finding: " + label
        evidence.append(
            {
                "evidence_id": evidence_id("as_finding", f"{i}:{label}"),
                "kind": "other",
                "grade": "advisory",
                "summary": summary[:200],
                "detail": {"source": "auditscan", "finding_id": str(f.get("id") or "")[:120]},
            }
        )
    if review_candidates or review_ids:
        ids = ",".join(str(x) for x in review_ids[:20])
        evidence.append(
            {
                "evidence_id": evidence_id("as_review", f"{review_candidates}:{ids}"),
                "kind": "other",
                "grade": "review_only",
                "summary": f"AuditScan review candidates: {review_candidates}; ids: {ids or 'none'}"[:200],
                "detail": {"source": "auditscan", "review_candidates": int(review_candidates), "ids_truncated": len(review_ids) > 20},
            }
        )
    return {
        "schema": "mcpproof-analyzer/v1",
        "analyzer": {
            "id": "auditscan",
            "version": str((bundle.get("subject") or {}).get("engine_version") or "unknown")[:64],
            "kind": "external",
        },
        "evidence": evidence[:100],
        "limitations": [
            "AuditScan evidence is static and advisory or review_only; it never authorizes a tool call.",
            "Mapping uses bounded findings, review_finding_ids and review_candidates only; no SBOM or EV-* ids are promised.",
            "producer_verified=" + ("true" if producer_verified else "false") + " (" + producer_note + ")",
        ],
        "status": "ok",
    }


def main():
    try:
        raw = sys.stdin.read()
        doc = json.loads(raw) if raw.strip() else {}
    except Exception as exc:
        print(json.dumps(failed(f"invalid input JSON: {exc}", "analyzer_input_error")))
        return 0
    artifact_dir = doc.get("artifact_dir")
    options = doc.get("options") or {}
    if not isinstance(artifact_dir, str) or not artifact_dir:
        print(json.dumps(failed("artifact_dir is required", "analyzer_input_error")))
        return 0
    timeout_s = max(1.0, float(options.get("timeout_ms") or doc.get("timeout_ms") or 30000) / 1000.0)
    argv = bin_argv(options, os.path.dirname(os.path.abspath(__file__)))
    sign_key = options.get("sign_key") or os.environ.get("AUDITSCAN_ATTEST_SIGN_KEY") or ""
    public_key = options.get("public_key") or ""
    keyid = options.get("keyid") or ""

    attest_help = help_text(argv, "attest", min(timeout_s, 10))
    verify_help = help_text(argv, "verify", min(timeout_s, 10))
    can_sign = "--sign-key" in attest_help
    can_pubkey = "--public-key" in verify_help
    can_integrity_only = "--integrity-only" in verify_help

    with tempfile.TemporaryDirectory(prefix="mcpproof-auditscan-") as tmp:
        att = os.path.join(tmp, "attestation.json")
        cmd = argv + ["attest", artifact_dir, "--out", att]
        if sign_key and can_sign:
            cmd += ["--sign-key", sign_key]
        try:
            p = run(cmd, timeout_s)
        except Exception as exc:
            print(json.dumps(failed(f"attest failed to start: {exc}", "auditscan_attest_failed")))
            return 0
        if p.returncode != 0 or not os.path.exists(att):
            msg = (p.stderr or p.stdout or "").strip() or f"exit {p.returncode}"
            print(json.dumps(failed(msg, "auditscan_attest_failed")))
            return 0
        try:
            with open(att, "r", encoding="utf-8") as fh:
                bundle = json.load(fh)
        except Exception as exc:
            print(json.dumps(failed(f"cannot parse attestation: {exc}", "auditscan_bundle_invalid")))
            return 0

        producer_verified = False
        note = "no pinned producer public key provided"
        if public_key and can_pubkey:
            vargv = argv + ["verify", att, "--public-key", public_key, "--json"]
            try:
                vp = run(vargv, timeout_s)
            except Exception as exc:
                print(json.dumps(failed(f"verify failed to start: {exc}", "auditscan_verify_failed")))
                return 0
            try:
                vdoc = json.loads(vp.stdout or "{}")
            except Exception:
                vdoc = {}
            if vp.returncode != 0 or not vdoc.get("ok"):
                print(json.dumps(failed("producer verification failed with the pinned public key", "auditscan_verify_failed")))
                return 0
            producer_verified = bool(vdoc.get("producer_verified"))
            note = "pinned producer key verified" if producer_verified else "bundle verified without producer authentication"
        elif public_key and keyid:
            # No --public-key on this build; never claim producer verification.
            note = "this auditscan build cannot pin --public-key; producer_verified=false"
        elif can_integrity_only:
            try:
                run(argv + ["verify", att, "--integrity-only", "--json"], timeout_s)
            except Exception:
                pass
            note = "no pinned producer public key provided; self-attested only"
        print(json.dumps(map_bundle(bundle, producer_verified, note)))
        return 0


if __name__ == "__main__":
    sys.exit(main())
