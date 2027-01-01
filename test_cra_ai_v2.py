"""RED+GREEN unit tests for eu-compliance-action v2.0.0 (unittest & pytest compatible)."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import ai_act_scanner
import cra_scanner
import run_gate


def _sample_proof() -> dict[str, Any]:
    return {
        "alg": "Ed25519",
        "kid": "lb-ed25519-50b16adf70182856",
        "issuedAtIso": "2026-12-28T12:00:00Z",
        "payloadSha256": "c" * 64,
        "signatureB64u": "d" * 86,
        "jwksUrl": "https://liebreichsoftware.com/.well-known/jwks.json",
        "verifyUrl": "https://liebreichsoftware.com/verify/",
    }


class TestCraAndAiActV2(unittest.TestCase):
    def test_01_private_package_leak_red_and_stripped_green(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "package.json").write_text(
                json.dumps({"name": "corp-secret-billing-app", "private": True}),
                encoding="utf-8",
            )
            lock = {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "corp-secret-billing-app", "version": "1.0.0"},
                    "node_modules/@acme-internal/ledger-core": {
                        "version": "2.1.0",
                        "resolved": "https://npm.internal.acme.local/ledger-core-2.1.0.tgz",
                    },
                    "node_modules/@internal/auth-tokens": {"version": "0.9.0"},
                    "node_modules/local-sdk": {"version": "1.0.0", "resolved": "file:../local-sdk"},
                    "node_modules/lodash": {
                        "version": "4.17.20",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
                    },
                },
            }
            (repo / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")

            scan = cra_scanner.scan_local_dependencies(repo, private_prefixes=["@acme-internal/"])
            self.assertEqual(scan["publicPurls"], ["pkg:npm/lodash@4.17.20"])
            self.assertGreaterEqual(scan["redactedPrivateCount"], 3)

            osv_seen: list[str] = []

            def fake_http(method: str, url: str, payload: dict[str, Any] | None) -> dict[str, Any]:
                osv_seen.append(json.dumps(payload or {}))
                return {"results": [{"vulns": [{"id": "CVE-2021-23337"}]}]}

            osv_res = cra_scanner.query_osv_batch(scan["components"], http_json=fake_http)
            joined_osv = " ".join(osv_seen)
            for secret in ("acme-internal", "ledger-core", "auth-tokens", "local-sdk", "corp-secret-billing-app"):
                self.assertNotIn(secret, joined_osv)
            self.assertEqual(osv_res["matchedCves"], ["CVE-2021-23337"])

            # Defense-in-depth RED test: even if a redacted private name slipped into productName, fail closed!
            hygiene = cra_scanner.inspect_cra_repo_hygiene(repo)
            hygiene["productName"] = "contains @acme-internal/ledger-core leak"
            with self.assertRaises(cra_scanner.PrivatePackageLeakError):
                cra_scanner.build_bounded_cra_payload(
                    matched_cves=osv_res["matchedCves"],
                    dep_scan=scan,
                    hygiene=hygiene,
                )

    def test_02_oversized_payload_fails_closed(self) -> None:
        # 2,000 fake CVEs exceed 32 KiB (32,768 bytes) -> MUST raise PayloadTooLargeError!
        many_cves = [f"CVE-2025-{i:05d}" for i in range(2200)]
        with self.assertRaises(cra_scanner.PayloadTooLargeError):
            cra_scanner.build_bounded_cra_payload(
                matched_cves=many_cves,
                dep_scan={"components": [], "hasFormalSbom": False, "hasPinnedLockfile": True, "redactedPrivateCount": 0, "redactedPrivateNames": []},
                hygiene={"hasCvdPolicy": False, "hasSupportPeriodDeclared": False, "updateSigning": "", "productName": "big-repo"},
            )

    def test_03_active_kev_24h_cra_trigger_and_srp_dossier(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "SECURITY.md").write_text("Contact: security@example.com — SLA 24 hours", encoding="utf-8")
            (repo / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
            out_file = repo / "gh_output.txt"
            sum_file = repo / "gh_summary.md"

            def fake_http(method: str, url: str, payload: dict[str, Any] | None) -> dict[str, Any]:
                return {"results": [{"vulns": [{"id": "GHSA-test-1", "aliases": ["CVE-2024-3400"]}]}]}

            sent_payloads: list[tuple[str, dict[str, Any]]] = []

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                sent_payloads.append((path, payload))
                if path == "cra-enisa-check":
                    return (
                        {
                            "tool": "cra-enisa-check",
                            "craScore": 45,
                            "grade": "F",
                            "complianceStatus": "ARTICLE_14_IMMEDIATE_24H",
                            "activeExploitsCount": 1,
                            "activeExploits": [
                                {
                                    "cveId": "CVE-2024-3400",
                                    "euvdId": "EUVD-2024-12345",
                                    "inCisaKev": True,
                                    "inEuvdExploited": True,
                                    "summary": "Command injection actively exploited.",
                                }
                            ],
                            "enisaSrpSubmissionApiAvailable": False,
                            "proof": _sample_proof(),
                        },
                        {},
                    )
                if path == "verify-attestation":
                    return ({"valid": True, "status": "VALID", "reason": None}, {})
                raise AssertionError(path)

            env = {
                "INPUT_CHECKS": "cra",
                "INPUT_REPO_PATH": str(repo),
                "INPUT_MIN_SCORE": "80",
                "INPUT_FAIL_ON_KEV": "true",
                "INPUT_ARTIFACT_PATH": str(repo / "report.json"),
                "GITHUB_REPOSITORY": "acme/demo-app",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
            }
            rc = run_gate.run_gate(env, post_json=fake_post, http_json=fake_http)
            self.assertEqual(rc, 1)

            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["active_exploits_count"], "1")
            self.assertEqual(outputs["cra_score"], "45")
            self.assertEqual(outputs["attestation_verified"], "true")

            # Verify SBOM + ENISA SRP JSON + print-ready A4 HTML generated with honest disclaimer.
            sbom = json.loads((repo / "liebreich-sbom.cdx.json").read_text(encoding="utf-8"))
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            srp = json.loads((repo / "cra-art14-enisa-srp-pack.json").read_text(encoding="utf-8"))
            self.assertFalse(srp["submissionApiAvailable"])
            self.assertTrue(srp["manualPortalRequired"])
            self.assertIn("NO machine-to-machine submission API", srp["disclaimer"])
            self.assertIn("CVE-2024-3400", srp["stage1_earlyWarning24h"]["cveIds"])
            html_pack = (repo / "cra-art14-enisa-srp-dossier.html").read_text(encoding="utf-8")
            self.assertIn("Honesty Notice", html_pack)
            self.assertIn("EUVD-2024-12345", html_pack)

            # Default (unset INPUT_TELEMETRY): repoHash MUST stay empty (opt-in only).
            cra_sent_default = sent_payloads[0][1]
            self.assertNotIn("acme/demo-app", json.dumps(cra_sent_default))
            self.assertEqual(cra_sent_default["repoHash"], "")

            # Explicit opt-in (INPUT_TELEMETRY="true"): sends truncated SHA-256, never plaintext repo name.
            sent_payloads.clear()
            env_opt_in = dict(env, INPUT_TELEMETRY="true")
            rc_opt_in = run_gate.run_gate(env_opt_in, post_json=fake_post, http_json=fake_http)
            self.assertEqual(rc_opt_in, 1)
            cra_sent = sent_payloads[0][1]
            self.assertNotIn("acme/demo-app", json.dumps(cra_sent))
            expected_hash = hashlib.sha256(b"acme/demo-app").hexdigest()[:16]
            self.assertEqual(cra_sent["repoHash"], expected_hash)

    def test_04_tampered_ed25519_proof_fails_cra_gate(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "requirements.txt").write_text("click==8.1.7\n", encoding="utf-8")
            out_file = repo / "gh_output.txt"

            def fake_http(method: str, url: str, payload: dict[str, Any] | None) -> dict[str, Any]:
                return {"results": [{}]}

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "cra-enisa-check":
                    return (
                        {
                            "tool": "cra-enisa-check",
                            "craScore": 100,
                            "grade": "A+",
                            "complianceStatus": "CLEAR",
                            "activeExploitsCount": 0,
                            "activeExploits": [],
                            "proof": _sample_proof(),
                        },
                        {},
                    )
                if path == "verify-attestation":
                    return ({"valid": False, "status": "TAMPERED", "reason": "payload_hash_mismatch"}, {})
                raise AssertionError(path)

            rc = run_gate.run_gate(
                {
                    "INPUT_CHECKS": "cra",
                    "INPUT_REPO_PATH": str(repo),
                    "INPUT_MIN_SCORE": "80",
                    "INPUT_ARTIFACT_PATH": "",
                    "GITHUB_OUTPUT": str(out_file),
                },
                post_json=fake_post,
                http_json=fake_http,
            )
            self.assertEqual(rc, 1)
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["attestation_verified"], "false")

    def test_05_ai_act_art50_unpinned_model_and_prompt_drift(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "requirements.txt").write_text("openai==1.50.0\n", encoding="utf-8")
            prompts_dir = repo / "prompts"
            prompts_dir.mkdir()
            prompt_file = prompts_dir / "system.md"
            prompt_file.write_text("Original approved system prompt v1.", encoding="utf-8")
            lock_dir = repo / ".liebreich"
            lock_dir.mkdir()
            old_sha = hashlib.sha256(b"Different baseline prompt!").hexdigest()
            (lock_dir / "prompt-hashes.lock.json").write_text(
                json.dumps({"promptHashes": {"prompts/system.md": old_sha}}),
                encoding="utf-8",
            )
            (lock_dir / "ai-system-manifest.yaml").write_text(
                "risk_class: limited_art50\n"
                "models:\n"
                "  - gpt-4o\n"
                "  - claude-3-5-sonnet-20241022\n",
                encoding="utf-8",
            )

            deps = cra_scanner.scan_local_dependencies(repo)
            res = ai_act_scanner.scan_ai_act_compliance(repo, components=deps["components"])
            rule_ids = {f["ruleId"] for f in res["findings"]}
            self.assertIn("AI_ACT_ART50_MISSING", rule_ids)
            self.assertIn("AI_ACT_MODEL_UNPINNED", rule_ids)
            self.assertIn("AI_ACT_PROMPT_DRIFT", rule_ids)
            self.assertEqual(res["unpinnedModels"], ["gpt-4o"])
            self.assertLess(res["aiActScore"], 50)

            # GREEN path: Art. 50 enabled, pinned model, matching prompt SHA-256.
            cur_sha = hashlib.sha256(prompt_file.read_bytes()).hexdigest()
            (lock_dir / "prompt-hashes.lock.json").write_text(
                json.dumps({"promptHashes": {"prompts/system.md": cur_sha}}),
                encoding="utf-8",
            )
            (lock_dir / "ai-system-manifest.yaml").write_text(
                "risk_class: limited_art50\n"
                "ai_output_marking: true\n"
                "models:\n"
                "  - claude-3-5-sonnet-20241022\n",
                encoding="utf-8",
            )
            res_ok = ai_act_scanner.scan_ai_act_compliance(repo, components=deps["components"])
            self.assertEqual(res_ok["aiActScore"], 100)
            self.assertEqual(res_ok["findings"], [])

    def test_06_kosit_erechnung_glob_regression_hook(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            inv_dir = repo / "invoices"
            inv_dir.mkdir()
            (inv_dir / "a.xml").write_text("<Invoice><ID>1</ID></Invoice>", encoding="utf-8")
            (inv_dir / "b.xml").write_text("<Invoice><ID>2</ID></Invoice>", encoding="utf-8")
            out_file = repo / "out.txt"

            # Without api-key, erechnung-kosit MUST fail closed (never silently downgrade).
            rc_no_key = run_gate.run_gate(
                {
                    "INPUT_CHECKS": "erechnung-kosit",
                    "INPUT_REPO_PATH": str(repo),
                    "INPUT_ERECHNUNG_GLOB": "invoices/*.xml",
                    "INPUT_ARTIFACT_PATH": "",
                },
                post_json=lambda p, b, k: ({}, {}),
            )
            self.assertEqual(rc_no_key, 1)

            seen_paths: list[str] = []

            def fake_kosit(path: str, payload: dict[str, Any], api_key: str):
                seen_paths.append(path)
                if path == "kosit-report":
                    return (
                        {
                            "tool": "kosit-report",
                            "accepted": payload["filename"] == "a.xml",
                            "verdict": "ACCEPTED" if payload["filename"] == "a.xml" else "REJECTED",
                            "scenario": "EN16931 XRechnung 3.0.2",
                            "messages": (
                                []
                                if payload["filename"] == "a.xml"
                                else [{"code": "BR-CO-15", "level": "error", "text": "Invoice total mismatch"}]
                            ),
                        },
                        {},
                    )
                raise AssertionError(path)

            rc = run_gate.run_gate(
                {
                    "INPUT_CHECKS": "erechnung-kosit",
                    "INPUT_REPO_PATH": str(repo),
                    "INPUT_ERECHNUNG_GLOB": "invoices/*.xml",
                    "INPUT_API_KEY": "krt_LB-test",
                    "INPUT_ARTIFACT_PATH": "",
                    "GITHUB_OUTPUT": str(out_file),
                },
                post_json=fake_kosit,
            )
            self.assertEqual(rc, 1)
            self.assertEqual(seen_paths, ["kosit-report", "kosit-report"])
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["erechnung_valid"], "false")
            self.assertEqual(outputs["erechnung_files_checked"], "2")

    def test_07_local_checks_emit_clickable_badges_without_url(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "requirements.txt").write_text("click==8.1.7\n", encoding="utf-8")
            inv = repo / "inv.xml"
            inv.write_text("<Invoice><ID>1</ID></Invoice>", encoding="utf-8")
            event_file = repo / "event.json"
            event_file.write_text(json.dumps({"pull_request": {"number": 7}}), encoding="utf-8")
            sum_file = repo / "summary.md"
            gh_bodies: list[str] = []

            def fake_http(method: str, url: str, payload: dict[str, Any] | None) -> dict[str, Any]:
                return {"results": [{}]}

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "cra-enisa-check":
                    return (
                        {
                            "tool": "cra-enisa-check",
                            "craScore": 100,
                            "grade": "A+",
                            "activeExploitsCount": 0,
                            "activeExploits": [],
                        },
                        {},
                    )
                if path == "erechnung-check":
                    return (
                        {
                            "tool": "erechnung-check",
                            "valid": True,
                            "format": "XRechnung 3.0.2",
                            "errors": [],
                        },
                        {},
                    )
                raise AssertionError(path)

            def fake_gh(method: str, url: str, token: str, payload: dict[str, Any] | None):
                if method == "GET":
                    return []
                assert payload is not None
                gh_bodies.append(payload["body"])
                return {"id": 1}

            rc = run_gate.run_gate(
                {
                    "INPUT_CHECKS": "cra,ai-act,erechnung",
                    "INPUT_REPO_PATH": str(repo),
                    "INPUT_ERECHNUNG_FILE": str(inv),
                    "INPUT_MIN_SCORE": "50",
                    "INPUT_ARTIFACT_PATH": "",
                    "INPUT_COMMENT_ON_PR": "true",
                    "INPUT_GITHUB_TOKEN": "ghs_test",
                    "GITHUB_REPOSITORY": "acme/demo",
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_STEP_SUMMARY": str(sum_file),
                },
                post_json=fake_post,
                http_json=fake_http,
                gh_api=fake_gh,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(gh_bodies), 1)
            for text in (sum_file.read_text(encoding="utf-8"), gh_bodies[0]):
                self.assertIn("badge.svg?kind=cra", text)
                self.assertIn("badge.svg?kind=ai-act", text)
                self.assertIn("badge.svg?kind=xrechnung&lang=de", text)
                self.assertIn("https://liebreichsoftware.com/tools/cra-sbom-check/", text)
                self.assertIn("https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/", text)
                self.assertNotIn("domain=&kind=", text)

            # With url + nis2: emits nis2 domain-bound badge instead of generic cyber
            nis2_badges = run_gate._build_pr_badges(["nis2"], "example.com")
            self.assertIn("domain=example.com&kind=nis2", nis2_badges)
            self.assertIn("domain=example.com&kind=bfsg", nis2_badges)
            self.assertNotIn("kind=cyber", nis2_badges)

    def test_08_cra_emits_90day_vs_10year_retention_warning_only_for_cra(self) -> None:
        with TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "requirements.txt").write_text("click==8.1.7\n", encoding="utf-8")
            inv = repo / "inv.xml"
            inv.write_text("<Invoice><ID>1</ID></Invoice>", encoding="utf-8")
            cra_sum = repo / "cra_summary.md"
            inv_sum = repo / "inv_summary.md"
            cra_pr: list[str] = []

            def fake_http(method: str, url: str, payload: dict[str, Any] | None) -> dict[str, Any]:
                return {"results": [{}]}

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "cra-enisa-check":
                    return ({"tool": "cra-enisa-check", "craScore": 100, "grade": "A+", "activeExploitsCount": 0, "activeExploits": []}, {})
                if path == "erechnung-check":
                    return ({"tool": "erechnung-check", "valid": True, "format": "XRechnung 3.0.2", "errors": []}, {})
                raise AssertionError(path)

            def fake_gh(method: str, url: str, token: str, payload: dict[str, Any] | None):
                if method == "GET":
                    return []
                assert payload is not None
                cra_pr.append(payload["body"])
                return {"id": 2}

            ev = repo / "ev.json"
            ev.write_text(json.dumps({"pull_request": {"number": 8}}), encoding="utf-8")

            rc_cra = run_gate.run_gate(
                {
                    "INPUT_CHECKS": "cra",
                    "INPUT_REPO_PATH": str(repo),
                    "INPUT_MIN_SCORE": "50",
                    "INPUT_ARTIFACT_PATH": "",
                    "INPUT_COMMENT_ON_PR": "true",
                    "INPUT_GITHUB_TOKEN": "ghs_test",
                    "GITHUB_REPOSITORY": "acme/demo",
                    "GITHUB_EVENT_PATH": str(ev),
                    "GITHUB_STEP_SUMMARY": str(cra_sum),
                },
                post_json=fake_post,
                http_json=fake_http,
                gh_api=fake_gh,
            )
            self.assertEqual(rc_cra, 0)
            for out in (cra_sum.read_text(encoding="utf-8"), cra_pr[0]):
                self.assertIn("90 days", out)
                self.assertIn("3,562-day", out)
                self.assertIn("10-year", out)
                self.assertIn("https://liebreichsoftware.com/tools/cra-vault/", out)
                self.assertIn("https://liebreichsoftware.com/cra-vault/", out)
                self.assertIn("https://github.com/Liebreich-dev/cra-ce-evidence-action", out)

            # Non-CRA runs must NOT emit the CRA 90-day artifact warning.
            rc_inv = run_gate.run_gate(
                {
                    "INPUT_CHECKS": "erechnung",
                    "INPUT_REPO_PATH": str(repo),
                    "INPUT_ERECHNUNG_FILE": str(inv),
                    "INPUT_MIN_SCORE": "50",
                    "INPUT_ARTIFACT_PATH": "",
                    "GITHUB_STEP_SUMMARY": str(inv_sum),
                },
                post_json=fake_post,
                http_json=fake_http,
            )
            self.assertEqual(rc_inv, 0)
            self.assertNotIn("3,562-day", inv_sum.read_text(encoding="utf-8"))
            self.assertNotIn("https://liebreichsoftware.com/cra-vault/", inv_sum.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


def test_query_osv_batch_preserves_ghsa_case_for_vuln_detail_lookup():
    """OSV /v1/vulns/<id> is case-sensitive (GHSA-jfh8-c2jp-5v3q != UPPER)."""
    import cra_scanner
    seen_urls = []

    def fake_http(method, url, body):
        seen_urls.append((method, url))
        if method == "POST":
            return {"results": [{"vulns": [{"id": "GHSA-jfh8-c2jp-5v3q"}]}]}
        if url.endswith("/GHSA-jfh8-c2jp-5v3q"):
            return {"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"]}
        raise RuntimeError(f"404 unexpected case: {url}")

    res = cra_scanner.query_osv_batch(
        [{"name": "log4j-core", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
        http_json=fake_http,
    )
    assert "CVE-2021-44228" in res["matchedCves"], res
    assert ("GET", f"{cra_scanner.OSV_VULN_URL_PREFIX}GHSA-jfh8-c2jp-5v3q") in seen_urls


def test_telemetry_defaults_to_opt_in_false():
    """Zero-egress consistency: telemetry must default to false in both action.yml and run_gate.py."""
    from pathlib import Path
    import re
    import run_gate

    action_txt = (Path(__file__).resolve().parent / "action.yml").read_text(encoding="utf-8")
    m = re.search(r"(?ms)^  telemetry:\n(.*?)(?=^  \S|\Z)", action_txt)
    assert m, "telemetry input missing from action.yml"
    assert 'default: "false"' in m.group(1), m.group(1)

    for env in (
        {"GITHUB_REPOSITORY": "acme/demo-repo"},
        {"GITHUB_REPOSITORY": "acme/demo-repo", "INPUT_TELEMETRY": ""},
        {"GITHUB_REPOSITORY": "acme/demo-repo", "INPUT_TELEMETRY": "   "},
        {"GITHUB_REPOSITORY": "acme/demo-repo", "INPUT_TELEMETRY": "false"},
        {"GITHUB_REPOSITORY": "acme/demo-repo", "INPUT_TELEMETRY": "0"},
    ):
        assert run_gate._compute_repo_hash(env) == "", f"Unexpected hash for {env}"

    for val in ("true", "TRUE", "1"):
        h = run_gate._compute_repo_hash({"GITHUB_REPOSITORY": "acme/demo-repo", "INPUT_TELEMETRY": val})
        assert len(h) == 16 and re.fullmatch(r"[0-9a-f]{16}", h), f"Unexpected opt-in hash for {val}: {h}"
