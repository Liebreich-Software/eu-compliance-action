"""Comprehensive unit tests for Liebreich EU Compliance GitHub Action (v1.1.0)."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import run_gate


def _sample_proof(tool: str) -> dict[str, Any]:
    return {
        "alg": "Ed25519",
        "kid": "lb-ed25519-50b16adf70182856",
        "issuedAtIso": "2026-11-29T12:00:00Z",
        "payloadSha256": "a" * 64,
        "signatureB64u": "b" * 86,
        "jwksUrl": "https://liebreichsoftware.com/.well-known/jwks.json",
        "verifyUrl": "https://liebreichsoftware.com/verify/",
    }


class TestEuComplianceAction(unittest.TestCase):
    def test_bfsg_dsgvo_domain_pass_with_ed25519_proof_and_artifact(self) -> None:
        with TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "gh_output.txt"
            sum_file = Path(tmp) / "gh_summary.md"
            art_file = Path(tmp) / "report.json"

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "bfsg-check":
                    return (
                        {
                            "tool": "bfsg-check",
                            "accessibilityScore": 96,
                            "grade": "A+",
                            "findingCount": 0,
                            "findings": [],
                            "proof": _sample_proof("bfsg-check"),
                        },
                        {"x-liebreich-credits-remaining": "498"},
                    )
                if path == "dsgvo-check":
                    return (
                        {
                            "tool": "dsgvo-check",
                            "privacyScore": 92,
                            "grade": "A",
                            "findingCount": 0,
                            "findings": [],
                            "proof": _sample_proof("dsgvo-check"),
                        },
                        {"x-liebreich-credits-remaining": "497"},
                    )
                if path == "domain-audit":
                    return (
                        {
                            "tool": "domain-audit",
                            "grades": {"securityScore": 90, "securityGrade": "A"},
                            "findings": [],
                        },
                        {"x-liebreich-credits-remaining": "496"},
                    )
                if path == "verify-attestation":
                    return ({"valid": True, "status": "VALID", "reason": None}, {})
                raise AssertionError(f"Unexpected path: {path}")

            env = {
                "INPUT_URL": "https://liebreichsoftware.com",
                "INPUT_CHECKS": "bfsg,dsgvo,domain",
                "INPUT_MIN_SCORE": "85",
                "INPUT_API_KEY": "lb_live_test",
                "INPUT_ARTIFACT_PATH": str(art_file),
                "INPUT_VERIFY_ATTESTATION": "true",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
            }
            rc = run_gate.run_gate(env, post_json=fake_post)
            self.assertEqual(rc, 0)

            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["wcag_score"], "96")
            self.assertEqual(outputs["gdpr_score"], "92")
            self.assertEqual(outputs["domain_score"], "90")
            self.assertEqual(outputs["attestation_verified"], "true")
            self.assertEqual(outputs["credits_remaining"], "496")

            summary = sum_file.read_text(encoding="utf-8")
            self.assertIn("Ed25519 Proof-Carrying Attestations", summary)
            self.assertIn("VALID", summary)
            self.assertIn("496", summary)

            artifact = json.loads(art_file.read_text(encoding="utf-8"))
            self.assertTrue(artifact["passed"])
            self.assertEqual(len(artifact["attestations"]), 2)
            self.assertIn("bfsg", artifact["results"])

    def test_website_360_and_company_enrich_checks(self) -> None:
        with TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "gh_output.txt"
            sum_file = Path(tmp) / "gh_summary.md"
            art_file = Path(tmp) / "report360.json"

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "website-360-check":
                    return (
                        {
                            "tool": "website-360-check",
                            "overallScore": 94,
                            "overallGrade": "A",
                            "totalFindingCount": 1,
                            "pillars": {
                                "dsgvo": {"score": 95},
                                "bfsg": {"score": 100},
                                "impressum": {"score": 90},
                                "cyber": {"score": 88},
                            },
                            "proof": _sample_proof("website-360-check"),
                        },
                        {},
                    )
                if path == "company-enrich":
                    return (
                        {
                            "tool": "company-enrich",
                            "domain": "stripe.com",
                            "companyProfile": {"name": "Stripe", "legalForm": "Inc.", "country": "US", "lei": "549300XYZ", "vatId": None},
                            "infrastructureAndSecurity": {"mailProvider": "Google Workspace", "dmarcPolicy": "reject", "securityScore": 95, "securityGrade": "A+", "tlsVersion": "TLSv1.3"},
                            "techStack": [{"name": "Cloudflare", "category": "CDN"}],
                            "techStackCount": 12,
                            "hiring": {"hiringVelocityBand": "HIGH", "totalOpenRoles": 85},
                            "proof": _sample_proof("company-enrich"),
                        },
                        {},
                    )
                if path == "verify-attestation":
                    return ({"valid": True, "status": "VALID", "reason": None}, {})
                raise AssertionError(f"Unexpected path: {path}")

            env = {
                "INPUT_URL": "https://stripe.com",
                "INPUT_CHECKS": "website-360,company-enrich",
                "INPUT_MIN_SCORE": "80",
                "INPUT_ARTIFACT_PATH": str(art_file),
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
            }
            rc = run_gate.run_gate(env, post_json=fake_post)
            self.assertEqual(rc, 0)
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["overall_360_score"], "94")
            self.assertEqual(outputs["wcag_score"], "100")
            self.assertEqual(outputs["attestation_verified"], "true")

            summary = sum_file.read_text(encoding="utf-8")
            self.assertIn("B2B Company Enrichment Profile", summary)
            self.assertIn("agent-credits-19", summary)
            self.assertIn("api-pro-49", summary)

    def test_tampered_ed25519_proof_fails_gate(self) -> None:
        with TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "out.txt"
            sum_file = Path(tmp) / "sum.md"

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "bfsg-check":
                    return (
                        {
                            "tool": "bfsg-check",
                            "accessibilityScore": 100,
                            "grade": "A+",
                            "findingCount": 0,
                            "findings": [],
                            "proof": _sample_proof("bfsg-check"),
                        },
                        {},
                    )
                if path == "verify-attestation":
                    return ({"valid": False, "status": "TAMPERED", "reason": "payload_hash_mismatch"}, {})
                raise AssertionError(path)

            env = {
                "INPUT_URL": "https://example.com",
                "INPUT_CHECKS": "bfsg",
                "INPUT_MIN_SCORE": "50",
                "INPUT_ARTIFACT_PATH": "",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
            }
            rc = run_gate.run_gate(env, post_json=fake_post)
            self.assertEqual(rc, 1)
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["attestation_verified"], "false")
            self.assertIn("TAMPERED", sum_file.read_text(encoding="utf-8"))

    def test_low_score_and_http_402_fail_cleanly(self) -> None:
        def low_score_post(path: str, payload: dict[str, Any], api_key: str):
            return ({"tool": "bfsg-check", "accessibilityScore": 40, "grade": "F", "findingCount": 9, "findings": []}, {})

        rc = run_gate.run_gate(
            {"INPUT_URL": "https://example.com", "INPUT_CHECKS": "bfsg", "INPUT_MIN_SCORE": "80", "INPUT_ARTIFACT_PATH": ""},
            post_json=low_score_post,
        )
        self.assertEqual(rc, 1)

        def wallet_empty_post(path: str, payload: dict[str, Any], api_key: str):
            raise run_gate.WalletExhaustedError("0 credits left")

        rc402 = run_gate.run_gate(
            {"INPUT_URL": "https://example.com", "INPUT_CHECKS": "bfsg", "INPUT_API_KEY": "lb_live_empty"},
            post_json=wallet_empty_post,
        )
        self.assertEqual(rc402, 1)

    def test_nis2_erechnung_and_sticky_pr_comment_create_and_update(self) -> None:
        with TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "out.txt"
            sum_file = Path(tmp) / "sum.md"
            xml_file = Path(tmp) / "invoice.xml"
            xml_file.write_text("<Invoice><ID>INV-1</ID></Invoice>", encoding="utf-8")
            event_file = Path(tmp) / "event.json"
            event_file.write_text(json.dumps({"pull_request": {"number": 42}}), encoding="utf-8")

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "nis2-supplier-check":
                    return (
                        {
                            "tool": "nis2-supplier-check",
                            "overallRiskScore": 91,
                            "onboardingDecision": "APPROVE",
                            "criticalGaps": [],
                            "proof": _sample_proof("nis2-supplier-check"),
                        },
                        {},
                    )
                if path == "erechnung-check":
                    self.assertIn("xml", payload)
                    return (
                        {
                            "tool": "erechnung-check",
                            "valid": True,
                            "format": "XRechnung 3.0",
                            "errors": [],
                            "proof": _sample_proof("erechnung-check"),
                        },
                        {},
                    )
                if path == "verify-attestation":
                    return ({"valid": True, "status": "VALID", "reason": None}, {})
                raise AssertionError(path)

            gh_calls: list[tuple[str, str, dict[str, Any] | None]] = []

            def fake_gh_create(method: str, url: str, token: str, payload: dict[str, Any] | None):
                gh_calls.append((method, url, payload))
                if method == "GET":
                    return []
                return {"id": 999}

            env = {
                "INPUT_URL": "https://liebreichsoftware.com",
                "INPUT_CHECKS": "nis2,erechnung",
                "INPUT_ERECHNUNG_FILE": str(xml_file),
                "INPUT_MIN_SCORE": "80",
                "INPUT_ARTIFACT_PATH": "",
                "INPUT_COMMENT_ON_PR": "true",
                "INPUT_GITHUB_TOKEN": "ghs_test_token",
                "GITHUB_REPOSITORY": "acme/web",
                "GITHUB_EVENT_PATH": str(event_file),
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
            }
            rc = run_gate.run_gate(env, post_json=fake_post, gh_api=fake_gh_create)
            self.assertEqual(rc, 0)
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["nis2_score"], "91")
            self.assertEqual(outputs["erechnung_valid"], "true")
            self.assertEqual(gh_calls[0][0], "GET")
            self.assertEqual(gh_calls[1][0], "POST")
            self.assertIn("/issues/42/comments", gh_calls[1][1])
            assert gh_calls[1][2] is not None
            self.assertIn(run_gate.PR_COMMENT_MARKER, gh_calls[1][2]["body"])
            self.assertIn("badge.svg", gh_calls[1][2]["body"])

            # Second run should PATCH the existing sticky comment instead of spamming a new one
            gh_calls_2: list[tuple[str, str, dict[str, Any] | None]] = []

            def fake_gh_update(method: str, url: str, token: str, payload: dict[str, Any] | None):
                gh_calls_2.append((method, url, payload))
                if method == "GET":
                    return [{"id": 777, "body": f"{run_gate.PR_COMMENT_MARKER}\nold"}]
                return {"id": 777}

            rc2 = run_gate.run_gate(env, post_json=fake_post, gh_api=fake_gh_update)
            self.assertEqual(rc2, 0)
            self.assertEqual(gh_calls_2[1][0], "PATCH")
            self.assertIn("/issues/comments/777", gh_calls_2[1][1])

    def test_erechnung_red_failure_prints_fix_hint_without_dummy_url(self) -> None:
        with TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "out.txt"
            sum_file = Path(tmp) / "sum.md"
            xml_file = Path(tmp) / "invalid-invoice.xml"
            xml_file.write_text("<Invoice><ID>INV-RED</ID></Invoice>", encoding="utf-8")

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "erechnung-check":
                    return (
                        {
                            "tool": "erechnung-check",
                            "validEn16931": False,
                            "complianceStatus": "INVALID",
                            "profile": "XRechnung 3.0",
                            "score": 0,
                            "findings": [{"ruleId": "BR-DE-01", "severity": "critical", "title": "Missing buyer reference"}],
                        },
                        {},
                    )
                raise AssertionError(path)

            env = {
                "INPUT_CHECKS": "erechnung",
                "INPUT_ERECHNUNG_FILE": str(xml_file),
                "INPUT_MIN_SCORE": "80",
                "INPUT_ARTIFACT_PATH": "",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
            }
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = run_gate.run_gate(env, post_json=fake_post)

            self.assertEqual(rc, 1)
            self.assertIn("BR-DE-01", stderr.getvalue())
            self.assertIn(run_gate.ERECHNUNG_FIX_HINT, stderr.getvalue())
            self.assertNotIn("fixpaket-48h.html", run_gate.ERECHNUNG_FIX_HINT)
            self.assertIn("https://liebreichsoftware.com/de/e-rechnung-48h-fix/?src=gh-action", run_gate.ERECHNUNG_FIX_HINT)
            self.assertIn(run_gate.ERECHNUNG_FIX_HINT, stdout.getvalue())
            summary = sum_file.read_text(encoding="utf-8")
            self.assertIn(f"\n{run_gate.ERECHNUNG_FIX_HINT}\n", summary)
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["erechnung_valid"], "false")

    def test_erechnung_green_pass_has_no_fix_hint(self) -> None:
        with TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "out.txt"
            sum_file = Path(tmp) / "sum.md"
            xml_file = Path(tmp) / "valid-invoice.xml"
            xml_file.write_text("<Invoice><ID>INV-GREEN</ID></Invoice>", encoding="utf-8")

            def fake_post(path: str, payload: dict[str, Any], api_key: str):
                if path == "erechnung-check":
                    return (
                        {
                            "tool": "erechnung-check",
                            "validEn16931": True,
                            "complianceStatus": "VALID",
                            "profile": "XRechnung 3.0",
                            "score": 100,
                            "findings": [],
                        },
                        {},
                    )
                raise AssertionError(path)

            env = {
                "INPUT_CHECKS": "erechnung",
                "INPUT_ERECHNUNG_FILE": str(xml_file),
                "INPUT_MIN_SCORE": "80",
                "INPUT_ARTIFACT_PATH": "",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
            }
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = run_gate.run_gate(env, post_json=fake_post)

            self.assertEqual(rc, 0)
            self.assertNotIn(run_gate.ERECHNUNG_FIX_HINT, stdout.getvalue())
            self.assertNotIn(run_gate.ERECHNUNG_FIX_HINT, stderr.getvalue())
            self.assertNotIn(run_gate.ERECHNUNG_FIX_HINT, sum_file.read_text(encoding="utf-8"))
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(outputs["erechnung_valid"], "true")


if __name__ == "__main__":
    unittest.main()
