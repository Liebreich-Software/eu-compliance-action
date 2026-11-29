#!/usr/bin/env python3
"""Zero-dependency Python stdlib runner for Liebreich EU Compliance GitHub Action (v1.1.0)."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

API_BASE = "https://liebreichsoftware.com/api/v1"
JWKS_URL = "https://liebreichsoftware.com/.well-known/jwks.json"
VERIFY_URL = "https://liebreichsoftware.com/verify/"
USER_AGENT = "Liebreich-EU-Compliance-GitHubAction/1.1.0"


class WalletExhaustedError(RuntimeError):
    """Raised on HTTP 402 when a prepaid Liebreich wallet has 0 credits remaining."""


def _default_post_json(
    path: str,
    payload: dict[str, Any],
    api_key: str,
    *,
    api_base: str = API_BASE,
    timeout: float = 25.0,
) -> tuple[dict[str, Any], dict[str, str]]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(f"{api_base.rstrip('/')}/{path.lstrip('/')}", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return json.loads(resp.read().decode("utf-8")), resp_headers
    except urllib.error.HTTPError as exc:
        err_txt = exc.read().decode("utf-8", errors="replace")
        if exc.code == 402:
            raise WalletExhaustedError(
                "Prepaid Liebreich wallet has 0 credits remaining. Top up 500 Pro calls (€19 one-time, never expires): "
                "https://liebreichsoftware.com/pricing/?plan=agent-credits-19"
            ) from exc
        raise RuntimeError(f"{path} HTTP {exc.code}: {err_txt}") from exc


def write_output(key: str, val: object, output_file: str | None = None) -> None:
    out_file = output_file if output_file is not None else os.environ.get("GITHUB_OUTPUT")
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={val}\n")


def _extract_host(target: str) -> str:
    parsed = urllib.parse.urlparse(target if "://" in target else f"https://{target}")
    return (parsed.hostname or target).strip()


def _parse_bool(raw: str | None, default: bool = True) -> bool:
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _normalize_checks(raw_checks: str) -> list[str]:
    alias_map = {
        "bfsg": "bfsg",
        "wcag": "bfsg",
        "eaa": "bfsg",
        "dsgvo": "dsgvo",
        "gdpr": "dsgvo",
        "domain": "domain",
        "cyber": "domain",
        "website-360": "website-360",
        "website360": "website-360",
        "360": "website-360",
        "company-enrich": "company-enrich",
        "company_enrich": "company-enrich",
        "enrich": "company-enrich",
    }
    ordered: list[str] = []
    for token in raw_checks.split(","):
        key = token.strip().lower()
        if not key:
            continue
        canonical = alias_map.get(key)
        if canonical and canonical not in ordered:
            ordered.append(canonical)
    return ordered


def run_gate(
    env: dict[str, str],
    *,
    post_json: Callable[[str, dict[str, Any], str], tuple[dict[str, Any], dict[str, str]]] | None = None,
) -> int:
    poster = post_json or _default_post_json
    url = (env.get("INPUT_URL") or "").strip()
    checks = _normalize_checks(env.get("INPUT_CHECKS") or "bfsg,dsgvo")
    min_score = int(env.get("INPUT_MIN_SCORE") or "80")
    api_key = (env.get("INPUT_API_KEY") or "").strip()
    artifact_path_raw = env.get("INPUT_ARTIFACT_PATH")
    if artifact_path_raw is None:
        artifact_path_raw = "liebreich-compliance-report.json"
    artifact_path_str = artifact_path_raw.strip()
    verify_proofs = _parse_bool(env.get("INPUT_VERIFY_ATTESTATION"), default=True)
    gh_output = env.get("GITHUB_OUTPUT")
    gh_summary = env.get("GITHUB_STEP_SUMMARY")

    if not url:
        print("::error::Missing required 'url' input.", file=sys.stderr)
        return 1
    if not checks:
        print("::error::No valid checks specified in 'checks' input.", file=sys.stderr)
        return 1

    md = [
        f"## 🛡️ EU Website Compliance Gate — `{url}`",
        "",
        "| Check | Score | Grade | Findings | Status |",
        "|---|---:|:-:|---:|---|",
    ]
    failed = False
    details: list[str] = []
    enrichment_lines: list[str] = []
    results_by_check: dict[str, dict[str, Any]] = {}
    attestation_rows: list[dict[str, Any]] = []
    credits_remaining: str | None = None

    def call_and_track(path: str, payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal credits_remaining
        res, hdrs = poster(path, payload, api_key)
        rem = hdrs.get("x-liebreich-credits-remaining")
        if rem is not None and str(rem).strip() != "":
            credits_remaining = str(rem).strip()
        return res

    def check_proof(check_id: str, res: dict[str, Any]) -> None:
        nonlocal failed
        proof = res.get("proof")
        if not isinstance(proof, dict):
            return
        row: dict[str, Any] = {
            "check": check_id,
            "alg": proof.get("alg"),
            "kid": proof.get("kid"),
            "issuedAtIso": proof.get("issuedAtIso"),
            "payloadSha256": proof.get("payloadSha256"),
            "verifyUrl": proof.get("verifyUrl") or VERIFY_URL,
            "jwksUrl": proof.get("jwksUrl") or JWKS_URL,
            "verified": None,
            "status": "SKIPPED",
            "reason": None,
        }
        if verify_proofs:
            try:
                ver, _ = poster("verify-attestation", res, "")
                is_valid = bool(ver.get("valid"))
                row["verified"] = is_valid
                row["status"] = str(ver.get("status") or ("VALID" if is_valid else "INVALID"))
                row["reason"] = ver.get("reason")
                if not is_valid:
                    failed = True
            except Exception as exc:
                row["verified"] = False
                row["status"] = "VERIFY_ERROR"
                row["reason"] = str(exc)
                failed = True
        attestation_rows.append(row)

    try:
        for chk in checks:
            if chk == "bfsg":
                res = call_and_track("bfsg-check", {"domain": url})
                results_by_check["bfsg"] = res
                score = int(res.get("accessibilityScore") or 0)
                grade = res.get("grade", "—")
                cnt = int(res.get("findingCount") or 0)
                write_output("wcag_score", score, gh_output)
                ok = score >= min_score
                if not ok:
                    failed = True
                md.append(f"| **WCAG 2.2 AA / EAA / § 14 BFSG** | `{score}/100` | **{grade}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")
                for f in (res.get("findings") or [])[:5]:
                    fix = f.get("suggestedHtmlFix")
                    fix_note = f" → `{fix}`" if fix else " *(unlock all fixes via €19 Wallet or API Pro)*"
                    details.append(f"- **[WCAG {f.get('wcagCriterion')}] `{f.get('ruleId')}`** ({f.get('severity')}): {f.get('remediation')}{fix_note}")
                check_proof("bfsg", res)

            elif chk == "dsgvo":
                res = call_and_track("dsgvo-check", {"domain": url})
                results_by_check["dsgvo"] = res
                score = int(res.get("privacyScore") or 0)
                grade = res.get("grade", "—")
                cnt = int(res.get("findingCount") or 0)
                write_output("gdpr_score", score, gh_output)
                ok = score >= min_score
                if not ok:
                    failed = True
                md.append(f"| **GDPR / § 25 TDDDG Cookies & Fonts** | `{score}/100` | **{grade}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")
                for f in (res.get("findings") or [])[:5]:
                    details.append(f"- **[GDPR `{f.get('ruleId')}`]** ({f.get('severity')}): {f.get('title')}")
                check_proof("dsgvo", res)

            elif chk == "domain":
                host = _extract_host(url)
                res = call_and_track("domain-audit", {"domain": host})
                results_by_check["domain"] = res
                grades = res.get("grades") or {}
                score = int(grades.get("securityScore") or 0)
                grade = grades.get("securityGrade", "—")
                cnt = len(res.get("findings") or [])
                write_output("domain_score", score, gh_output)
                ok = score >= min_score
                if not ok:
                    failed = True
                md.append(f"| **Domain SPF / DMARC / TLS** | `{score}/100` | **{grade}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")
                check_proof("domain", res)

            elif chk == "website-360":
                res = call_and_track("website-360-check", {"domain": url})
                results_by_check["website-360"] = res
                score = int(res.get("overallScore") or 0)
                grade = res.get("overallGrade", "—")
                cnt = int(res.get("totalFindingCount") or 0)
                pil = res.get("pillars") or {}
                write_output("overall_360_score", score, gh_output)
                if "bfsg" not in checks and isinstance(pil.get("bfsg"), dict):
                    write_output("wcag_score", int(pil["bfsg"].get("score") or 0), gh_output)
                if "dsgvo" not in checks and isinstance(pil.get("dsgvo"), dict):
                    write_output("gdpr_score", int(pil["dsgvo"].get("score") or 0), gh_output)
                if "domain" not in checks and isinstance(pil.get("cyber"), dict):
                    write_output("domain_score", int(pil["cyber"].get("score") or 0), gh_output)
                ok = score >= min_score
                if not ok:
                    failed = True
                md.append(f"| **360° EU Website Audit (4 Pillars)** | `{score}/100` | **{grade}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")
                details.append(
                    f"- **360° Pillars:** GDPR `{ (pil.get('dsgvo') or {}).get('score', '—') }/100` · "
                    f"WCAG/BFSG `{ (pil.get('bfsg') or {}).get('score', '—') }/100` · "
                    f"Imprint `{ (pil.get('impressum') or {}).get('score', '—') }/100` · "
                    f"Cyber `{ (pil.get('cyber') or {}).get('score', '—') }/100`"
                )
                check_proof("website-360", res)

            elif chk == "company-enrich":
                host = _extract_host(url)
                res = call_and_track("company-enrich", {"domain": host})
                results_by_check["company-enrich"] = res
                prof = res.get("companyProfile") or {}
                inf = res.get("infrastructureAndSecurity") or {}
                hiring = res.get("hiring") or {}
                sec_score = int(inf.get("securityScore") or 0)
                sec_grade = inf.get("securityGrade") or "—"
                md.append(f"| **B2B Company & Hiring Enrichment** | `{sec_score}/100` | **{sec_grade}** | — | ℹ️ ENRICHED |")
                techs = ", ".join(t.get("name", "") for t in (res.get("techStack") or [])[:6] if isinstance(t, dict)) or "—"
                enrichment_lines.extend([
                    f"- **Legal Entity:** `{prof.get('name') or host}` ({prof.get('legalForm') or '—'}, {prof.get('country') or '—'}) · LEI: `{prof.get('lei') or '—'}` · VAT: `{prof.get('vatId') or '—'}`",
                    f"- **Mail & Cyber:** `{inf.get('mailProvider') or '—'}` · DMARC: `{inf.get('dmarcPolicy') or '—'}` · TLS: `{inf.get('tlsVersion') or '—'}`",
                    f"- **Tech Stack ({res.get('techStackCount', 0)}):** {techs}",
                    f"- **ATS Hiring Velocity:** `{hiring.get('hiringVelocityBand') or 'QUIET'}` ({hiring.get('totalOpenRoles', 0)} open roles)",
                ])
                check_proof("company-enrich", res)
    except WalletExhaustedError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if details:
        md.extend(["", "### Top Detected Issues & Breakdown", *details])

    if enrichment_lines:
        md.extend(["", "### B2B Company Enrichment Profile", *enrichment_lines])

    if attestation_rows:
        all_verified = all(r["verified"] is True for r in attestation_rows)
        att_flag = "true" if (verify_proofs and all_verified) else ("none" if not verify_proofs else "false")
        write_output("attestation_verified", att_flag, gh_output)
        md.extend([
            "",
            "### 🔐 Ed25519 Proof-Carrying Attestations",
            "",
            "| Check | Key ID (`kid`) | Canonical SHA-256 | Verification |",
            "|---|---|---|---|",
        ])
        for row in attestation_rows:
            sha_short = f"`{str(row.get('payloadSha256') or '')[:16]}…`" if row.get("payloadSha256") else "—"
            badge = "✅ VALID" if row["verified"] is True else ("⏭️ SKIPPED" if row["verified"] is None else f"❌ {row['status']}")
            md.append(f"| `{row['check']}` | `{row.get('kid') or '—'}` | {sha_short} | {badge} ([Verify]({row['verifyUrl']})) |")
    else:
        write_output("attestation_verified", "none", gh_output)

    if credits_remaining is not None:
        write_output("credits_remaining", credits_remaining, gh_output)
        md.extend(["", f"> 💳 **Prepaid Wallet Telemetry:** `{credits_remaining}` Pro credits remaining."])

    if artifact_path_str:
        artifact_doc = {
            "schema": "liebreich-ci-compliance-artifact/v1",
            "generatedAtIso": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target": url,
            "checks": checks,
            "minScore": min_score,
            "passed": not failed,
            "jwksUrl": JWKS_URL,
            "verifyUrl": VERIFY_URL,
            "attestations": attestation_rows,
            "results": results_by_check,
        }
        art_path = Path(artifact_path_str)
        art_path.parent.mkdir(parents=True, exist_ok=True)
        art_path.write_text(json.dumps(artifact_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        write_output("artifact_path", str(art_path), gh_output)
        md.extend(["", f"📦 **Proof-Carrying JSON Artifact:** `{art_path}` (upload with `actions/upload-artifact@v4` for ISO 27001 / NIS2 / DORA / BFSG audit trails)."])

    if not api_key:
        q = urllib.parse.quote(url, safe="")
        md.extend([
            "",
            f"> 💡 **CI/CD Pro Tip:** Running on the public demo tier (`8 req/min`). Unlock **120 req/min + full copy-paste HTML fixes & unmasked contacts** with a **[€19 Prepaid Dev/Agent Wallet (500 Pro calls, never expires, zero subscription)](https://liebreichsoftware.com/pricing/?plan=agent-credits-19&q={q})**, unlimited **[€49/mo API Pro](https://liebreichsoftware.com/pricing/?plan=api-pro-49&q={q})**, or a one-time **[€39 Quick-Fix Pack](https://liebreichsoftware.com/pricing/?plan=quick-fix-39&q={q})**.",
        ])

    summary_text = "\n".join(md) + "\n"
    print(summary_text)
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as fh:
            fh.write(summary_text)

    if failed:
        print(f"::error::Compliance gate failed (minimum required score: {min_score}/100 or invalid Ed25519 attestation).", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    return run_gate(dict(os.environ))


if __name__ == "__main__":
    raise SystemExit(main())
