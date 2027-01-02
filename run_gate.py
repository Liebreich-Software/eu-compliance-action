#!/usr/bin/env python3
"""Zero-dependency Python stdlib runner for Liebreich EU Compliance GitHub Action (v2.0.0).

Supports:
- EU CRA Art. 14 (24h ENISA EUVD / CISA KEV) with 100% local zero-egress SBOM/lockfile parsing
- EU AI Act Art. 50 & Annex III/IV model-pinning + SHA-256 prompt-drift check (local)
- KoSIT v1.6.3 XRechnung 3.0.2 / EN 16931 CI regression hook (single file or glob <= 10)
- WCAG 2.2 AA / EAA / BFSG, GDPR / § 25 TDDDG, Domain, Website-360, NIS2/DORA, B2B Enrich
- RFC-8785 Ed25519 proof verification via POST /api/v1/verify-attestation
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import ai_act_scanner
import ci_security_scanner
import cra_scanner

API_BASE = "https://liebreichsoftware.com/api/v1"
JWKS_URL = "https://liebreichsoftware.com/.well-known/jwks.json"
VERIFY_URL = "https://liebreichsoftware.com/verify/"
USER_AGENT = "Liebreich-EU-Compliance-GitHubAction/2.0.5"
PR_COMMENT_MARKER = "<!-- liebreich-compliance-gate -->"
ERECHNUNG_FIX_HINT = (
    "Rejected e-invoice? €19 Batch-25 Cross-Device GoBD ZIP / KoSIT v1.6.3 Report (§ 19 UStG): "
    "https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/?paket=erechnung-batch25-19#batch25-root | "
    "€390 48h export fix -> https://liebreichsoftware.com/de/e-rechnung-48h-fix/?src=gh-action"
)
CRA_RETENTION_WARNING = (
    "GitHub Actions deletes uploaded CI artifacts after 90 days (max 400d Enterprise), leaving a 3,562-day gap vs. "
    "EU CRA Art. 13(10) / Annex VII 10-year (3,652-day) technical-file retention. "
    "Free zero-egress SBOM & 90-day expiry grader (1,874 KEV / 585 EUVD CVEs): https://liebreichsoftware.com/tools/cra-vault/ · "
    "Free MIT RFC 3161 release-bundle Action: https://github.com/Liebreich-dev/cra-ce-evidence-action · "
    "Managed 10-year WORM Vault (€149/mo Founding, final price § 19 UStG): https://liebreichsoftware.com/cra-vault/"
)
MAX_ERECHNUNG_GLOB_FILES = 10
LOCAL_ONLY_CHECKS = frozenset({"erechnung", "erechnung-kosit", "cra", "ai-act", "ci-security"})


class WalletExhaustedError(RuntimeError):
    """Raised on HTTP 402 when a prepaid Liebreich wallet has 0 credits remaining."""


def _default_post_json(
    path: str,
    payload: dict[str, Any],
    api_key: str,
    *,
    api_base: str = API_BASE,
    timeout: float = 25.0,
    extra_headers: dict[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if extra_headers:
        headers.update(extra_headers)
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
                "Prepaid Liebreich wallet has 0 credits remaining. Top up 2,000 Pro calls (€19 one-time, never expires): "
                "https://liebreichsoftware.com/pricing/?plan=agent-credits-19&src=gh-action#instant-checkout | "
                "Annual Save 20% (€470.40/yr): https://liebreichsoftware.com/pricing/?plan=api-pro-49&billing_interval=year&src=gh-action#instant-checkout | "
                "No card? Corporate Quote PDF (Net-14): https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=api-pro-49&billing_interval=year&lang=en"
            ) from exc
        raise RuntimeError(f"{path} HTTP {exc.code}: {err_txt}") from exc


def write_output(key: str, val: object, output_file: str | None = None) -> None:
    out_file = output_file if output_file is not None else os.environ.get("GITHUB_OUTPUT")
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={val}\n")


def _build_pr_badges(checks: list[str], host_for_badge: str) -> str:
    """Build honest clickable Shields-style SVG badge markdown for PR comments & job summaries."""
    badges: list[str] = []
    if host_for_badge:
        q_host = urllib.parse.quote(host_for_badge, safe="")
        badges.append(
            f"[![WCAG 2.2 AA](https://liebreichsoftware.com/api/v1/badge.svg?domain={q_host}&kind=bfsg)](https://liebreichsoftware.com/verify/?domain={q_host})"
        )
        if "nis2" in checks:
            badges.append(
                f"[![NIS2 / DORA](https://liebreichsoftware.com/api/v1/badge.svg?domain={q_host}&kind=nis2)](https://liebreichsoftware.com/verify/?domain={q_host})"
            )
        else:
            badges.append(
                f"[![Cyber Hygiene](https://liebreichsoftware.com/api/v1/badge.svg?domain={q_host}&kind=cyber)](https://liebreichsoftware.com/verify/?domain={q_host})"
            )
    elif "nis2" in checks:
        badges.append(
            "[![NIS2 / DORA](https://liebreichsoftware.com/api/v1/badge.svg?kind=nis2)](https://liebreichsoftware.com/verify/)"
        )
    if "cra" in checks:
        badges.append(
            "[![EU CRA Art. 14 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=cra)](https://liebreichsoftware.com/tools/cra-sbom-check/)"
        )
    if "ai-act" in checks:
        badges.append(
            "[![EU AI Act · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=ai-act)](https://liebreichsoftware.com/tools/cra-sbom-check/)"
        )
    if "erechnung" in checks or "erechnung-kosit" in checks:
        badges.append(
            "[![XRechnung 3.0.2 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=xrechnung&lang=de)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)"
        )
    return " ".join(badges)


def _extract_host(target: str) -> str:
    parsed = urllib.parse.urlparse(target if "://" in target else f"https://{target}")
    return (parsed.hostname or target).strip()


def _parse_bool(raw: str | None, default: bool = True) -> bool:
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _compute_repo_hash(env: dict[str, str]) -> str:
    if not _parse_bool(env.get("INPUT_TELEMETRY"), default=False):
        return ""
    repo = (env.get("GITHUB_REPOSITORY") or "").strip().lower()
    if not repo:
        return ""
    return hashlib.sha256(repo.encode("utf-8")).hexdigest()[:16]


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
        "nis2": "nis2",
        "dora": "nis2",
        "supplier": "nis2",
        "company-enrich": "company-enrich",
        "company_enrich": "company-enrich",
        "enrich": "company-enrich",
        "erechnung": "erechnung",
        "xrechnung": "erechnung",
        "zugferd": "erechnung",
        "en16931": "erechnung",
        "erechnung-kosit": "erechnung-kosit",
        "kosit": "erechnung-kosit",
        "cra": "cra",
        "cra-enisa": "cra",
        "enisa": "cra",
        "ai-act": "ai-act",
        "ai_act": "ai-act",
        "aiact": "ai-act",
        "ci-security": "ci-security",
        "ci_security": "ci-security",
        "zeroci": "ci-security",
        "gha-security": "ci-security",
        "gha_security": "ci-security",
        "ci-supply-chain": "ci-security",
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


def _erechnung_is_valid(res: dict[str, Any]) -> bool:
    for field in ("accepted", "valid", "validEn16931"):
        raw_valid = res.get(field)
        if raw_valid is not None:
            if isinstance(raw_valid, str):
                return raw_valid.strip().lower() in ("1", "true", "yes", "valid", "accepted")
            return bool(raw_valid)
    status = str(res.get("verdict") or res.get("complianceStatus") or "").strip().upper()
    return status in ("VALID", "COMPLIANT", "PASS", "ACCEPTED") if status else False


def _erechnung_failure_state(res: dict[str, Any], min_score: int) -> tuple[bool, int, int, bool]:
    errors = res.get("errors")
    if errors is None:
        if isinstance(res.get("messages"), list):
            errors = [m for m in res["messages"] if isinstance(m, dict) and str(m.get("level") or "").lower() in ("error", "fatal")]
        else:
            errors = res.get("findings") or []
    error_count = len(errors) if isinstance(errors, list) else (1 if errors else 0)
    is_valid = _erechnung_is_valid(res)
    raw_score = res.get("score", res.get("validationScore"))
    if raw_score is None:
        score = 100 if is_valid else 0
    else:
        try:
            score = int(raw_score)
        except (TypeError, ValueError):
            score = 0
    rejected = (not is_valid) or error_count > 0 or score < min_score
    return rejected, score, error_count, is_valid


def _collect_erechnung_files(repo_root: Path, single_file: str, glob_pattern: str) -> list[Path]:
    found: list[Path] = []
    if single_file:
        p = Path(single_file)
        if not p.is_absolute() and not p.exists():
            p = repo_root / p
        if not p.is_file():
            raise RuntimeError(f"erechnung-file not found: {single_file}")
        found.append(p)
    if glob_pattern:
        pat = glob_pattern.strip()
        if pat.startswith("/") or ".." in Path(pat).parts:
            raise RuntimeError(f"Unsafe erechnung-glob rejected: {glob_pattern}")
        root_res = repo_root.resolve()
        for match in sorted(root_res.glob(pat)):
            if not match.is_file() or match.is_symlink():
                continue
            try:
                match.resolve().relative_to(root_res)
            except ValueError:
                continue
            if match not in found:
                found.append(match)
            if len(found) >= MAX_ERECHNUNG_GLOB_FILES:
                break
    if not found:
        raise RuntimeError("Check 'erechnung' requires 'erechnung-file' or matching 'erechnung-glob'.")
    return found


def _default_github_api(
    method: str,
    url: str,
    token: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> Any:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def _detect_pr_number(env: dict[str, str]) -> int | None:
    event_path = (env.get("GITHUB_EVENT_PATH") or "").strip()
    if event_path and Path(event_path).is_file():
        try:
            ev = json.loads(Path(event_path).read_text(encoding="utf-8"))
            pr = ev.get("pull_request")
            if isinstance(pr, dict) and isinstance(pr.get("number"), int):
                return pr["number"]
            num = ev.get("number")
            if isinstance(num, int):
                return num
        except Exception:
            pass
    ref = (env.get("GITHUB_REF") or "").strip()
    parts = ref.split("/")
    if len(parts) >= 3 and parts[1] == "pull" and parts[2].isdigit():
        return int(parts[2])
    return None


def post_or_update_pr_comment(
    env: dict[str, str],
    markdown_body: str,
    *,
    gh_api: Callable[[str, str, str, dict[str, Any] | None], Any] | None = None,
) -> bool:
    token = (env.get("INPUT_GITHUB_TOKEN") or env.get("GITHUB_TOKEN") or "").strip()
    repo = (env.get("GITHUB_REPOSITORY") or "").strip()
    pr_number = _detect_pr_number(env)
    if not token or not repo or not pr_number:
        return False
    api_base = (env.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
    caller = gh_api or _default_github_api
    full_body = f"{PR_COMMENT_MARKER}\n{markdown_body}"
    comments_url = f"{api_base}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
    try:
        existing = caller("GET", comments_url, token, None)
        target_id = None
        if isinstance(existing, list):
            for item in existing:
                if isinstance(item, dict) and PR_COMMENT_MARKER in str(item.get("body") or ""):
                    target_id = item.get("id")
                    break
        if target_id:
            caller("PATCH", f"{api_base}/repos/{repo}/issues/comments/{target_id}", token, {"body": full_body})
        else:
            caller("POST", f"{api_base}/repos/{repo}/issues/{pr_number}/comments", token, {"body": full_body})
        return True
    except Exception as exc:
        print(f"::warning::Could not post PR compliance comment: {exc}", file=sys.stderr)
        return False


def _invoice_payload(inv_path: Path) -> dict[str, Any]:
    raw_bytes = inv_path.read_bytes()
    if inv_path.suffix.lower() == ".pdf" or raw_bytes.startswith(b"%PDF"):
        return {
            "pdfBase64": base64.b64encode(raw_bytes).decode("ascii"),
            "filename": inv_path.name,
        }
    return {
        "xml": raw_bytes.decode("utf-8", errors="replace"),
        "filename": inv_path.name,
    }


def run_gate(
    env: dict[str, str],
    *,
    post_json: Callable[[str, dict[str, Any], str], tuple[dict[str, Any], dict[str, str]]] | None = None,
    gh_api: Callable[[str, str, str, dict[str, Any] | None], Any] | None = None,
    http_json: Callable[[str, str, dict[str, Any] | None], dict[str, Any]] | None = None,
) -> int:
    using_default_poster = post_json is None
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
    comment_on_pr = _parse_bool(env.get("INPUT_COMMENT_ON_PR"), default=False)
    erechnung_file_str = (env.get("INPUT_ERECHNUNG_FILE") or "").strip()
    erechnung_glob_str = (env.get("INPUT_ERECHNUNG_GLOB") or "").strip()
    kosit_mode = _parse_bool(env.get("INPUT_KOSIT_MODE"), default=False)
    sbom_file_str = (env.get("INPUT_SBOM_FILE") or "").strip()
    cra_manifest_str = (env.get("INPUT_CRA_MANIFEST") or "").strip()
    ai_manifest_str = (env.get("INPUT_AI_MANIFEST") or "").strip()
    private_prefixes_raw = (env.get("INPUT_PRIVATE_PREFIXES") or "").strip()
    fail_on_kev = _parse_bool(env.get("INPUT_FAIL_ON_KEV"), default=True)
    generate_srp_draft = _parse_bool(env.get("INPUT_GENERATE_SRP_DRAFT"), default=False)
    repo_root = Path(env.get("INPUT_REPO_PATH") or env.get("GITHUB_WORKSPACE") or ".").resolve()
    repo_hash = _compute_repo_hash(env)
    gh_output = env.get("GITHUB_OUTPUT")
    gh_summary = env.get("GITHUB_STEP_SUMMARY")

    if not url and not set(checks).issubset(LOCAL_ONLY_CHECKS):
        print("::error::Missing required 'url' input.", file=sys.stderr)
        return 1
    if not checks:
        print("::error::No valid checks specified in 'checks' input.", file=sys.stderr)
        return 1

    target_label = url or erechnung_file_str or erechnung_glob_str or repo_root.name
    host_for_badge = _extract_host(url) if url else ""
    md = [
        f"## 🛡️ EU Compliance Gate — `{target_label}`",
        "",
    ]
    badge_line = _build_pr_badges(checks, host_for_badge)
    if badge_line:
        md.extend([badge_line, ""])
    md.extend([
        "| Check | Score | Grade | Findings | Status |",
        "|---|---:|:-:|---:|---|",
    ])
    failed = False
    erechnung_fix_needed = False
    cra_ran = False
    details: list[str] = []
    enrichment_lines: list[str] = []
    results_by_check: dict[str, dict[str, Any]] = {}
    attestation_rows: list[dict[str, Any]] = []
    credits_remaining: str | None = None
    cached_dep_scan: dict[str, Any] | None = None

    def get_dep_scan(extra_prefixes: list[str] | None = None) -> dict[str, Any]:
        nonlocal cached_dep_scan
        if cached_dep_scan is None or extra_prefixes:
            cli_prefixes = [p.strip() for p in private_prefixes_raw.split(",") if p.strip()]
            all_prefixes = cli_prefixes + list(extra_prefixes or [])
            cached_dep_scan = cra_scanner.scan_local_dependencies(
                repo_root,
                sbom_file=sbom_file_str,
                private_prefixes=all_prefixes,
            )
        return cached_dep_scan

    def call_and_track(path: str, payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal credits_remaining
        if using_default_poster and repo_hash:
            res, hdrs = _default_post_json(
                path,
                payload,
                api_key,
                extra_headers={"X-Liebreich-Repo-Hash": repo_hash},
            )
        else:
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

            elif chk == "nis2":
                host = _extract_host(url)
                res = call_and_track("nis2-supplier-check", {"domain": host})
                results_by_check["nis2"] = res
                score = int(res.get("overallRiskScore") or 0)
                decision = str(res.get("onboardingDecision") or "REVIEW")
                gaps = res.get("criticalGaps") or []
                cnt = len(gaps) if isinstance(gaps, list) else 0
                write_output("nis2_score", score, gh_output)
                ok = score >= min_score
                if not ok:
                    failed = True
                md.append(f"| **NIS2 (§ 30 BSIG) / EU DORA KYB** | `{score}/100` | **{decision}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")
                if gaps:
                    details.append(f"- **[NIS2/DORA]** Critical gaps: {', '.join(str(g) for g in gaps[:4])}")
                check_proof("nis2", res)

            elif chk in ("erechnung", "erechnung-kosit"):
                use_kosit = (chk == "erechnung-kosit") or kosit_mode
                if use_kosit and not api_key:
                    raise RuntimeError("KoSIT XRechnung 3.0.2 check ('erechnung-kosit' / kosit-mode=true) requires 'api-key' (KoSIT token).")
                inv_files = _collect_erechnung_files(repo_root, erechnung_file_str, erechnung_glob_str)
                endpoint = "kosit-report" if use_kosit else "erechnung-check"
                all_valid = True
                worst_score = 100
                total_errs = 0
                last_res: dict[str, Any] = {}
                batch_results: list[dict[str, Any]] = []
                for inv_path in inv_files:
                    req_payload = _invoice_payload(inv_path)
                    res = call_and_track(endpoint, req_payload)
                    last_res = res
                    batch_results.append(res)
                    errs = res.get("errors")
                    if errs is None:
                        if isinstance(res.get("messages"), list):
                            errs = [m for m in res["messages"] if isinstance(m, dict) and str(m.get("level") or "").lower() in ("error", "fatal")]
                        else:
                            errs = res.get("findings") or []
                    rejected, score, cnt, is_valid = _erechnung_failure_state(res, min_score)
                    worst_score = min(worst_score, score)
                    total_errs += cnt
                    if not is_valid:
                        all_valid = False
                    if rejected:
                        failed = True
                        erechnung_fix_needed = True
                    err_items = errs if isinstance(errs, list) else [errs]
                    for err in err_items[:5]:
                        if isinstance(err, dict):
                            rule_id = err.get("ruleId") or err.get("code") or "ERR"
                            message = err.get("message") or err.get("title") or err.get("text") or err.get("remediation") or err
                            details.append(f"- **[EN 16931 `{rule_id}`]**: {message}")
                            if rejected:
                                print(f"::error::EN 16931 {rule_id}: {' '.join(str(message).split())}", file=sys.stderr)
                        else:
                            details.append(f"- **[EN 16931]**: {err}")
                            if rejected:
                                print(f"::error::EN 16931: {' '.join(str(err).split())}", file=sys.stderr)
                    if rejected:
                        print(ERECHNUNG_FIX_HINT, file=sys.stderr)
                    check_proof(chk, res)

                write_output("erechnung_valid", "true" if all_valid else "false", gh_output)
                write_output("erechnung_files_checked", len(inv_files), gh_output)
                results_by_check[chk] = last_res if len(batch_results) == 1 else {"filesChecked": len(batch_results), "results": batch_results}
                fmt = str(last_res.get("scenario") or last_res.get("format") or last_res.get("profile") or ("KoSIT XRechnung 3.0.2" if use_kosit else "EN 16931"))
                label = f"KoSIT XRechnung ({fmt})" if use_kosit else f"XRechnung / ZUGFeRD ({fmt})"
                md.append(f"| **{label}** | `{worst_score}/100` | **{'VALID' if all_valid else 'INVALID'}** | {total_errs} | {'✅ PASS' if all_valid and worst_score >= min_score and total_errs == 0 else '❌ FAIL'} |")

            elif chk == "cra":
                cra_ran = True
                hygiene = cra_scanner.inspect_cra_repo_hygiene(repo_root, cra_manifest_path=cra_manifest_str)
                dep_scan = get_dep_scan(hygiene.get("privatePrefixes") or [])
                if dep_scan["components"] and not dep_scan["hasFormalSbom"]:
                    sbom_out = repo_root / "liebreich-sbom.cdx.json"
                    sbom_doc = cra_scanner.build_cyclonedx_sbom(dep_scan["components"], product_name=hygiene["productName"])
                    sbom_out.write_text(json.dumps(sbom_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                    write_output("sbom_path", str(sbom_out), gh_output)

                osv_res = cra_scanner.query_osv_batch(dep_scan["components"], http_json=http_json)
                cra_req = cra_scanner.build_bounded_cra_payload(
                    matched_cves=osv_res["matchedCves"],
                    dep_scan=dep_scan,
                    hygiene=hygiene,
                    repo_hash=repo_hash,
                )
                if generate_srp_draft:
                    cra_req["generateSrpDraft"] = True
                    # Re-check strict < 32 KiB bound after adding optional flag.
                    if len(json.dumps(cra_req, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) >= cra_scanner.MAX_CRA_PAYLOAD_BYTES:
                        raise cra_scanner.PayloadTooLargeError("CRA payload exceeds strict < 32 KiB bound.")

                res = call_and_track("cra-enisa-check", cra_req)
                results_by_check["cra"] = res
                score = int(res.get("craScore") or 0)
                grade = str(res.get("grade") or "—")
                exploits = res.get("activeExploits") or []
                exploit_count = int(res.get("activeExploitsCount") if res.get("activeExploitsCount") is not None else len(exploits))
                write_output("cra_score", score, gh_output)
                write_output("active_exploits_count", exploit_count, gh_output)

                kev_fail = fail_on_kev and exploit_count > 0
                ok = (not kev_fail) and (score >= min_score)
                if not ok:
                    failed = True

                md.append(f"| **EU CRA Art. 14 (ENISA EUVD / KEV)** | `{score}/100` | **{grade}** | {exploit_count} active | {'✅ PASS' if ok else '❌ FAIL'} |")
                degraded = sorted(set(list(osv_res.get("degradedSources") or []) + list(res.get("degradedSources") or [])))
                if degraded:
                    details.append(f"- **[CRA Upstream Degraded]** Unavailable source(s): `{', '.join(degraded)}` (results may be incomplete — re-run before claiming full clearance).")
                if exploit_count > 0:
                    details.append(
                        f"- **[CRA Art. 14 — 24h EARLY WARNING]** `{exploit_count}` actively exploited CVE(s) detected. "
                        f"{cra_scanner.ENISA_SRP_DISCLAIMER}"
                    )
                    for ex in exploits[:5]:
                        if isinstance(ex, dict):
                            details.append(f"  - `{ex.get('cveId')}` (EUVD: `{ex.get('euvdId') or '—'}`, KEV: `{bool(ex.get('inCisaKev'))}`)")
                if exploit_count > 0 or generate_srp_draft:
                    enriched_exploits = []
                    for ex in exploits:
                        if isinstance(ex, dict):
                            cid = str(ex.get("cveId") or "").upper()
                            item = dict(ex)
                            item.setdefault("affectedPurls", osv_res["affectedPurlsByCve"].get(cid, []))
                            enriched_exploits.append(item)
                    pack = res.get("enisaSrpPack") if isinstance(res.get("enisaSrpPack"), dict) else cra_scanner.build_enisa_srp_pack(
                        active_exploits=enriched_exploits,
                        manufacturer_name=hygiene["manufacturerName"],
                        contact_email=hygiene["contactEmail"],
                        product_name=hygiene["productName"],
                        member_states=hygiene["memberStates"] or None,
                        proof=res.get("proof") if isinstance(res.get("proof"), dict) else None,
                    )
                    pack_path = repo_root / "cra-art14-enisa-srp-pack.json"
                    dossier_path = repo_root / "cra-art14-enisa-srp-dossier.html"
                    pack_path.write_text(json.dumps(pack, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                    dossier_path.write_text(cra_scanner.render_enisa_srp_dossier_html(pack), encoding="utf-8")
                    write_output("enisa_srp_pack_path", str(pack_path), gh_output)
                check_proof("cra", res)

            elif chk == "ai-act":
                dep_scan = get_dep_scan()
                res = ai_act_scanner.scan_ai_act_compliance(
                    repo_root,
                    components=dep_scan["components"],
                    ai_manifest_path=ai_manifest_str,
                )
                results_by_check["ai-act"] = res
                score = int(res.get("aiActScore") or 0)
                grade = str(res.get("grade") or "—")
                findings = res.get("findings") or []
                write_output("ai_act_score", score, gh_output)
                ok = score >= min_score
                if not ok:
                    failed = True
                md.append(f"| **EU AI Act (Art. 50 / Annex III–IV)** | `{score}/100` | **{grade}** | {len(findings)} | {'✅ PASS' if ok else '❌ FAIL'} |")
                for f in findings[:5]:
                    if isinstance(f, dict):
                        details.append(f"- **[AI Act `{f.get('ruleId')}`]** ({f.get('severity')}): {f.get('message')}")

            elif chk == "ci-security":
                res = ci_security_scanner.scan_ci_security(repo_root)
                results_by_check["ci-security"] = res
                score = int(res.get("ciSecurityScore") or 0)
                grade = str(res.get("grade") or "—")
                err_cnt = int(res.get("errors") or 0)
                findings = res.get("findings") or []
                write_output("ci_security_score", score, gh_output)
                write_output("ci_security_errors", err_cnt, gh_output)
                ok = (err_cnt == 0) and (score >= min_score)
                if not ok:
                    failed = True
                md.append(
                    f"| **CI & AI-Reviewer Supply-Chain (ZeroCI v1.2.1)** | `{score}/100` | **{grade}** | {len(findings)} ({err_cnt} err) | {'✅ PASS' if ok else '❌ FAIL'} |"
                )
                for f in findings[:8]:
                    if isinstance(f, dict):
                        details.append(
                            f"- **[ZeroCI `{f.get('ruleId')}`]** ({str(f.get('severity') or '').upper()} · `{f.get('file')}:{f.get('line')}`): {f.get('title')} — {f.get('remediation')}"
                        )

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
    except (WalletExhaustedError, cra_scanner.PayloadTooLargeError, cra_scanner.PrivatePackageLeakError, RuntimeError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if details:
        md.extend(["", "### Top Detected Issues & Breakdown", *details])

    if erechnung_fix_needed:
        md.extend(["", ERECHNUNG_FIX_HINT])

    if cra_ran:
        print(f"::notice::{CRA_RETENTION_WARNING}", file=sys.stderr)
        md.extend([
            "",
            f"> ℹ️ **ENISA SRP Transparency:** {cra_scanner.ENISA_SRP_DISCLAIMER}",
            "",
            f"> ⚠️ **90-Day GitHub Artifact Expiry vs. 10-Year EU CRA Retention:** {CRA_RETENTION_WARNING}",
        ])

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
            "schema": "liebreich-ci-compliance-artifact/v2",
            "generatedAtIso": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target": url or target_label,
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
        md.extend(["", f"📦 **Proof-Carrying JSON Artifact:** `{art_path}` (upload with `actions/upload-artifact@v4` for CRA Annex VII / ISO 27001 / NIS2 / DORA / BFSG audit trails)."])

    if not api_key:
        q = urllib.parse.quote(url or target_label, safe="")
        md.extend([
            "",
            f"> **CI/CD Pro Tip:** Running on the public demo tier (`8 req/min`). Unlock **120 req/min + full copy-paste HTML fixes & unmasked contacts**: "
            f"**[€19 Wallet (2,000 Pro calls, never expires)](https://liebreichsoftware.com/pricing/?plan=agent-credits-19&q={q}&src=gh-action#instant-checkout)** · "
            f"**[€470.40/yr API Pro (Save 20%)](https://liebreichsoftware.com/pricing/?plan=api-pro-49&billing_interval=year&q={q}&src=gh-action#instant-checkout)** · "
            f"**[No card? Ed25519 Quote PDF (Net-14)](https://liebreichsoftware.com/api/v1/checkout/quote-pdf?product_id=api-pro-49&billing_interval=year&lang=en)** · "
            f"**[€39 Quick-Fix Pack](https://liebreichsoftware.com/pricing/?plan=quick-fix-39&q={q}&src=gh-action#instant-checkout)**.",
        ])

    summary_text = "\n".join(md) + "\n"
    print(summary_text)
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as fh:
            fh.write(summary_text)
    if comment_on_pr:
        post_or_update_pr_comment(env, summary_text, gh_api=gh_api)

    if failed:
        print(f"::error::Compliance gate failed (minimum required score: {min_score}/100, active EUVD/KEV exploit, or invalid Ed25519 attestation).", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    return run_gate(dict(os.environ))


if __name__ == "__main__":
    raise SystemExit(main())
