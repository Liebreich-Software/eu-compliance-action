#!/usr/bin/env python3
"""Zero-dependency Python stdlib runner for Liebreich EU Compliance GitHub Action."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

API_BASE = "https://liebreichsoftware.com/api/v1"


def call_endpoint(path: str, target: str, api_key: str) -> dict:
    body = json.dumps({"domain": target}).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Liebreich-EU-Compliance-GitHubAction/1.0",
    }
    if api_key:
        headers["X-Liebreich-Api-Key"] = api_key
    req = urllib.request.Request(f"{API_BASE}/{path}", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_txt = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{path} HTTP {exc.code}: {err_txt}") from exc


def write_output(key: str, val: object) -> None:
    out_file = os.environ.get("GITHUB_OUTPUT")
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={val}\n")


def main() -> int:
    url = (os.environ.get("INPUT_URL") or "").strip()
    checks = {c.strip().lower() for c in (os.environ.get("INPUT_CHECKS") or "bfsg,dsgvo").split(",") if c.strip()}
    min_score = int(os.environ.get("INPUT_MIN_SCORE") or "80")
    api_key = (os.environ.get("INPUT_API_KEY") or "").strip()

    if not url:
        print("::error::Missing required 'url' input.", file=sys.stderr)
        return 1

    md = [
        f"## 🛡️ EU Website Compliance Gate — `{url}`",
        "",
        "| Check | Score | Grade | Findings | Status |",
        "|---|---:|:-:|---:|---|",
    ]
    failed = False
    details: list[str] = []

    if "bfsg" in checks or "wcag" in checks:
        res = call_endpoint("bfsg-check", url, api_key)
        score = int(res.get("accessibilityScore") or 0)
        grade = res.get("grade", "—")
        cnt = int(res.get("findingCount") or 0)
        write_output("wcag_score", score)
        ok = score >= min_score
        if not ok:
            failed = True
        md.append(f"| **WCAG 2.2 AA / EAA / § 14 BFSG** | `{score}/100` | **{grade}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")
        for f in (res.get("findings") or [])[:5]:
            fix = f.get("suggestedHtmlFix")
            fix_note = f" → `{fix}`" if fix else " *(unlock all fixes via API Pro key)*"
            details.append(f"- **[WCAG {f.get('wcagCriterion')}] `{f.get('ruleId')}`** ({f.get('severity')}): {f.get('remediation')}{fix_note}")

    if "dsgvo" in checks or "gdpr" in checks:
        res = call_endpoint("dsgvo-check", url, api_key)
        score = int(res.get("privacyScore") or 0)
        grade = res.get("grade", "—")
        cnt = int(res.get("findingCount") or 0)
        write_output("gdpr_score", score)
        ok = score >= min_score
        if not ok:
            failed = True
        md.append(f"| **GDPR / § 25 TDDDG Cookies & Fonts** | `{score}/100` | **{grade}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")
        for f in (res.get("findings") or [])[:5]:
            details.append(f"- **[GDPR `{f.get('ruleId')}`]** ({f.get('severity')}): {f.get('title')}")

    if "domain" in checks or "cyber" in checks:
        host = urllib.parse.urlparse(url if "://" in url else f"https://{url}").hostname or url
        res = call_endpoint("domain-audit", host, api_key)
        grades = res.get("grades") or {}
        score = int(grades.get("securityScore") or 0)
        grade = grades.get("securityGrade", "—")
        cnt = len(res.get("findings") or [])
        write_output("domain_score", score)
        ok = score >= min_score
        if not ok:
            failed = True
        md.append(f"| **Domain SPF / DMARC / TLS** | `{score}/100` | **{grade}** | {cnt} | {'✅ PASS' if ok else '❌ FAIL'} |")

    if details:
        md.extend(["", "### Top Detected Issues", *details])

    if not api_key:
        q = urllib.parse.quote(url, safe="")
        md.extend([
            "",
            f"> 💡 **CI/CD Pro Tip:** Running on the public demo tier (`8 req/min`). Unlock **120 req/min + all copy-paste HTML remediation snippets** with a [Liebreich API Pro Key (€49/mo)](https://liebreichsoftware.com/pricing/?plan=api-pro-49&q={q}) or grab a one-time [€39 Quick-Fix Pack](https://liebreichsoftware.com/pricing/?plan=quick-fix-39&q={q}).",
        ])

    summary_text = "\n".join(md) + "\n"
    print(summary_text)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(summary_text)

    if failed:
        print(f"::error::Compliance gate failed (minimum required score: {min_score}/100).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
