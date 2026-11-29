# EU Website Compliance Gate — GitHub Action (WCAG 2.2 / EAA / BFSG + GDPR Trackers & Fonts)

Deterministic, zero-dependency GitHub Action for European web & SaaS engineering teams. Catch **European Accessibility Act (EAA / EN 301 549 / WCAG 2.2 AA / German § 14 BFSG)** violations, **GDPR / § 25 TDDDG pre-consent cookies**, **remote Google Fonts IP leaks**, and **SPF/DMARC/TLS regressions** on every Pull Request or staging deployment — with rich Markdown Job Summaries.

Built and operated in Germany by **[Liebreich Software](https://liebreichsoftware.com)**.

## Quick Start (Zero Config — Free Tier Included)

```yaml
name: EU Compliance Gate
on:
  pull_request:
  workflow_dispatch:

jobs:
  compliance:
    runs-on: ubuntu-latest
    steps:
      - name: Audit Staging for WCAG 2.2 (EAA/BFSG) & GDPR Trackers
        uses: Liebreich-Software/eu-compliance-action@v1
        with:
          url: "https://your-staging-site.example.com"
          checks: "bfsg,dsgvo,domain"
          min-score: "80"
          # Optional for CI matrices, 120 req/min & full HTML fix snippets:
          # api-key: ${{ secrets.LIEBREICH_API_KEY }}
```

## What It Audits Deterministically (Zero LLM Hallucinations)

1. **`bfsg` — WCAG 2.2 AA, EN 301 549 & German § 14 BFSG (26 Rules)**
   - Color contrast math, missing `<label>` bindings, unnamed icon buttons/links, heading hierarchy, ARIA landmarks, `<html lang>`, image `alt` attributes, and mandatory accessibility statement links.
2. **`dsgvo` — EU GDPR & § 25 TDDDG Pre-Consent Privacy**
   - Unconsented `Set-Cookie` headers (`_ga`, `_fbp`, `_gcl_`, HubSpot, Hotjar, etc.), remote Google Fonts / Adobe Typekit IP transfers (`LG München I, Az. 3 O 17493/22`), eager US ad/analytics scripts without CMP blocking, missing privacy/imprint links, and `Referrer-Policy` / HSTS headers.
3. **`domain` — Domain Cyber Hygiene (NIS2 / DORA)**
   - SPF 10-lookup limit, DMARC enforcement (`reject`/`quarantine` vs `none`), DNS CAA, TLS 1.3 expiry, HTTP security headers, and `/.well-known/security.txt`.

## Tiers & Instant API Keys

| Tier | Rate Limit | Copy-Paste HTML Fixes | Price |
|---|---|---|---|
| **Free Public Tier** (no `api-key`) | 8 req/min per IP | Top 2 fixes per scan | **€0** |
| **[Website Quick-Fix Pack](https://liebreichsoftware.com/pricing/?plan=quick-fix-39)** | One-time full deliverable | All fixes + CSV + SHA-256 seal | **€39 one-time** |
| **[Compliance REST API Pro](https://liebreichsoftware.com/pricing/?plan=api-pro-49)** | **120 req/min** dedicated | **100% unlocked in CI & REST** | **€49 / month** |
| **[360° Full-Site Audit Pack](https://liebreichsoftware.com/pricing/?plan=bundle-360-199)** | Up to 250 subpages | Full HTML/PDF + CSV + SHA-256 | **€199 one-time** |

Also available as a **Zero-Auth Remote MCP Server** for Claude Code, Cursor & VS Code:
```bash
claude mcp add --transport http liebreich https://liebreichsoftware.com/api/v1/mcp
```

## License

MIT © [Liebreich Software](https://liebreichsoftware.com)
