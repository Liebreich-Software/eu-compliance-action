# EU Website Compliance Gate — GitHub Action (`v1.1.0`)

[![WCAG 2.2 AA · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?domain=liebreichsoftware.com&kind=bfsg)](https://liebreichsoftware.com/verify/?domain=liebreichsoftware.com)
[![Cyber Hygiene · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?domain=liebreichsoftware.com&kind=cyber)](https://liebreichsoftware.com/verify/?domain=liebreichsoftware.com)

Deterministic, zero-dependency GitHub Action for European web, SaaS, and compliance engineering teams. Catch **European Accessibility Act (EAA / EN 301 549 / WCAG 2.2 AA / German § 14 BFSG)** violations, **GDPR / § 25 TDDDG pre-consent cookies**, **remote Google Fonts IP leaks**, **SPF/DMARC/TLS regressions**, **4-pillar 360° site checks**, and **B2B company/vendor enrichment** on every Pull Request — complete with **cryptographically verified Ed25519 Proof-Carrying Job Summaries & JSON Audit Artifacts**.

Built and operated in Germany by **[Liebreich Software](https://liebreichsoftware.com)**.

---

## Quick Start (`v1.1.0` — Ed25519 Proof-Carrying CI Gate)

```yaml
name: EU Compliance Gate
on:
  pull_request:
  workflow_dispatch:

jobs:
  compliance:
    runs-on: ubuntu-latest
    steps:
      - name: Run Deterministic 360° EU Compliance Gate (with Ed25519 Proof)
        id: gate
        uses: Liebreich-Software/eu-compliance-action@v1
        with:
          url: "https://your-staging-site.example.com"
          checks: "bfsg,dsgvo,domain"   # Also supports: website-360, company-enrich
          min-score: "80"
          verify-attestation: "true"
          artifact-path: "liebreich-compliance-report.json"
          # Optional for 120 req/min + 100% unlocked HTML fixes (€19 Wallet or €49/mo API Pro):
          # api-key: ${{ secrets.LIEBREICH_API_KEY }}

      - name: Archive Proof-Carrying Compliance Artifact (ISO 27001 / NIS2 / BFSG)
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: eu-compliance-attestation
          path: ${{ steps.gate.outputs.artifact-path }}
```

### 360° + B2B Vendor Enrichment Example
```yaml
      - name: 360° Audit + Vendor Enrichment
        uses: Liebreich-Software/eu-compliance-action@v1
        with:
          url: "https://vendor.example.com"
          checks: "website-360,company-enrich"
          min-score: "75"
```

---

## Supported Deterministic Checks (`Zero LLM Hallucinations`)

1. **`bfsg`** — 26-rule **WCAG 2.2 AA, EN 301 549 & German § 14 BFSG** accessibility audit (color contrast math, `<label>` bindings, unnamed buttons/links, heading hierarchy, ARIA landmarks, alt attributes, mandatory statement detection).
2. **`dsgvo`** — **EU GDPR & § 25 TDDDG** pre-consent `Set-Cookie` headers, remote Google Fonts / Adobe Typekit IP leaks (`LG München I, Az. 3 O 17493/22`), unblocked US trackers, CMP banners, and legal notice links.
3. **`domain`** — **NIS2 / EU DORA** domain cyber hygiene (SPF 10-lookup limit, DMARC enforcement, DNS CAA, TLS 1.3 expiry, HTTP security headers, `/.well-known/security.txt`).
4. **`website-360`** — Combined 4-pillar **360° Website Legal & Security Audit** (GDPR + WCAG/BFSG + § 5 DDG Imprint + Cyber) in one parallel call.
5. **`company-enrich`** — 4-in-1 **Global B2B Company & Vendor Enrichment** (up to 75 technology fingerprints, GLEIF LEI, EU VIES VAT, contacts & live ATS hiring velocity).

Every `bfsg`, `dsgvo`, `website-360`, and `company-enrich` response carries a deterministic **Ed25519 `proof` block** verifiable via `https://liebreichsoftware.com/.well-known/jwks.json`, `POST /api/v1/verify-attestation`, or offline in Python (`liebreich-python`) and Node.js (`liebreich-mcp-compliance`).

---

## Tiers & Instant API Keys

| Tier | Rate Limit | Copy-Paste HTML Fixes & Unmasked Data | Price |
|---|---:|---|---|
| **Free Public Tier** (no `api-key`) | `8 req/min` | Full scores + top 2 fixes + Ed25519 proofs | **€0** |
| **[Prepaid Dev & Agent Wallet](https://liebreichsoftware.com/pricing/?plan=agent-credits-19)** | **`120 req/min`** | **Full unmasked fixes & contacts** · `500` Pro calls (`€0.038/call`) · **never expires** | **€19 one-time** |
| **[Website Quick-Fix Pack](https://liebreichsoftware.com/pricing/?plan=quick-fix-39)** | One-time deliverable | All fixes + CSV + SHA-256 & Ed25519 seal | **€39 one-time** |
| **[Compliance REST API Pro](https://liebreichsoftware.com/pricing/?plan=api-pro-49)** | **`120 req/min`** | **Full unmasked fixes & contacts** · unlimited monthly CI/CD & REST calls | **€49 / month** |
| **[360° Full-Site Audit Pack](https://liebreichsoftware.com/pricing/?plan=bundle-360-199)** | Up to 250 subpages | Full HTML/PDF + CSV + SHA-256 & Ed25519 seal | **€199 one-time** |

---

## Related Liebreich Ecosystem

- **Official Python SDK & AI Agent Tools:** [`Liebreich-Software/liebreich-python`](https://github.com/Liebreich-Software/liebreich-python)
- **Zero-Auth Remote MCP Server & Node CLI:** [`Liebreich-Software/liebreich-mcp-compliance`](https://github.com/Liebreich-Software/liebreich-mcp-compliance) (`https://liebreichsoftware.com/mcp`)
- **Interactive Ed25519 Verifier:** <https://liebreichsoftware.com/verify/>

## License

MIT © [Liebreich Software](https://liebreichsoftware.com)
