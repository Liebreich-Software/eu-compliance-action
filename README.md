# EU Compliance Gate — GitHub Action (`v2.0.5`)

[![Test Gate](https://github.com/Liebreich-Software/eu-compliance-action/actions/workflows/ci.yml/badge.svg)](https://github.com/Liebreich-Software/eu-compliance-action/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Install%20Action-238636.svg)](https://github.com/marketplace/actions/eu-website-compliance-gate-wcag-2-2-eaa-bfsg-gdpr-ed25519-proofs)

> **Quick copy:** Recommended major tag is `uses: Liebreich-Software/eu-compliance-action@v2` (release `v2.0.5`). Legacy workflows pinned to `uses: Liebreich-Software/eu-compliance-action@v1` remain supported.
> **Enterprise Procurement & Security Review:** [1-Page Zero-Egress Security & GDPR AVV (PDF, 97 KB)](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf) · [2-Page CAIQ-Lite v4.0.3 (PDF, 125 KB)](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf) · [CycloneDX 1.5 SBOM Index (JSON)](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json) · [15s Live Walkthrough MP4 (234 KB)](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.mp4) · [SECURITY.md](SECURITY.md).  
> **Local zero-install companions:** `uvx liebreich xrechnung ./invoice.xml` · `uvx liebreich zeroci .` · `npx -y liebreich-mcp-compliance audit https://example.com` · `brew install liebreich-software/tap/zeroci`.

[![WCAG 2.2 AA · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?domain=liebreichsoftware.com&kind=bfsg)](https://liebreichsoftware.com/verify/?domain=liebreichsoftware.com)
[![Cyber Hygiene · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?domain=liebreichsoftware.com&kind=cyber)](https://liebreichsoftware.com/verify/?domain=liebreichsoftware.com)
[![EU CRA Art. 14 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=cra)](https://liebreichsoftware.com/tools/cra-sbom-check/)
[![EU AI Act · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=ai-act)](https://liebreichsoftware.com/tools/cra-sbom-check/)
[![XRechnung 3.0.2 · Liebreich](https://liebreichsoftware.com/api/v1/badge.svg?kind=xrechnung&lang=de)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)

Deterministic, zero-dependency GitHub Action for European software, web, SaaS, and compliance engineering teams. Run **EU Cyber Resilience Act (CRA) Art. 14** (`24h` ENISA EUVD / CISA KEV / EPSS readiness with 100% local SBOM/lockfile parsing & zero source egress), **EU AI Act** (Art. 50 transparency & Annex III/IV model-pinning / SHA-256 prompt-drift checks), **KoSIT v1.6.3 XRechnung 3.0.2 & ZUGFeRD / EN 16931** invoice gates, **WCAG 2.2 AA / EAA / § 14 BFSG**, **GDPR / § 25 TDDDG**, **NIS2 (§ 30 BSIG) / EU DORA supplier risk**, **4-pillar 360° site checks**, and **B2B company/vendor enrichment** on every Pull Request — with **sticky Pull Request compliance comments, live SVG badges, OpenVEX/CSAF & ENISA SRP 24h drafts, and cryptographically verified Ed25519 Proof-Carrying Job Summaries & JSON Audit Artifacts**.

Built and operated in Germany by **[Liebreich Software](https://liebreichsoftware.com)**.

> **New (Dec 2026):** Read our anonymized **[DACH BFSG / WCAG 2.1 AA Praxis-Teardown (n = 66)](docs/DACH-BFSG-PRAXIS-TEARDOWN-2026.md)** ([Live Ed25519 Index](https://liebreichsoftware.com/bfsg-index/#praxis-teardowns) · [Free Instant Domain Check](https://liebreichsoftware.com/verify/)).

---

![XRechnung & ZUGFeRD 15s Live KoSIT Validator Walkthrough](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.webp)

## New in `v2.0.4`: Zero-Egress `ci-security` Gate (ZeroCI `v1.2.1` AI-Reviewer CI Supply-Chain Defenses) + EU CRA Art. 14 & AI Act

Enable `checks: "cra,ai-act,ci-security"` to run **100% local, zero-egress, `O(N)` zero-ReDoS GitHub Actions & AI-Reviewer CI supply-chain auditing** aligned with [`Liebreich-Software/zeroci@v1`](https://github.com/Liebreich-Software/zeroci) (`v1.2.1`): blocks `pull_request_target` / unguarded `issue_comment` PR-head checkouts (`ZC-GHA-002`), compound PR-title/comment shell & `github-script` injection (`ZC-GHA-003`), unpinned mutable `@main`/`@v1` refs (`ZC-GHA-001`), piped/direct remote execution (`curl|sh`, `bash <(curl)`, `irm|iex`, `ZC-GHA-010`), unauthenticated `slash-command-dispatch` / `issue_comment` workflows (`ZC-GHA-013`), and unsafe AI-reviewer CI flags (`--dangerously-skip-permissions`, `--yolo`, untrusted prompt injection, `ZC-GHA-014`). Need full 28-rule SARIF 2.1.0 + Dockerfile/Compose auditing? Pair directly with `uses: Liebreich-Software/zeroci@v1` (`v1.2.1`, verified live in this repository's CI!).

> **⚠️ 90-Day GitHub Artifact Deletion vs. 10-Year EU CRA Retention (`3,562-Day` Gap):** GitHub Actions purges uploaded build artifacts after **90 days** (max 400 days on Enterprise). Under EU CRA Art. 13(10) / Annex VII, technical documentation (release SBOMs & vulnerability-handling records) must be retained for **at least 10 years** (`3,652` days).
> - **Free zero-egress browser SBOM & 90-day expiry grader** (`1,874` CISA KEV / `585` ENISA EUVD CVEs, `connect-src 'self'`): <https://liebreichsoftware.com/tools/cra-vault/>
> - **Canonical #1 Zero-Egress EU CRA SBOM & Leak Action (`@v1`, CycloneDX 1.6 + SPDX 2.3 + KEV/EUVD + Secret Guard):** [`Liebreich-Software/cra-sbom-guard-action`](https://github.com/Liebreich-Software/cra-sbom-guard-action)
> - **Free live public GitHub `owner/repo` grader:** <https://liebreich-dev.github.io/cra-ce-evidence-action/>
> - **Optional Python RFC 3161 TSA release-bundle companion (`@v1`, pure Python stdlib):** [`Liebreich-dev/cra-ce-evidence-action`](https://github.com/Liebreich-dev/cra-ce-evidence-action)
> - **Managed 10-Year RFC 3161 WORM Vault (`€149/mo` Founding, final price § 19 UStG, Stripe direct billing):** <https://liebreichsoftware.com/cra-vault/>

Parses CycloneDX (`1.4–1.6`), SPDX (`2.2/2.3/3.0`), and 10 lockfile formats **100% locally** (`0` source code upload, private package scopes stripped via `private-prefixes` before querying `api.osv.dev`), then evaluates public component metadata (`< 32 KiB`) against our live Ed25519-signed `POST https://liebreichsoftware.com/api/v1/cra-enisa-check` engine (ENISA EUVD + CISA KEV + FIRST EPSS). Note: ENISA's Single Reporting Platform (SRP) does not currently expose a public submission API, so the action outputs an honest, copy-paste-ready 24h SRP JSON draft + print-ready A4 HTML dossier.

```yaml
on: [pull_request]
jobs:
  cra-ai-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: Liebreich-Software/eu-compliance-action@v2
        with:
          checks: "cra,ai-act"
          private-prefixes: "@acme-internal/"
          fail-on-kev: "true"
          comment-on-pr: "true"
          verify-attestation: "true"
```

---

## E-Rechnung 2027-01-01 CI Gate (XRechnung / ZUGFeRD)

Need a quick one-off check or fast root-cause fix before wiring CI? Try the free [Zero-Storage KoSIT v1.6.3 Browser Auto-Fix](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/) (German Server-RAM · up to 6 MB ZUGFeRD PDF / 2 MB XML · `0` disk storage · `26` canonical EN 16931 Auto-Fix rules), the [100% browser-local offline pre-check](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/), the [19 € Single-Error Diagnosis without invoice upload (§ 19 UStG final price)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung), or our [390 € 48h-Fixpaket (bis zu 5 anonymisierte Musterdateien, CI-Check, 30 Tage Regression-Check, Stripe oder B2B-Rechnung, § 19 UStG)](https://liebreichsoftware.com/de/e-rechnung-48h-fix/).

```yaml
on: [pull_request]
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Liebreich-Software/eu-compliance-action@v2
        with:
          checks: "erechnung"
          erechnung-file: "invoices/xrechnung.xml"
```

No dummy `url` is required for local invoice-only validation. Invalid XRechnung 3.0 / ZUGFeRD / EN 16931 results fail the job and print one concise remediation pointer in the log and step summary; valid invoices stay clean.

---

## Quick Start (`v2.0.0` — Sticky PR Comment Bot + Ed25519 Proofs)

```yaml
name: EU Compliance Gate
on:
  pull_request:
  workflow_dispatch:

jobs:
  compliance:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write   # Only needed when comment-on-pr: "true"
    steps:
      - name: Run Deterministic EU Compliance Gate (with Sticky PR Comment & Ed25519 Proof)
        id: gate
        uses: Liebreich-Software/eu-compliance-action@v2
        with:
          url: "https://your-staging-site.example.com"
          checks: "bfsg,dsgvo,domain"   # Also supports: cra, ai-act, website-360, nis2, company-enrich, erechnung, erechnung-kosit
          min-score: "80"
          comment-on-pr: "true"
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

### DACH Agency Multi-Shop Matrix (Shopware / Shopify / WooCommerce — BFSG & NIS2)
Run deterministic **BFSG (WCAG 2.2 AA)** + **DSGVO/TDDDG** + **NIS2** checks across 10–50 client stores on a weekly schedule with Ed25519 proof artifacts:

```yaml
name: DACH Client-Shop BFSG & Cyber Audit
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

jobs:
  audit-shops:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        shop:
          - "https://client-shop-1.de"
          - "https://client-shop-2.de"
    steps:
      - uses: Liebreich-Software/eu-compliance-action@v2
        with:
          url: ${{ matrix.shop }}
          checks: "bfsg,dsgvo,domain"
          min-score: "80"
          verify-attestation: "true"
          api-key: ${{ secrets.LIEBREICH_API_KEY }}
```

- **Live 66-Domain DACH BFSG Benchmark (CC-BY-4.0):** <https://liebreichsoftware.com/bfsg-index/>
- **Agency Multi-Domain Packages (Instant Self-Serve, German Invoice):** [50-Domain Compliance Audit (€199)](https://liebreichsoftware.com/pricing/?plan=nis2-199&src=gh-action) · [360° Bundle (€199)](https://liebreichsoftware.com/pricing/?plan=bundle-360-199&src=gh-action) · [Agency API Pro 120 req/min (€49/mo)](https://liebreichsoftware.com/pricing/?plan=api-pro-49&src=gh-action)

---

### NIS2 / DORA Supplier Check + XRechnung / ZUGFeRD CI Validation
```yaml
      - name: NIS2 Vendor Risk & XRechnung EN 16931 Invoice Gate
        uses: Liebreich-Software/eu-compliance-action@v2
        with:
          url: "https://vendor.example.com"
          checks: "nis2,erechnung"
          erechnung-file: "tests/fixtures/sample-xrechnung.xml"
          min-score: "75"
          comment-on-pr: "true"
```

---

## Supported Deterministic Checks (`Zero LLM Hallucinations`)

1. **`bfsg`** — 26-rule **WCAG 2.2 AA, EN 301 549 & German § 14 BFSG** accessibility audit (color contrast math, `<label>` bindings, unnamed buttons/links, heading hierarchy, ARIA landmarks, alt attributes, mandatory statement detection).
2. **`dsgvo`** — **EU GDPR & § 25 TDDDG** pre-consent `Set-Cookie` headers, remote Google Fonts / Adobe Typekit IP leaks (`LG München I, Az. 3 O 17493/22`), unblocked US trackers, CMP banners, and legal notice links.
3. **`domain`** — **NIS2 / EU DORA** domain cyber hygiene (SPF 10-lookup limit, DMARC enforcement, DNS CAA, TLS 1.3 expiry, HTTP security headers, `/.well-known/security.txt`).
4. **`website-360`** — Combined 4-pillar **360° Website Legal & Security Audit** (GDPR + WCAG/BFSG + § 5 DDG Imprint + Cyber) in one parallel call.
5. **`nis2`** — 4-layer **NIS2 (§ 30 BSIG) & EU DORA Supplier KYB + Cyber Risk Dossier** (DMARC/TLS, DACH Impressum, EU VIES VAT & GLEIF LEI).
6. **`erechnung` / `erechnung-kosit`** — **XRechnung 3.0.2 & ZUGFeRD / Factur-X (EN 16931)** RAM-only XML/PDF invoice validator in CI (`erechnung-file` or `erechnung-glob` up to 10 fixtures; optional `kosit-mode: "true"` via KoSIT v1.6.3 with token).
7. **`cra`** — **EU Cyber Resilience Act (CRA) Art. 14 / Annex VII** active-exploit CI gate (local SBOM/lockfile scan, private prefix stripping, `< 32 KiB` metadata check against live ENISA EUVD / CISA KEV / EPSS via `POST /api/v1/cra-enisa-check`, OpenVEX/CSAF + copy-paste ENISA SRP 24h draft).
8. **`ai-act`** — **EU AI Act Art. 50 & Annex III/IV** local manifest check (transparency disclosures, risk class, model pinning & SHA-256 prompt-drift detection).
9. **`ci-security`** *(aliases: `zeroci`, `gha-security`)* — **100% local, zero-egress GitHub Actions & AI-Reviewer CI supply-chain check** (aligned with [`ZeroCI v1.2.1`](https://github.com/Liebreich-Software/zeroci): `ZC-GHA-001/002/003/010/013/014` blocking pwn-requests, PR-title/comment injection, unpinned `@main`/`@v1` refs, `curl|sh`/`irm|iex`, unauthenticated slash commands, and `--dangerously-skip-permissions`/`--yolo` AI reviewers).
10. **`company-enrich`** — 4-in-1 **Global B2B Company & Vendor Enrichment** (up to 89 technology fingerprints, GLEIF LEI, EU VIES VAT, contacts & live ATS hiring velocity).

Every signed response carries a deterministic **Ed25519 `proof` block** verifiable via `https://liebreichsoftware.com/.well-known/jwks.json`, `POST /api/v1/verify-attestation`, or offline in Python (`pip install liebreich`) and Node.js (`npx -y liebreich-mcp-compliance`).

---

## Tiers & Instant API Keys

| Tier | Rate Limit | Copy-Paste HTML Fixes & Unmasked Data | Price |
|---|---:|---|---|
| **Free Public Tier** (no `api-key`) | `8 req/min` | Full scores + top 2 fixes + Ed25519 proofs | **€0** |
| **[Prepaid Dev & Agent Wallet](https://liebreichsoftware.com/pricing/?plan=agent-credits-19)** | **`120 req/min`** | **Full unmasked fixes & contacts** · `2,000` Pro calls (`€0.0095/call`) · **never expires** | **€19 one-time** |
| **[Website Quick-Fix Pack](https://liebreichsoftware.com/pricing/?plan=quick-fix-39)** | One-time deliverable | All fixes + CSV + SHA-256 & Ed25519 seal | **€39 one-time** |
| **[Compliance REST API Pro](https://liebreichsoftware.com/pricing/?plan=api-pro-49)** | **`120 req/min`** | **Full unmasked fixes & contacts** · unlimited monthly CI/CD & REST calls | **€49 / month** |
| **[360° Full-Site Audit Pack](https://liebreichsoftware.com/pricing/?plan=bundle-360-199)** | Up to 250 subpages | Full HTML/PDF + CSV + SHA-256 & Ed25519 seal | **€199 one-time** |
| **[KoSIT Validator Report (`XRechnung 3.0.2`, Open-Source KoSIT Validator)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/)** | 3 Open-Source KoSIT v1.6.3 Validator runs (German Server-RAM · up to 6 MB PDF / 2 MB XML) | Printable HTML/PDF + raw KoSIT XML + Ed25519 seal (Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.) | **€19 one-time** |
| **[Single-Error Diagnosis (No Invoice Upload)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung)** | Error code/snippet only (`0` customer invoice uploaded) | Exact EN 16931 / XRechnung 3.0.2 root cause + XML/ERP fix (Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.) | **€19 one-time** |
| **[E-Rechnung 01.01.2027 48h-Fixpaket](https://liebreichsoftware.com/de/e-rechnung-48h-fix/)** | Up to 5 anonymized sample files + CI-Check + 30-day regression check | Validated XML/ZUGFeRD on 0 KoSIT errors + root-cause list (Stripe or B2B invoice · final, § 19 UStG) | **€390 one-time** |

---

## Production CI Gate & 2027 E-Invoicing Resources

- **Zero-Storage CI Regression Gate (`<= 16 KB` metadata, `0` XML uploads):** [E-Rechnung Release Gate (`99 €` / `199 €` / month, final price, § 19 UStG)](https://liebreichsoftware.com/de/e-rechnung-release-gate/)
- **Free Zero-Storage KoSIT v1.6.3 Browser Auto-Fix (German Server-RAM · up to 6 MB ZUGFeRD PDF / 2 MB XML · `26` Auto-Fix rules) & KoSIT Report:** [XRechnung & ZUGFeRD EN 16931 Validator (`19 €` final price, § 19 UStG)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/) · [19 € Single-Error Diagnosis (0 upload)](https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/#diagnose-ohne-rechnung)
- **Rejected 2027 ERP Exports (`390 €` 48h-Fixpaket · bis zu 5 anonymisierte Musterdateien, CI-Check, 30 Tage Regression-Check, Stripe oder B2B-Rechnung · § 19 UStG):** [DE 48h-Fixpaket](https://liebreichsoftware.com/de/e-rechnung-48h-fix/) · [EN Overview](https://liebreichsoftware.com/en/germany-einvoicing-2027-xrechnung-fix/) · [23 German Error-Fix Guides](https://liebreichsoftware.com/tools/de/xrechnung-fehler/)
- **ERP Integrators & System Houses:** [Liebreich ERP Partner Program](https://liebreichsoftware.com/partner/#erp-partner)

---

## Related Liebreich Ecosystem

- **Atlassian `Runs on Atlassian` Connect-EOS `31.01.2027` Suite (`19/19` Live Zero-Egress Forge Apps):** [Connect-EOS Migration Hub](https://liebreichsoftware.com/atlassian-connect-eos-migration/) · [20% DACH Partner Hub (Free 1–10u Sandbox)](https://liebreichsoftware.com/de/partner/atlassian/) · [Trust Center](https://liebreichsoftware.com/trust/) · [All 19 Apps](https://liebreichsoftware.com/apps/)
- **13 Listed JetBrains IDE Plugins (100% Offline, Zero-Egress):** [XRechnung Lite (FREE · #37588 · `v1.0.4`)](https://plugins.jetbrains.com/plugin/37588-xrechnung-3-0--zugferd-validator-lite) · [XRechnung Pro (#37131 · `v2027.2.3`)](https://plugins.jetbrains.com/plugin/37131-xrechnung-3-0--zugferd-en-16931-live-validator) · [ZeroLeak Lite (#37739 · `v1.0.3`)](https://plugins.jetbrains.com/plugin/37739-zeroleak-secret--pii-guard-lite) · [ZeroLeak Pro (#37129 · `v2027.2.2`)](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard) · [BFSG Lite (#37740 · `v1.0.3`)](https://plugins.jetbrains.com/plugin/37740-bfsg--wcag-2-2-aa-guard-lite) · [BFSG Pro (#37130 · `v2027.2.2`)](https://plugins.jetbrains.com/plugin/37130-bfsg--wcag-2-2-aa-live-guard) · [NIS2/DORA (#37721 · `v2027.2.2`)](https://plugins.jetbrains.com/plugin/37721-nis2--dora-live-compliance-guard) · [dbt Studio (#37929)](https://plugins.jetbrains.com/plugin/37929-dbt-studio) · [All JetBrains Plugins](https://liebreichsoftware.com/apps/jetbrains/)
- **Zero-Egress CI/CD & AI-Reviewer Security Action (`@v1` -> `v1.2.1`, 28 Rules):** [`Liebreich-Software/zeroci`](https://github.com/Liebreich-Software/zeroci)
- **Official Python SDK & AI Agent Tools (`PyPI`):** [`Liebreich-Software/liebreich-python`](https://github.com/Liebreich-Software/liebreich-python)
- **Zero-Auth Remote MCP Server (`15` Tools) & Node CLI (`npm`):** [`Liebreich-Software/liebreich-mcp-compliance`](https://github.com/Liebreich-Software/liebreich-mcp-compliance) (`https://liebreichsoftware.com/api/v1/mcp`)
- **Offline Browser-RAM XRechnung/ZUGFeRD Validator (0 Upload):** <https://liebreichsoftware.com/tools/de/xrechnung-zugferd-validator/>
- **Interactive Ed25519 Verifier:** <https://liebreichsoftware.com/verify/>

## License

MIT © [Liebreich Software](https://liebreichsoftware.com)

---

## Direct Self-Serve Pricing & Air-Gapped Self-Host

- **Prepaid API & Agent Wallet (`€19` one-time, `2,000` Pro calls, never expires · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** [liebreichsoftware.com/pricing/?plan=agent-credits-19](https://liebreichsoftware.com/pricing/?plan=agent-credits-19)
- **Air-Gapped Self-Host Docker Kit (`€490/yr` Single · `€1,490/yr` Agency · Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.):** [Liebreich-Software/liebreich-selfhost-kit](https://github.com/Liebreich-Software/liebreich-selfhost-kit) (KoSIT v1.6.3 E-Rechnung + Shopify ScriptTag Rescue)
- **All `99` Fixed-Price SKUs (`18` Stripe Payment Methods):** [liebreichsoftware.com/pricing/](https://liebreichsoftware.com/pricing/)
