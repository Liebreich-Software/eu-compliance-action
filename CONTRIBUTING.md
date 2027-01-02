# Contributing to `Liebreich-Software/eu-compliance-action`

Thank you for helping improve **EU Compliance Gate GitHub Action**! We keep all Liebreich Software tools deterministic, fast, zero-bloat, and easy to audit.

## Quick Local Verification
Before opening a Pull Request, run the repository's native check suite:

```bash
python3 -m unittest discover -v -p "test_*.py"
```

## Engineering & Compliance Standards
1. **Zero Bloat / Minimal Dependencies:** Preserve our zero-dependency / stdlib-first architecture wherever possible. Do not add third-party telemetry, analytics beacons, or unnecessary runtime packages.
2. **Zero-Egress & Safety Invariants:** Every new parser or rule must include a **RED -> GREEN** regression test (an intentionally broken/malicious fixture that fails closed before the fix and passes cleanly after).
3. **Anonymized Synthetic Fixtures Only:** Never commit private SBOMs, real customer domains with secrets, or live `LIEBREICH_API_KEY` values.
4. **Honest Scope:** Clearly distinguish authoritative external standards (e.g., KoSIT v1.6.3 Schematron) from supplemental local pre-checks.

## What Makes a High-Impact Issue or PR
- Reproducible edge cases in EU CRA Art. 14 / KEV / EUVD, EU AI Act, XRechnung/ZUGFeRD CI gate, WCAG 2.2 AA / BFSG, GDPR, or NIS2/DORA
- Exact error messages, rule IDs, and minimal anonymized input samples
- False-positive or false-negative test cases with expected exit codes

## Security, Procurement & Demos
- **Security Disclosure:** See [SECURITY.md](SECURITY.md) (never post exploit payloads or real invoices in public issues).
- **Enterprise Trust Pack:** [1-Page AVV PDF](https://liebreichsoftware.com/assets/docs/liebreich-zero-egress-security-avv-2027.pdf) · [2-Page CAIQ-Lite PDF](https://liebreichsoftware.com/assets/docs/liebreich-enterprise-caiq-lite-2027.pdf) · [CycloneDX 1.5 SBOM JSON](https://liebreichsoftware.com/assets/docs/liebreich-sbom-index-2027.json)
- **Live Walkthroughs:** [15s XRechnung & EU Compliance Walkthrough (MP4)](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.mp4) · [Animated WebP](https://liebreichsoftware.com/assets/demos/demo_01_xrechnung_kosit_pdf.webp) · [Support](https://liebreichsoftware.com/support.html)
