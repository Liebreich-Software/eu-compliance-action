# DACH BFSG / WCAG 2.1 AA Praxis-Teardown 2026 (Anonymisiert, n = 66)

> **Datenbasis:** Kryptografisch signierter, rein lesender Technik-Index ([liebreichsoftware.com/bfsg-index/](https://liebreichsoftware.com/bfsg-index/#praxis-teardowns), Ed25519 JWKS `/.well-known/jwks.json`, `n = 66` öffentliche DACH-Domains, Stand `2026-12-14`, `0` Namenspranger, reine technische DOM-/WCAG-Auswertung, keine Rechtsberatung).

## Kernergebnisse

| Segment | Stichprobe | Note A oder B | Note D oder F | Ø Befunde / Domain |
|---|---:|---:|---:|---:|
| **DACH E-Commerce** | `28` | `0 %` (`0/28`) | `71,4 %` (`20/28`, davon `60,7 %` Note F) | **`15,75`** (Spitze `25`) |
| **DACH SaaS** | `24` | `8,3 %` (`2/24`) | `83,3 %` (`20/24`) | **`15,33`** (Spitze `25`) |

## 1. Shopware 6 & DACH E-Commerce — die 5 häufigsten Theme-/Plugin-Muster
1. **Icon-Buttons ohne zugänglichen Namen (WCAG 4.1.2):** Warenkorb, Suche & Off-Canvas-`×` ohne `aria-label` / `.visually-hidden`.
2. **Off-Canvas-Cart & CMP als Tastatur-Falle (WCAG 2.1.2 / 2.4.3):** Fokus springt nicht in den Dialog, `Escape` schließt das Overlay nicht.
3. **Kontrastbrüche & fehlende `<label for>` (WCAG 1.4.3):** Graue Lieferzeit-Hinweise/Streichpreise `< 4,5:1`, Placeholder statt echtem `<label>`.
4. **Kaputte Überschriften- & Landmark-Struktur (WCAG 1.3.1):** Übersprungene Heading-Ebenen, fehlende oder doppelte `<main>`/`<nav>`-Landmarks.
5. **Overlay-Trugschluss:** Nachträgliche JS-Accessibility-Widgets reparieren weder Checkout-Labels noch Theme-Fokus-Management.

## 2. Shopify-Apps & DACH-SaaS — die 4 häufigsten Frontend-Fallen
1. **Varianten-Swatches als `<div onclick>` statt `<button>` / `<input type="radio">`:** Per Tastatur (`Tab`/`Enter`/`Space`) nicht wählbar.
2. **Third-Party-Widgets (Reviews, Chat, Upsell-Popups):** iFrames ohne `title`, fehlendes `aria-modal="true"` und fehlender Fokus-Fang.
3. **Stille Cart-Drawer-Updates:** Mengen-/Gutschein-Änderungen ohne `aria-live="polite"` bzw. `role="status"`.
4. **Versteckte Fokus-Ringe:** Globales `*:focus { outline: none; }` statt sauberem `:focus-visible`.

## Sofort prüfen & in CI absichern
- **Kostenloser Live-Check (Ed25519-Nachweis, ohne Anmeldung):** [https://liebreichsoftware.com/verify/](https://liebreichsoftware.com/verify/) (inkl. automatisiertem `39 €`-Quick-Fix-Paket & `299 €`-Komplett-Audit)
- **CI-Regression-Schutz pro Pull Request:** `Liebreich-Software/eu-compliance-action@v1` direkt in `.github/workflows/` einbinden.
