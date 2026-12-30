# Accessibility Validation (Phase 14)

## Implemented Accessibility Controls

1. **Keyboard Navigation & Focus:**
   - Global `:focus-visible` `2px solid #38bdf8` outline (`outline-offset: 2px`) in `src/index.css`.
   - Skip-to-content link (`.skip-link`) targeting `#main-content`.
   - `Escape` key closes the mobile navigation drawer.
2. **Semantic Landmarks & ARIA:**
   - `<aside aria-label="Primary Sidebar">`, `<nav aria-label="Breadcrumb">`, `<main id="main-content">`, `aria-current="page"` on active navigation items, `role="tablist"` / `role="tab"` / `aria-selected` on benchmark tabs, `role="alert"` on errors/integrity alerts, and `role="status"` on loading/status indicators.
3. **Non-Color-Only Status Indicators:**
   - `StatusBadge.tsx` pairs distinct icons (`CheckCircle2`, `XCircle`, `AlertTriangle`, `Clock`, `HelpCircle`), `sr-only` semantic prefixes (`Verified:`, `Failure:`, `Warning:`, `Pending:`), and uppercase text labels (`PASS`, `FAIL`, `MISSING`, `NOT VERIFIED`) so status never depends solely on color.
