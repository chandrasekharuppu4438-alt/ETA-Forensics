# ETA-Forensics UI Design System

## Design Tokens (`src/index.css`)

- **Dark Forensic Navy (Default):** `--eta-bg: #0a1120`, `--eta-surface: #0d1526`, `--eta-card: #111b2e`, `--eta-border: #1e293b`, `--eta-text: #e2e8f0`, `--eta-muted: #94a3b8`, `--eta-accent: #2563eb`.
- **Light Theme (`[data-theme="light"]`):** `--eta-bg: #f1f5f9`, `--eta-surface: #ffffff`, `--eta-card: #ffffff`, `--eta-border: #cbd5e1`, `--eta-text: #0f172a`, `--eta-muted: #475569`, `--eta-accent: #1d4ed8`.
- **Typography:** `Plus Jakarta Sans` for UI copy and `IBM Plex Mono` (`tabular-nums`) for hashes, timestamps, IDs, and metrics.

## Reusable Components (`src/components/ui/`)

| Component | Purpose |
| :--- | :--- |
| `AppSidebar.tsx` | Grouped navigation with `aria-current="page"` and mobile drawer support. |
| `AppHeader.tsx` | Sticky header with breadcrumb, active case badge, theme toggle, and refresh action. |
| `PageHeader.tsx` | Consistent module header with phase tag, status badge, title, description, and actions. |
| `MetricCard.tsx` | Tabular-numeric KPI card with optional click-through navigation. |
| `StatusBadge.tsx` | Non-color-only status pill combining semantic icon + `sr-only` prefix + text (`PASS`, `FAIL`, `MISSING`, `NOT VERIFIED`, `Active`, `Pending`). |
| `StateBlocks.tsx` | Standardized `LoadingState`, `EmptyState`, `ErrorState`, and `ChartContainer`. |
