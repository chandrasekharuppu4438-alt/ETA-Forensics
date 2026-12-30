# Responsive Design Specification

## Breakpoints & Layout Behavior

- **Desktop (`>= 1024px` / `lg`):** Persistent `w-68` left sidebar (`AppSidebar`) + fluid main content (`max-w-7xl mx-auto`, `lg:px-8`). Multi-column metric grids (`lg:grid-cols-3` / `lg:grid-cols-4`) and 5-column split panels (`lg:grid-cols-5`).
- **Tablet (`640px–1023px` / `sm`–`md`):** Collapsible slide-over sidebar drawer with backdrop and close button; 2-column metric grids (`sm:grid-cols-2`); stacked panels.
- **Mobile (`< 640px`):** Single-column cards, hamburger menu button in `AppHeader`, compact header actions (icon-only labels on narrow viewports), and `overflow-x: hidden` on `body` with `overflow-x-auto` wrappers around all data tables and charts.
