# Changelog

## [Unreleased]

- No changes yet.

## [1.0.3] - 2026-01-29

### Added
- SMTP email configuration support (Brevo/Sendinblue) with fallback to file logging
- SMTP test script (`backend/test-smtp.js` and `scripts/test-smtp.mjs`) for testing email configuration
- Task overview page filters: filter by day (today), week (current week), and month
- Task overview page displays current date in Dutch format (e.g., "woensdag 29 januari 2026")
- Enhanced search filter on tasks page: search now works on month names (Dutch full and abbreviated)
- Date filter dropdown on tasks page with options: All days, Today, This week, Month
- Visual highlight for current day in task overview (blue border and primary-colored chip)
- Prometheus metrics endpoint (`/metrics`) with HTTP request duration, total requests, and error tracking
- Prometheus monitoring stack integration (Prometheus + Grafana ready)
- Traefik routing for `metrics.securitycentral.nl` subdomain pointing to Prometheus UI
- Environment variables moved to `.env` file for better security and configuration management
- JWT secret auto-generation and SMTP password configuration in `.env`
- Mail error handling: registration no longer fails if email sending fails (non-blocking)

### Changed
- Task overview page: date display improved with full Dutch date format instead of YYYY-MM-DD
- Task overview page: date grouping now shows readable dates (e.g., "woensdag 29 januari 2026")
- SMTP configuration: only uses SMTP if host, user, AND password are all provided
- Mail sending: errors are logged but don't block user registration
- Docker Compose: Prometheus uses persistent volume instead of tmpfs for better reliability
- Prometheus configuration: uses backend container IP for metrics scraping

### Fixed
- Fixed server errors when creating new accounts (SMTP authentication errors no longer crash registration)
- Fixed Prometheus container startup issues (permission errors with query tracker)
- Fixed Traefik routing for metrics subdomain (service discovery and authentication)
- Fixed environment variable loading in Docker Compose (sensitive values now properly sourced from `.env`)

## [1.0.2] - 2026-01-28

### Fixed
- Fixed "too many requests" error when duplicating days
- Optimized workspace events handling to only refresh planning items for planning events (not all 5 useEffect hooks)
- Added debouncing (800ms) for planning events to prevent rate limiting
- Improved HTML layout structure for planning page boxes

### Changed
- Increased API rate limit from 100 to 200 requests per 15 minutes for better UX
- Increased auth rate limit from 30 to 50 requests per 15 minutes

## [1.0.1] - 2026-01-28

### Fixed
- Fixed rate limiting issue in global search function
- Improved search debouncing from 250ms to 500ms to reduce API calls
- Removed automatic search triggers on workspace events to prevent unnecessary API requests
- Added parameter validation to prevent duplicate API calls with same search parameters

## [1.0.0] - 2026-01-27

### Added
- Workspace-scoped sync for planning, notes, and files
- Realtime push layer via SSE (`/events`)
- Workspace selector visible in top bar and settings
- Internship day tracking (workday vs home) with dashboard progress
- Forgot password flow with reset page
- Idle logout configuration via `VITE_IDLE_LOGOUT_MINUTES`
- Server-side cache with ETag/If-None-Match for planning, notes, and files
- Cache smoke test script (`testscripts/cache-smoke.sh`)
- Bulk actions for planning items (multi-select + status/priority/tags update)
- Bulk delete for planning and tasks overview
- Stage report export (PDF/CSV) from the dashboard
- Workspace roles (owner/editor/commenter/viewer) with permission checks
- Workspace task templates (apply to a week + manage in planning)
- Template fields for priority/status + stage day tagging
- Deadline notifications (in-app) with optional email delivery
- Global search across planning, notes, and files with filters and sort order
- Rate-limit UX toast with retry-after messaging
- Client error log viewer + detail dialog in settings

### Changed
- Files are stored server-side (SQLite BLOBs)
- Notes sharing UI removed
- Week planning cards made more readable
- Stage workday progress counts only after the time slot has passed
- Cache TTL configurable via `CACHE_TTL_SECONDS` (default 30s)
- Stage report export includes hours, completed totals, and weekly status breakdown

### Fixed
- Internship progress on dashboard works even with mixed tag formats
- CI lint failure caused by unused Dexie upgrade transactions
- Stage workday tags no longer show legacy "non-workday" label
