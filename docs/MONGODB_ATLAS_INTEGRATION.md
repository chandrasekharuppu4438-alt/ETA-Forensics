# MongoDB Atlas Integration & Migration Guide

## Environment Variables
Configure the following in `.env` (never commit `.env` or real credentials):
- `MONGODB_URI`: MongoDB Atlas connection string (`mongodb+srv://...`)
- `MONGODB_DATABASE=eta_forensics`
- `ETA_DB_BACKEND=auto` (`auto` selects MongoDB when `MONGODB_URI` is configured, otherwise SQLite)

## SQLite Preservation & Migration
The existing SQLite v12 database (`data/eta_forensics.db`) is preserved untouched as a backup and migration source.

1. Dry-run inspection (read-only):
   ```bash
   python -m database.migrate_sqlite_to_mongo --dry-run
   ```
2. Run idempotent migration + verification:
   ```bash
   python -m database.migrate_sqlite_to_mongo
   ```
3. Verify-only check:
   ```bash
   python -m database.migrate_sqlite_to_mongo --verify-only
   ```

## Health Check Endpoints
- `GET /api/system/status`: Includes `mongodb` health status alongside existing system metrics.
- `GET /api/system/mongodb/health`: Returns `{ configured, connected, database, latency_ms, error }` without exposing credentials.
