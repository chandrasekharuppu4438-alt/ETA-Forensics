"""Database backend selector for ETA-Forensics.

Supports MongoDB Atlas (when MONGODB_URI is configured or ETA_DB_BACKEND=mongodb)
while preserving the SQLite v12 implementation as backup, migration source,
and offline fallback.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Union

from config.settings import AppSettings, get_settings
from database.db import DatabaseManager, get_database_manager
from database.mongo_db import MongoDatabaseManager, get_mongo_manager


def resolve_backend_name(settings: Optional[AppSettings] = None) -> str:
    cfg = settings or get_settings()
    choice = (cfg.db_backend or "auto").strip().lower()
    if choice == "sqlite":
        return "sqlite"
    if choice == "mongodb":
        return "mongodb"
    return "mongodb" if cfg.mongodb_configured else "sqlite"


def get_active_database_manager(
    settings: Optional[AppSettings] = None,
) -> Union[DatabaseManager, MongoDatabaseManager]:
    cfg = settings or get_settings()
    if resolve_backend_name(cfg) == "mongodb":
        return get_mongo_manager(cfg)
    return get_database_manager(cfg)


def get_database_status_summary(settings: Optional[AppSettings] = None) -> Dict[str, Any]:
    cfg = settings or get_settings()
    active = resolve_backend_name(cfg)
    mongo_mgr = get_mongo_manager(cfg)
    return {
        "active_backend": active,
        "sqlite_preserved": cfg.db_path.exists(),
        "mongodb": mongo_mgr.health_check(),
    }
