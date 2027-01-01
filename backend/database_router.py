"""
Database Inspection Router for edr_storage.db.

Exposes endpoints for the frontend dashboard to inspect SQLite metadata,
tables, schemas, row counts, and live records.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query

ROOT = os.path.dirname(__file__)
REPO_ROOT = os.path.dirname(ROOT)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

DEFAULT_DB_FILE = os.path.join(REPO_ROOT, "edr_storage.db")

router = APIRouter(prefix="/api/database", tags=["database"])


def _get_connection():
    if not os.path.exists(DEFAULT_DB_FILE):
        raise HTTPException(status_code=404, detail="edr_storage.db file not found on disk")
    conn = sqlite3.connect(DEFAULT_DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


@router.get("/overview")
def get_database_overview() -> Dict[str, Any]:
    """Returns database size, dialect, registered tables, columns, and row counts."""
    file_size = os.path.getsize(DEFAULT_DB_FILE) if os.path.exists(DEFAULT_DB_FILE) else 0

    conn = _get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
        )
        table_names = [row["name"] for row in cursor.fetchall()]

        tables_meta = []
        total_records = 0

        for tname in table_names:
            cursor.execute(f'SELECT count(*) as cnt FROM "{tname}"')
            cnt = cursor.fetchone()["cnt"]
            total_records += cnt

            cursor.execute(f'PRAGMA table_info("{tname}");')
            cols = [
                {
                    "cid": col["cid"],
                    "name": col["name"],
                    "type": col["type"],
                    "notnull": bool(col["notnull"]),
                    "pk": bool(col["pk"]),
                }
                for col in cursor.fetchall()
            ]

            tables_meta.append(
                {
                    "name": tname,
                    "count": cnt,
                    "columns": cols,
                }
            )

        return {
            "status": "connected",
            "database_file": "edr_storage.db",
            "absolute_path": DEFAULT_DB_FILE,
            "engine": "SQLite 3 (aiosqlite / SQLAlchemy)",
            "file_size_bytes": file_size,
            "total_tables": len(tables_meta),
            "total_records": total_records,
            "tables": tables_meta,
        }
    finally:
        conn.close()


@router.get("/table/{table_name}")
def get_table_records(
    table_name: str,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: Optional[str] = None,
) -> Dict[str, Any]:
    """Fetches paginated records and column definitions for a specific table."""
    conn = _get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
        )
        valid_tables = {row["name"] for row in cursor.fetchall()}

        if table_name not in valid_tables:
            raise HTTPException(status_code=404, detail=f"Table '{table_name}' does not exist")

        cursor.execute(f'PRAGMA table_info("{table_name}");')
        columns_info = [
            {
                "cid": col["cid"],
                "name": col["name"],
                "type": col["type"],
                "pk": bool(col["pk"]),
            }
            for col in cursor.fetchall()
        ]
        column_names = [col["name"] for col in columns_info]

        # Fetch records (filter across entire table when search is provided)
        if search and search.strip():
            query_pattern = f"%{search.strip()}%"
            where_clauses = " OR ".join(
                f'CAST("{col}" AS TEXT) LIKE ? COLLATE NOCASE' for col in column_names
            )
            params = [query_pattern] * len(column_names)
            cursor.execute(
                f'SELECT count(*) as cnt FROM "{table_name}" WHERE {where_clauses}',
                params,
            )
            total_rows = cursor.fetchone()["cnt"]
            cursor.execute(
                f'SELECT * FROM "{table_name}" WHERE {where_clauses} ORDER BY rowid DESC LIMIT ? OFFSET ?;',
                (*params, limit, offset),
            )
        else:
            cursor.execute(f'SELECT count(*) as cnt FROM "{table_name}"')
            total_rows = cursor.fetchone()["cnt"]
            cursor.execute(
                f'SELECT * FROM "{table_name}" ORDER BY rowid DESC LIMIT ? OFFSET ?;',
                (limit, offset),
            )
        rows_data = cursor.fetchall()

        parsed_rows = []
        for row in rows_data:
            row_dict = {}
            for col in column_names:
                val = row[col]
                # Auto-parse JSON strings into native objects for frontend display
                if isinstance(val, str) and (
                    (val.startswith("{") and val.endswith("}"))
                    or (val.startswith("[") and val.endswith("]"))
                ):
                    try:
                        row_dict[col] = json.loads(val)
                    except Exception:
                        row_dict[col] = val
                else:
                    row_dict[col] = val
            parsed_rows.append(row_dict)

        return {
            "table": table_name,
            "total_rows": total_rows,
            "limit": limit,
            "offset": offset,
            "columns": columns_info,
            "rows": parsed_rows,
        }
    finally:
        conn.close()
