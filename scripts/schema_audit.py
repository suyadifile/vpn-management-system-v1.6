"""Compare the G0 candidate DDL inventory with the current SQLAlchemy ORM.

This is an inventory audit, not a semantic schema-equivalence checker.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.db import Base
from app import models  # noqa: F401 - register mapped tables

CANDIDATE = ROOT / "docs/g0/schema_candidate.sql"


def candidate_tables() -> set[str]:
    sql = CANDIDATE.read_text(encoding="utf-8")
    return set(re.findall(r"CREATE\s+TABLE\s+([a-zA-Z_][a-zA-Z0-9_]*)", sql, re.I))


def orm_tables() -> set[str]:
    return set(Base.metadata.tables)


def audit() -> dict[str, list[str] | int]:
    candidate = candidate_tables()
    orm = orm_tables()
    return {
        "candidate_count": len(candidate),
        "orm_count": len(orm),
        "missing_from_orm": sorted(candidate - orm),
        "orm_not_in_candidate": sorted(orm - candidate),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(audit(), indent=2))
