"""The attack knowledge base is loaded where the schema is created.

Nothing loaded ``data/attack_kb_seed.sql``: one sensor in seven had rows in
``attack_definitions`` and the page for an attack type answered with an error on the rest.
While wiring the load, the seed itself turned out to be damaged at its source: 36 of its 40
definition rows stopped inside the full description, with the string and the statement left
open, so no loader could ever have taken them. They are closed where they stop and loaded as
five-column rows, which is what the file actually holds.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from honeylens.db.migrate import split_statements

ROOT = Path(__file__).resolve().parent.parent
SEED = ROOT / "src" / "honeylens" / "data" / "attack_kb_seed.sql"
MIGRATIONS = ROOT / "src" / "honeylens" / "db" / "migrations"
MIGRATION = MIGRATIONS / "0016_attack_kb_seed.sql"
SCHEMA = MIGRATIONS / "0001_base_schema.sql"


def _inserts(path: Path, table: str) -> list[str]:
    return [s for s in split_statements(path.read_text()) if s.startswith(f"INSERT INTO {table}")]


def _columns(table: str) -> list[str]:
    body = re.search(
        rf"CREATE TABLE IF NOT EXISTS {table} \((.*?)\n\);", SCHEMA.read_text(), re.DOTALL
    )
    assert body, table
    names = []
    for line in body.group(1).splitlines():
        m = re.match(r"\s+([a-z_]+)\s+[A-Z]", line)
        if m:
            names.append(m.group(1))
    return names


def _sqlite() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys = ON")
    defs = _columns("attack_definitions")
    links = _columns("attack_cve_links")
    db.execute(
        "CREATE TABLE attack_definitions (attack_type PRIMARY KEY, "
        + ", ".join(c for c in defs if c != "attack_type")
        + ")"
    )
    db.execute(
        "CREATE TABLE attack_cve_links (id INTEGER PRIMARY KEY, "
        "attack_type REFERENCES attack_definitions(attack_type), "
        + ", ".join(c for c in links if c not in ("id", "attack_type"))
        + ", UNIQUE (attack_type, cve_id))"
    )
    return db


def test_every_seed_statement_is_closed() -> None:
    lines = [line for line in SEED.read_text().splitlines() if line.startswith("INSERT INTO")]
    assert len(lines) == 220
    assert all(line.endswith(");") for line in lines)


def test_the_migration_carries_every_seed_row() -> None:
    for table, count in (("attack_definitions", 40), ("attack_cve_links", 180)):
        assert len(_inserts(SEED, table)) == count
        assert len(_inserts(MIGRATION, table)) == count


def test_every_insert_keeps_what_a_sensor_already_has() -> None:
    statements = split_statements(MIGRATION.read_text())
    inserts = [s for s in statements if s.startswith("INSERT INTO")]
    assert len(inserts) == 220
    assert all(s.rstrip().endswith("ON CONFLICT DO NOTHING;") for s in inserts)
    rest = [s for s in statements if not s.startswith("INSERT INTO")]
    assert len(rest) == 1 and rest[0].startswith("SELECT setval(")  # ids were given explicitly


def test_the_rows_load_and_loading_twice_changes_nothing() -> None:
    db = _sqlite()
    inserts = [s for s in split_statements(MIGRATION.read_text()) if s.startswith("INSERT INTO")]
    for _ in range(2):
        for statement in inserts:
            db.execute(statement)
        assert db.execute("SELECT count(*) FROM attack_definitions").fetchone()[0] == 40
        assert db.execute("SELECT count(*) FROM attack_cve_links").fetchone()[0] == 180


def test_a_curated_row_on_a_sensor_survives() -> None:
    db = _sqlite()
    db.execute(
        "INSERT INTO attack_definitions (attack_type, display_name, short_description) "
        "VALUES ('RCE', 'curated by an analyst', 'kept')"
    )
    for statement in split_statements(MIGRATION.read_text()):
        if statement.startswith("INSERT INTO"):
            db.execute(statement)
    assert db.execute(
        "SELECT display_name FROM attack_definitions WHERE attack_type = 'RCE'"
    ).fetchone() == ("curated by an analyst",)
