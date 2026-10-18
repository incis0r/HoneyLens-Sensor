"""One record the database refuses must not stop the queue behind it.

Measured on ``sensor-a``, 2026-11-16 to 11-21: three records with a NUL inside a header name could
not be bound, the pass raised at the first of them, the file was kept "for retry", and the same
record failed every 30 seconds for five days while 6,512 later rows waited behind it. That
input was fixed; the property was not.

A record that is refused **because of what it contains** is moved, bytes intact, to a
dead-letter file beside the queue and the pass goes on. A failure that says nothing about the
record — the database is away, the schema is wrong — still keeps the whole file, as before.
"""

from __future__ import annotations

import json

import psycopg2
import pytest

from honeylens.eventlog_lock import append_line
from honeylens.ingest import honeypot


def _queue(tmp_path, *records):
    path = tmp_path / "honeypot-http.json"
    for record in records:
        append_line(path, json.dumps(record))
    return path


def _dead_letters(path):
    dead = honeypot.dead_letter_path(str(path))
    try:
        return [json.loads(line) for line in open(dead)]
    except FileNotFoundError:
        return []


def test_a_refused_record_goes_to_the_dead_letter_file_and_the_rest_is_stored(
    tmp_path, monkeypatch
):
    path = _queue(tmp_path, {"id": 1}, {"id": 2, "poison": True}, {"id": 3})
    stored = []

    def _process(cur, data):
        if data.get("poison"):
            raise honeypot.RecordRejected("A string literal cannot contain NUL")
        stored.append(data["id"])
        return True

    monkeypatch.setattr(honeypot, "process_record", _process)

    assert honeypot.process_file(None, str(path)) == 2
    assert stored == [1, 3]
    (dead,) = _dead_letters(path)
    assert json.loads(dead["line"]) == {"id": 2, "poison": True}
    assert "NUL" in dead["reason"]
    assert dead["rejected_at"]


def test_a_line_that_is_not_json_goes_to_the_dead_letter_file(tmp_path, monkeypatch):
    path = tmp_path / "honeypot-http.json"
    append_line(path, '{"id":1}')
    append_line(path, "{not json")
    append_line(path, "[1,2]")
    append_line(path, '{"id":2}')
    monkeypatch.setattr(honeypot, "process_record", lambda cur, data: True)

    assert honeypot.process_file(None, str(path)) == 2
    assert [d["line"] for d in _dead_letters(path)] == ["{not json", "[1,2]"]


def test_an_unspecific_failure_still_keeps_the_file(tmp_path, monkeypatch):
    path = _queue(tmp_path, {"id": 1})
    monkeypatch.setattr(honeypot, "process_record", lambda cur, data: False)

    with pytest.raises(ValueError, match="not persisted"):
        honeypot.process_file(None, str(path))
    assert _dead_letters(path) == []


@pytest.mark.parametrize(
    ("exc", "rejected"),
    [
        (ValueError("A string literal cannot contain NUL (0x00) characters."), True),
        (psycopg2.DataError("invalid input syntax for type inet"), True),
        (psycopg2.IntegrityError("null value in column violates not-null constraint"), True),
        (psycopg2.OperationalError("server closed the connection unexpectedly"), False),
        (psycopg2.InterfaceError("connection already closed"), False),
        (psycopg2.ProgrammingError('column "source_class" does not exist'), False),
    ],
)
def test_only_a_failure_about_the_record_rejects_it(exc, rejected):
    assert honeypot.is_about_the_record(exc) is rejected


def test_the_dead_letter_file_is_not_picked_up_as_a_queue(tmp_path):
    path = tmp_path / "honeypot-http.json"

    assert not honeypot.dead_letter_path(str(path)).endswith(".json")


def test_a_full_dead_letter_file_stops_the_pass_instead_of_dropping_the_record(
    tmp_path, monkeypatch
):
    path = _queue(tmp_path, {"id": 1, "poison": True})
    monkeypatch.setattr(honeypot, "DEAD_LETTER_MAX_BYTES", 10)
    with open(honeypot.dead_letter_path(str(path)), "w") as fh:
        fh.write("x" * 11)

    def _process(cur, data):
        raise honeypot.RecordRejected("refused")

    monkeypatch.setattr(honeypot, "process_record", _process)

    with pytest.raises(ValueError, match="dead-letter file is full"):
        honeypot.process_file(None, str(path))
