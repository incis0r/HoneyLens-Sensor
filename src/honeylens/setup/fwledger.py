"""The ledger of firewalld rules this configurator added: ``/etc/honeylens/firewalld-rules.json``.

Apply adds a planned rule only when firewalld does not already have it, and records it FIRST;
a rule that is in the ledger and no longer planned is removed and then dropped from it. A rule
firewalld had before and that is not in the ledger is someone else's (an earlier version, the
operator): never recorded, never removed. Rules added by versions without a ledger therefore
stay until the operator removes them.

Each entry maps one to one onto a ``firewall-cmd`` argument: ``{"zone": Z, "kind": K, "value":
V}`` is ``--zone=Z --add-K=V`` / ``--query-K=V`` / ``--remove-K=V``. The file is data, parsed
strictly; anything unexpected raises :class:`LedgerError` and is never silently replaced.
"""

from __future__ import annotations

import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path

VERSION = 1
KINDS = ("port", "forward-port")
_ZONE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_PORT = re.compile(r"([0-9]{1,5})/(tcp|udp)")
_FORWARD = re.compile(r"port=([0-9]{1,5}):proto=(tcp|udp):toport=([0-9]{1,5})")


class LedgerError(ValueError):
    """The ledger cannot be trusted; the message names the file."""


@dataclass(frozen=True, order=True)
class Rule:
    zone: str
    kind: str
    value: str

    def arg(self, verb: str) -> str:
        return f"--{verb}-{self.kind}={self.value}"

    def guarded_ports(self) -> frozenset[int]:
        """The ports whose access removing this rule could cut: a ``port`` rule's own port; a
        forward's TARGET only. Removing a forward from an sshd port (22 -> 30022) gives that
        port back to whatever listens on it; removing one INTO an access port could cut it."""
        if self.kind == "port":
            return frozenset({int(self.value.split("/")[0])})
        m = _FORWARD.fullmatch(self.value)
        return frozenset({int(m.group(3))}) if m else frozenset()


def check(rule: Rule) -> str | None:
    """Why ``rule`` is not one this configurator could have written, or None."""
    if not _ZONE.fullmatch(rule.zone):
        return f"zone {rule.zone!r} is not a firewalld zone name"
    if rule.kind not in KINDS:
        return f"kind {rule.kind!r} is not one of {', '.join(KINDS)}"
    pattern = _PORT if rule.kind == "port" else _FORWARD
    m = pattern.fullmatch(rule.value)
    if not m or not all(1 <= int(g) <= 65535 for g in m.groups() if g.isdigit()):
        return f"{rule.kind} value {rule.value!r} is not in the form this configurator writes"
    return None


def from_argv(argv: list[str], zone: str) -> Rule | None:
    """The rule a planned ``firewall-cmd --permanent --add-…=…`` adds, or None."""
    if argv[:2] != ["firewall-cmd", "--permanent"] or len(argv) != 3:
        return None
    head, sep, value = argv[2].partition("=")
    if not sep or not head.startswith("--add-"):
        return None
    rule = Rule(zone, head[len("--add-") :], value)
    return None if check(rule) else rule


def parse(text: str, where: str) -> frozenset[Rule]:
    def bad(why: str) -> LedgerError:
        return LedgerError(
            f"{where}: {why}; the firewalld rule ledger cannot be trusted, so no firewall rule "
            "was changed. Fix or remove the file (removing it means rules recorded there stay "
            "in firewalld until you remove them)"
        )

    try:
        data = json.loads(text)
    except ValueError:
        raise bad("not valid JSON") from None
    if not isinstance(data, dict) or set(data) != {"version", "rules"}:
        raise bad("expected exactly the keys 'version' and 'rules'")
    if data["version"] != VERSION or isinstance(data["version"], bool):
        raise bad(f"version {data['version']!r} is not {VERSION}")
    if not isinstance(data["rules"], list):
        raise bad("'rules' is not a list")
    out: set[Rule] = set()
    for i, item in enumerate(data["rules"]):
        if not isinstance(item, dict) or set(item) != {"zone", "kind", "value"}:
            raise bad(f"rule {i}: expected exactly the keys 'zone', 'kind' and 'value'")
        if not all(isinstance(item[k], str) for k in item):
            raise bad(f"rule {i}: every value must be a string")
        rule = Rule(item["zone"], item["kind"], item["value"])
        why = check(rule)
        if why:
            raise bad(f"rule {i}: {why}")
        if rule in out:
            raise bad(f"rule {i} is listed twice")
        out.add(rule)
    return frozenset(out)


def dump(rules: set[Rule] | frozenset[Rule]) -> str:
    body = {
        "version": VERSION,
        "rules": [{"zone": r.zone, "kind": r.kind, "value": r.value} for r in sorted(rules)],
    }
    return json.dumps(body, indent=2) + "\n"


def load(path: Path, *, root_uid: int) -> frozenset[Rule]:
    """The recorded rules; none when the file does not exist. Refused: a symlink, anything but
    a regular file, an owner other than root, group- or world-writable."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return frozenset()
    if stat.S_ISLNK(st.st_mode):
        raise LedgerError(f"{path} is a symlink; refusing to use it")
    if not stat.S_ISREG(st.st_mode):
        raise LedgerError(f"{path} is not a regular file; refusing to use it")
    if st.st_uid != root_uid:
        raise LedgerError(f"{path} is owned by uid {st.st_uid}, not root; refusing to use it")
    if st.st_mode & 0o022:
        raise LedgerError(
            f"{path} is group- or world-writable (mode {stat.S_IMODE(st.st_mode):04o}); "
            "refusing to use it"
        )
    return parse(path.read_text(encoding="utf-8"), str(path))
