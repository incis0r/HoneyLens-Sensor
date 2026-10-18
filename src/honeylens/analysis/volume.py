"""Which events never go to an AI model: the ones that are volume, not content.

A password guess is a row. Ten thousand password guesses are ten thousand rows that say the
same thing, and a model asked about each one answers "brute force" ten thousand times — on a
paid endpoint for money, on a free one for the whole rate limit, and either way ahead of the
few events in the queue that have something in them to read. On one sensor on 2026-12-04,
18,124 events a day qualified for triage; 15,991 of them were SMB scan rows and several
hundred more were telnet logins.

An event is volume when **every** label it carries is a volume label. One label outside the
set — an exploit, a webshell, a file read — and the event is content again, whatever else it
is tagged with. The set is credential attempts and connection scans; it is configurable
(`AI_SKIP_VOLUME_LABELS`, comma-separated, replaces the default).

The triage query applies the same test in SQL (`ai_analyzer.fetch_unanalysed_events`), before
its LIMIT.

This decides what is *sent to a model*, nothing else: the rows are stored, labelled, counted
and shown as before, and the credential pairs stay available to whoever wants to study them.
"""

from __future__ import annotations

from honeylens.env import env

DEFAULT_VOLUME_LABELS = (
    # credential attempts, by decoy family
    "AUTH_ATTACK",
    "BRUTE_FORCE",
    "CREDENTIAL",
    "CREDENTIAL_CAPTURE",
    "DEFAULT_CREDENTIAL_ATTEMPT",
    "SSH_CREDENTIAL_CAPTURE",
    "SSH_LOGIN",
    "VNC_AUTH_ATTEMPT",
    "WAGO_CREDENTIAL_CAPTURE",
    "PANOS_CRED",
    "PANOS_GP_CRED",
    "GP_LOGIN",
    "GP_PRELOGIN",
    "SSLVPN_LOGIN_ATTEMPT",
    "VPN_RECON",
    # connection scans with no request in them
    "SSH_SCAN",
    "SMB_SCAN",
    # The same, found by the LOW-threshold test of 2026-12-04: on one sensor 1,971 of 2,039
    # LOW events sent to triage were these, and the model raised none of the scans and only
    # the SMTP probes that were themselves password guesses.
    "VNC_SCAN",
    "RDP_SCAN",
    "SMTP_PROBE",
    "PROTO_ABUSE",
)


def _configured() -> frozenset[str]:
    raw = env("AI_SKIP_VOLUME_LABELS", "").strip()
    labels = [x.strip().upper() for x in raw.split(",") if x.strip()] if raw else None
    return frozenset(labels if labels is not None else DEFAULT_VOLUME_LABELS)


VOLUME_LABELS: frozenset[str] = _configured()


def labels_of(attack_types: object) -> list[str]:
    """The labels in an `attack_types` value: text 'A,B', a PostgreSQL '{A,B}', or a list."""
    if not attack_types:
        return []
    if isinstance(attack_types, list | tuple | set | frozenset):
        parts = [str(x) for x in attack_types]
    else:
        parts = str(attack_types).strip().strip("{}").split(",")
    return [p.strip().strip('"') for p in parts if p.strip().strip('"')]


def is_volume_only(attack_types: object) -> bool:
    """True when the event has labels and every one of them is a volume label."""
    labels = labels_of(attack_types)
    return bool(labels) and all(label.upper() in VOLUME_LABELS for label in labels)
