"""
honeypots/hp_ldap.py — LDAP decoy that answers like an Active Directory domain controller
==========================================================================================
The decoy's job is to keep a client talking long enough to show what it came for, and to
write down every step.

* An anonymous bind succeeds and the RootDSE is served from the profile, as on a real DC.
  Until 2026-11-23 both were refused: 30 days of fleet data held 371 searches, every one of
  them the RootDSE, and nothing after it.
* A directory search, write or compare gets Active Directory's own refusal ("a successful
  bind must be completed"), which is what sends a tool to its credentials.
* A bind that carries credentials is always rejected — simple, SASL PLAIN, or NTLM (Sicily
  and GSS-SPNEGO), where the client first gets a challenge so that its response is stored in
  crackable form. Nothing is ever accepted: there is no directory behind this.
* Every operation leaves a row, including the ones that used to end the connection silently
  (extended, add, modify, delete, modifyDN, compare, abandon, unknown) and streams that are
  not LDAP at all.

Rows of one connection share ``session_id`` and count up in ``seq``. A connection that sends
nothing leaves one ``connect_only`` row; there is no per-session summary row, so a row is an
operation and counts are not inflated by bookkeeping.

Run standalone:
    python -m honeylens.honeypots.hp_ldap
    HP_LDAP_PORT=389 python -m honeylens.honeypots.hp_ldap
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import hashlib
import logging
import os
import ssl
import time
from typing import Any

from honeylens.honeypots import ldap_codec as ber
from honeylens.honeypots._base import BaseHoneypot, log_event
from honeylens.honeypots.ics.foreign import guess_foreign, preview, read_rest

# Protocol ports that speak TLS from the first byte (LDAPS and the Global Catalog over TLS).
TLS_PORTS = frozenset({636, 3269})
TLS_HANDSHAKE_TIMEOUT = 10.0
SITE_NAME = "Default-First-Site-Name"

# The protocol port of the listener a connection arrived on. One task per connection, so one
# context per connection.
_LISTENER_PORT: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "ldap_port", default=None
)

MAX_MESSAGE = 0x100000
MAX_MESSAGES = 200
MAX_PASSWORD_CAPTURE = 1024
MAX_FILTER_HEX = 4096

# Result codes (RFC 4511 appendix A).
SUCCESS, OPERATIONS_ERROR, PROTOCOL_ERROR = 0, 1, 2
AUTH_METHOD_NOT_SUPPORTED, SASL_BIND_IN_PROGRESS = 7, 14
INVALID_CREDENTIALS, UNAVAILABLE = 49, 52

# Diagnostic strings as a Windows Server 2019 DC writes them, trailing NUL included.
DIAG_INVALID_CREDENTIALS = (
    b"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563\x00"
)
DIAG_BIND_REQUIRED = (
    b"000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a "
    b"successful bind must be completed on the connection., data 0, v4563\x00"
)
DIAG_TLS_UNAVAILABLE = (
    b"00000000: LdapErr: DSID-0C0912B3, comment: Error initializing SSL/TLS, data 0, v4563\x00"
)
DIAG_UNKNOWN_EXTENDED = (
    b"0000203D: LdapErr: DSID-0C090E0F, comment: Unknown extended request OID, data 0, v4563\x00"
)

SASL_MECHANISMS = ["GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"]

EXTENDED_NAMES = {
    "1.3.6.1.4.1.1466.20037": "starttls",
    "1.3.6.1.4.1.4203.1.11.3": "whoami",
    "1.3.6.1.4.1.4203.1.11.1": "password_modify",
    "1.2.840.113556.1.4.1781": "fast_bind",
    "1.2.840.113556.1.4.2212": "batch_request",
    "1.3.6.1.4.1.1466.101.119.1": "dynamic_refresh",
}

SUPPORTED_CONTROLS = [
    "1.2.840.113556.1.4.319",
    "1.2.840.113556.1.4.801",
    "1.2.840.113556.1.4.473",
    "1.2.840.113556.1.4.528",
    "1.2.840.113556.1.4.417",
    "1.2.840.113556.1.4.619",
    "1.2.840.113556.1.4.841",
    "1.2.840.113556.1.4.529",
    "1.2.840.113556.1.4.805",
    "1.2.840.113556.1.4.521",
    "1.2.840.113556.1.4.970",
    "1.2.840.113556.1.4.1338",
    "1.2.840.113556.1.4.474",
    "1.2.840.113556.1.4.1339",
    "1.2.840.113556.1.4.1340",
    "1.2.840.113556.1.4.1413",
    "2.16.840.1.113730.3.4.9",
    "2.16.840.1.113730.3.4.10",
    "1.2.840.113556.1.4.1504",
    "1.2.840.113556.1.4.1852",
    "1.2.840.113556.1.4.802",
    "1.2.840.113556.1.4.1907",
    "1.2.840.113556.1.4.1948",
    "1.2.840.113556.1.4.1974",
    "1.2.840.113556.1.4.1341",
    "1.2.840.113556.1.4.2026",
    "1.2.840.113556.1.4.2064",
    "1.2.840.113556.1.4.2065",
    "1.2.840.113556.1.4.2066",
    "1.2.840.113556.1.4.2090",
    "1.2.840.113556.1.4.2205",
    "1.2.840.113556.1.4.2204",
    "1.2.840.113556.1.4.2206",
    "1.2.840.113556.1.4.2211",
    "1.2.840.113556.1.4.2239",
    "1.2.840.113556.1.4.2255",
    "1.2.840.113556.1.4.2256",
    "1.2.840.113556.1.4.2309",
]
SUPPORTED_CAPABILITIES = [
    "1.2.840.113556.1.4.800",
    "1.2.840.113556.1.4.1670",
    "1.2.840.113556.1.4.1791",
    "1.2.840.113556.1.4.1935",
    "1.2.840.113556.1.4.2080",
    "1.2.840.113556.1.4.2237",
]
SUPPORTED_POLICIES = [
    "MaxPoolThreads",
    "MaxPercentDirSyncRequests",
    "MaxDatagramRecv",
    "MaxReceiveBuffer",
    "InitRecvTimeout",
    "MaxConnections",
    "MaxConnIdleTime",
    "MaxPageSize",
    "MaxBatchReturnMessages",
    "MaxQueryDuration",
    "MaxDirSyncDuration",
    "MaxTempTableSize",
    "MaxResultSetSize",
    "MinResultSets",
    "MaxResultSetsPerConn",
    "MaxNotificationPerConn",
    "MaxValRange",
    "MaxValRangeTransitive",
    "ThreadMemoryLimit",
    "SystemMemoryLimitPercent",
]

# What a search is after, read from its filter and attribute list (lower-cased). A needle may
# sit in either; the first tuple element is what the row is tagged with.
_INTENTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("kerberoast", ("serviceprincipalname",)),
    ("asreproast", ("1.2.840.113556.1.4.803:=4194304",)),
    ("laps", ("ms-mcs-admpwd", "mslaps-")),
    ("gmsa", ("msds-managedpassword", "msds-groupmanagedserviceaccount")),
    ("admin_enum", ("admincount",)),
    (
        "delegation",
        (
            "msds-allowedtodelegateto",
            "msds-allowedtoactonbehalfofotheridentity",
            ":=524288",
            ":=16777216",
        ),
    ),
    ("trusts", ("trusteddomain",)),
    ("adcs", ("pkicertificatetemplate", "pkienrollmentservice", "certificationauthority")),
    ("gpo", ("grouppolicycontainer", "gpcfilesyspath")),
    (
        "password_attributes",
        ("userpassword", "unicodepwd", "unixuserpassword", "supplementalcredentials"),
    ),
    ("shadow_credentials", ("msds-keycredentiallink",)),
    ("dcsync_rights", ("ntsecuritydescriptor",)),
    (
        "user_enum",
        (
            "objectclass=user",
            "objectcategory=person",
            "samaccounttype=805306368",
            "objectclass=person",
        ),
    ),
    (
        "computer_enum",
        ("objectclass=computer", "objectcategory=computer", "samaccounttype=805306369"),
    ),
    ("group_enum", ("objectclass=group", "objectcategory=group")),
)

_CHANGE_OPS = {0: "add", 1: "delete", 2: "replace", 3: "increment"}


def search_intent(
    base_dn: str, scope: int | None, filter_str: str, attributes: list[str]
) -> list[str]:
    haystack = (filter_str + " " + " ".join(attributes)).lower()
    if base_dn == "" and scope == 0:
        return ["netlogon_ping"] if "netlogon" in haystack or "ntver" in haystack else ["rootdse"]
    tags = [name for name, needles in _INTENTS if any(n in haystack for n in needles)]
    if filter_str.lower() == "(objectclass=*)" and scope == 2:
        tags.append("dump_all")
    return tags


def _remember_sni(ssl_object, server_name, _context) -> None:
    ssl_object.honeylens_sni = server_name


def build_tls_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    """The server side of LDAPS and StartTLS. TLS 1.0 upwards, as a domain controller that
    nobody hardened would offer: a client that only speaks an old version is worth hearing."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile, keyfile)
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):  # a build that refuses the old versions keeps its default
        pass
    context.sni_callback = _remember_sni
    return context


def bind_shape(dn: str, password: str) -> str:
    if not dn:
        return "empty"
    if dn == password:
        return "dn_equals_password"
    if "=" in dn:
        return "dn"
    if "@" in dn:
        return "upn"
    if "\\" in dn:
        return "down_level"
    return "bare"


class _Session:
    """What one connection has been told and has said."""

    def __init__(self) -> None:
        self.session_id = os.urandom(6).hex()
        self.seq = 0
        self.started = time.monotonic()
        self.challenge: bytes | None = None
        self.messages = 0
        self.port: int | None = None
        self.tls: dict[str, Any] = {}


class LDAPHoneypot(BaseHoneypot):
    """Low-interaction LDAP decoy for credential, NTLM and enumeration capture."""

    PROTOCOL = "ldap"
    PROFILE_NAME = "ldap"  # the persona; the CLDAP decoy is the same domain controller
    DEFAULT_PORT = 389
    TTL_PROFILE = "windows"
    CONNECTION_TIMEOUT = 90

    def __init__(self):
        super().__init__()
        if self.PROFILE_NAME != self.PROTOCOL:
            try:
                from honeylens.honeypots.honeypots_config import get_profile

                self.profile = get_profile(self.PROFILE_NAME)
            except ImportError:
                self.profile = {}
        self.tls_context: ssl.SSLContext | None = None
        self._base_dn = self.profile.get("base_dn", "DC=corp,DC=example,DC=com")
        self._domain = self.profile.get("domain", "corp.example.com")
        self._dc_name = self.profile.get("dc_name", "DC01.corp.example.com")
        self._netbios_domain = self._domain.split(".")[0].upper()[:15]
        self._netbios_host = self._dc_name.split(".")[0].upper()[:15]
        # Stable per persona, different between personas: a GUID that changed on every
        # restart, or was the same on every sensor, would be a fingerprint.
        self._domain_guid = hashlib.sha256(
            b"honeylens-domain-guid:" + self._domain.lower().encode()
        ).digest()[:16]

    # ---- listeners --------------------------------------------------------------------------

    def listen_ports(self) -> list[tuple[int, int]]:
        """``[(port to bind, protocol port)]``. From the manifest, unless ``HP_LDAP_PORT`` names
        a port of its own (a developer's run): then that one port, as plain LDAP."""
        from honeylens.honeypots.manifest import get

        ports = get(self.PROTOCOL).port_map
        configured = os.environ.get(f"HP_{self.PROTOCOL.upper()}_PORT")
        if configured and int(configured) != ports[0][0]:
            return [(int(configured), self.DEFAULT_PORT)]
        return ports

    async def _handler_on(self, protocol_port: int, reader, writer) -> None:
        _LISTENER_PORT.set(protocol_port)
        await self._handler(reader, writer)

    async def serve(self, host: str, ports: list[tuple[int, int]]) -> list[asyncio.Server]:
        """One listener per port. A TLS port is skipped when there is no certificate: a TLS
        port that cannot handshake is a worse persona than a closed one."""
        servers = []
        for bound, protocol_port in ports:
            if protocol_port in TLS_PORTS and self.tls_context is None:
                self.logger.warning("no certificate: port %d is not served", protocol_port)
                continue
            servers.append(
                await asyncio.start_server(
                    functools.partial(self._handler_on, protocol_port), host, bound
                )
            )
            self.logger.info("listening on %s:%d (protocol port %d)", host, bound, protocol_port)
        return servers

    def _load_tls(self) -> None:
        cert, key = os.environ.get("HP_LDAP_CERT"), os.environ.get("HP_LDAP_KEY")
        if not cert or not key:
            return
        try:
            from pathlib import Path

            from honeylens.honeypots.cli import ensure_self_signed

            ensure_self_signed(Path(cert), Path(key), self._dc_name)
            self.tls_context = build_tls_context(cert, key)
        except Exception as exc:  # no certificate must not stop the plain ports
            self.logger.warning("TLS not available: %s", exc)

    def run(self):
        logging.basicConfig(
            level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        )
        self._load_tls()
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        servers = loop.run_until_complete(self.serve("0.0.0.0", self.listen_ports()))
        try:
            loop.run_forever()
        except KeyboardInterrupt:
            self.logger.info("Shutting down %s honeypot", self.PROTOCOL)
        finally:
            for server in servers:
                server.close()
            loop.close()

    async def _start_tls(self, writer, session: _Session, via: str) -> str | None:
        """Upgrade the connection. Returns None on success, the failure reason otherwise."""
        try:
            await writer.start_tls(self.tls_context, ssl_handshake_timeout=TLS_HANDSHAKE_TIMEOUT)
        except (ssl.SSLError, OSError, TimeoutError, asyncio.IncompleteReadError) as exc:
            return str(getattr(exc, "reason", None) or exc or type(exc).__name__)[:200]
        tls_object = writer.get_extra_info("ssl_object")
        cipher = tls_object.cipher() if tls_object else None
        details = {
            "tls": True,
            "tls_via": via,
            "tls_version": tls_object.version() if tls_object else None,
            "tls_cipher": cipher[0] if cipher else None,
            "tls_sni": getattr(tls_object, "honeylens_sni", None),
        }
        session.tls = {k: v for k, v in details.items() if v is not None}
        return None

    # ---- RootDSE ----------------------------------------------------------------------------

    def _rootdse(self) -> list[tuple[str, list[str]]]:
        base, host = self._base_dn, self._netbios_host
        config = f"CN=Configuration,{base}"
        schema = f"CN=Schema,{config}"
        server = f"CN={host},CN=Servers,CN=Default-First-Site-Name,CN=Sites,{config}"
        now = time.time()
        return [
            ("currentTime", [time.strftime("%Y%m%d%H%M%S", time.gmtime(now)) + ".0Z"]),
            ("subschemaSubentry", [f"CN=Aggregate,{schema}"]),
            ("dsServiceName", [f"CN=NTDS Settings,{server}"]),
            (
                "namingContexts",
                [base, config, schema, f"DC=DomainDnsZones,{base}", f"DC=ForestDnsZones,{base}"],
            ),
            ("defaultNamingContext", [base]),
            ("schemaNamingContext", [schema]),
            ("configurationNamingContext", [config]),
            ("rootDomainNamingContext", [base]),
            ("supportedControl", SUPPORTED_CONTROLS),
            ("supportedLDAPVersion", ["3", "2"]),
            ("supportedLDAPPolicies", SUPPORTED_POLICIES),
            # A DC's USN only grows; one that never moves is a decoy's.
            ("highestCommittedUSN", [str(1_200_000 + int(now - 1_700_000_000) // 7)]),
            ("supportedSASLMechanisms", SASL_MECHANISMS),
            ("dnsHostName", [self._dc_name]),
            ("ldapServiceName", [f"{self._domain}:{host.lower()}$@{self._domain.upper()}"]),
            ("serverName", [server]),
            ("supportedCapabilities", SUPPORTED_CAPABILITIES),
            ("isSynchronized", ["TRUE"]),
            ("isGlobalCatalogReady", ["TRUE"]),
            ("domainFunctionality", ["7"]),
            ("forestFunctionality", ["7"]),
            ("domainControllerFunctionality", ["7"]),
        ]

    def _rootdse_for(self, requested: list[str]) -> list[tuple[str, list[str]]]:
        wanted = {a.lower() for a in requested}
        everything = self._rootdse()
        if not wanted or wanted & {"*", "+"}:
            return everything
        return [(name, values) for name, values in everything if name.lower() in wanted]

    # ---- recording --------------------------------------------------------------------------

    def _record(
        self,
        peer,
        session: _Session,
        phase: str,
        fields: dict[str, Any],
        verdict: tuple[str, str],
        raw: bytes | None = None,
        message_id: int | None = None,
    ) -> None:
        session.seq += 1
        event = {
            "phase": phase,
            "session_id": session.session_id,
            "seq": session.seq,
            "elapsed_ms": int((time.monotonic() - session.started) * 1000),
            "dst_port": session.port or self.port,
            "rule": f"ldap_{phase}",
            **({"message_id": message_id} if message_id is not None else {}),
            **session.tls,
            **{k: v for k, v in fields.items() if v is not None},
        }
        log_event(self.PROTOCOL, peer, event, attack_type=verdict[0], severity=verdict[1], raw=raw)

    async def _foreign(self, peer, session: _Session, reader, consumed: bytes, defect: str) -> None:
        data = await read_rest(reader, consumed)
        self._record(
            peer,
            session,
            "foreign_protocol",
            {
                "foreign_guess": guess_foreign(data),
                "defect": defect,
                "bytes_seen": len(data),
                "first_bytes_hex": data[:64].hex(),
                "preview": preview(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
            ("SCANNER", "LOW"),
            raw=data,
        )

    # ---- bind -------------------------------------------------------------------------------

    def _ntlm_challenge(self, session: _Session) -> bytes:
        if session.challenge is None:
            session.challenge = os.urandom(8)
        return ber.ntlm_challenge(
            session.challenge, self._netbios_domain, self._netbios_host, self._domain, self._dc_name
        )

    def _bind(self, session: _Session, value: bytes) -> tuple[dict, tuple[str, str], bytes]:
        """(event fields, verdict, BindResponse operation) for one BindRequest."""
        parts = ber.children(value, 3)
        version = ber.read_int(parts[0][1]) if parts and parts[0][0] == 0x02 else None
        dn = ber.text(parts[1][1]) if len(parts) > 1 and parts[1][0] == 0x04 else ""
        auth_tag, auth = parts[2] if len(parts) > 2 else (0, b"")
        fields: dict[str, Any] = {"version": version, "bind_dn": dn}
        recon, credential = ("LDAP_RECON", "LOW"), ("CREDENTIAL", "MEDIUM")
        rejected = ber.ldap_result(0x61, INVALID_CREDENTIALS, diagnostic=DIAG_INVALID_CREDENTIALS)

        if auth_tag == 0x80:  # simple
            password = auth.decode("utf-8", errors="replace")
            fields |= {
                "password": password[:MAX_PASSWORD_CAPTURE],
                "password_len": len(password),
                "bind_shape": bind_shape(dn, password),
            }
            if not password:
                # Active Directory treats a name with no password as an anonymous bind.
                fields["bind_kind"] = "unauthenticated" if dn else "anonymous"
                return fields, recon, ber.ldap_result(0x61, SUCCESS)
            fields["bind_kind"] = "simple"
            return fields, credential, rejected

        if auth_tag == 0x89:  # Sicily package discovery
            fields["bind_kind"] = "sicily_discovery"
            return fields, recon, ber.ldap_result(0x61, SUCCESS, matched=b"NTLM")

        if auth_tag in (0x8A, 0x8B):  # Sicily negotiate / response carry a bare NTLM message
            kind, message = ber.ntlm_find(auth)
            fields["ntlm_message_type"] = kind
            if auth_tag == 0x8A:
                fields["bind_kind"] = "sicily_negotiate"
                fields |= ber.ntlm_negotiate_info(message)
                return (
                    fields,
                    recon,
                    ber.ldap_result(0x61, SUCCESS, matched=self._ntlm_challenge(session)),
                )
            fields["bind_kind"] = "sicily_response"
            fields |= ber.ntlm_authenticate_info(message, session.challenge)
            fields["challenge_issued"] = session.challenge is not None
            return fields, credential, rejected

        if auth_tag == 0xA3:  # SASL
            sasl = ber.children(auth, 2)
            mechanism = ber.text(sasl[0][1], 64) if sasl else ""
            creds = sasl[1][1] if len(sasl) > 1 else b""
            fields |= {
                "bind_kind": "sasl",
                "sasl_mechanism": mechanism,
                "sasl_credentials_len": len(creds),
                "sasl_credentials_sha256": hashlib.sha256(creds).hexdigest() if creds else None,
            }
            if mechanism.upper() == "PLAIN":
                pieces = creds.split(b"\x00")
                if len(pieces) == 3:
                    password = pieces[2].decode("utf-8", errors="replace")
                    fields |= {
                        "authzid": ber.text(pieces[0]) or None,
                        "username": ber.text(pieces[1]),
                        "password": password[:MAX_PASSWORD_CAPTURE],
                        "password_len": len(password),
                    }
                return fields, credential, rejected
            kind, message = ber.ntlm_find(creds)
            if kind:
                fields["ntlm_message_type"] = kind
                wrapped = creds[:1] in (b"\x60", b"\xa1")
                fields["spnego"] = wrapped
                if kind == 1:
                    fields |= ber.ntlm_negotiate_info(message)
                    challenge = self._ntlm_challenge(session)
                    token = ber.spnego_challenge(challenge) if wrapped else challenge
                    return (
                        fields,
                        recon,
                        ber.ldap_result(0x61, SASL_BIND_IN_PROGRESS, extra=ber.wrap(0x87, token)),
                    )
                if kind == 3:
                    fields |= ber.ntlm_authenticate_info(message, session.challenge)
                    fields["challenge_issued"] = session.challenge is not None
                    return fields, credential, rejected
            if ber.looks_like_kerberos(creds):
                fields["sasl_token_kind"] = "kerberos"
            if mechanism.upper() not in SASL_MECHANISMS:
                return fields, recon, ber.ldap_result(0x61, AUTH_METHOD_NOT_SUPPORTED)
            return fields, (credential if creds else recon), rejected

        fields |= {"bind_kind": "unknown", "auth_tag": f"0x{auth_tag:02x}", "auth_len": len(auth)}
        return fields, recon, ber.ldap_result(0x61, AUTH_METHOD_NOT_SUPPORTED)

    # ---- search -----------------------------------------------------------------------------

    def _netlogon(self, fields: dict[str, Any], encoded_filter: bytes) -> bytes | None:
        """The ``netlogon`` blob for a ping, or None when the ping is for a domain this
        controller does not serve. Records what was asked: the domain a scanner names is the
        domain it is looking for."""
        asked = ber.filter_assertions(encoded_filter)
        domain = ber.text(asked.get("dnsdomain", b""), 255)
        fields |= {
            "netlogon_dns_domain": domain or None,
            "netlogon_host": ber.text(asked["host"], 255) if "host" in asked else None,
            "netlogon_user": ber.text(asked["user"], 255) if "user" in asked else None,
            "netlogon_ntver": asked["ntver"].hex() if "ntver" in asked else None,
        }
        ours = not domain or domain.rstrip(".").lower() == self._domain.lower()
        fields["netlogon_answered"] = ours
        if not ours:
            return None
        return ber.netlogon_response(
            self._domain_guid,
            self._domain,
            self._dc_name,
            self._netbios_domain,
            self._netbios_host,
            SITE_NAME,
        )

    def _search(
        self, message_id: int, value: bytes, controls: bytes
    ) -> tuple[dict, tuple[str, str], bytes]:
        """(event fields, verdict, complete reply bytes) for one SearchRequest."""
        parts = ber.children(value, 8)
        parts += [(0, b"")] * (8 - len(parts))
        base_dn = ber.text(parts[0][1])
        scope = ber.read_int(parts[1][1]) if parts[1][0] == 0x0A else None
        filter_tag, filter_value = parts[6]
        encoded_filter = ber.wrap(filter_tag, filter_value) if filter_tag else b""
        filter_str = ber.filter_text(encoded_filter)
        attributes = ber.string_list(parts[7][1]) if parts[7][0] == 0x30 else []
        control_oids, page_size = ber.parse_controls(controls)
        intent = search_intent(base_dn, scope, filter_str, attributes)
        fields: dict[str, Any] = {
            "base_dn": base_dn,
            "scope": scope,
            "deref": ber.read_int(parts[2][1]) if parts[2][0] == 0x0A else None,
            "size_limit": ber.read_int(parts[3][1]),
            "time_limit": ber.read_int(parts[4][1]),
            "types_only": bool(parts[5][1] and parts[5][1][0]),
            "filter": filter_str,
            "filter_hex": encoded_filter.hex()[:MAX_FILTER_HEX],
            "attributes": attributes,
            "intent": intent,
            "controls": control_oids or None,
            "page_size": page_size,
        }
        if base_dn == "" and scope == 0:
            done = ber.ldap_message(message_id, ber.ldap_result(0x65, SUCCESS))
            if intent == ["netlogon_ping"]:
                blob = self._netlogon(fields, encoded_filter)
                fields |= {"entries_returned": int(blob is not None), "result_code": SUCCESS}
                if blob is None:
                    return fields, ("LDAP_RECON", "LOW"), done
                entry = ber.wrap(
                    0x64,
                    ber.wrap(0x04)
                    + ber.wrap(
                        0x30,
                        ber.wrap(
                            0x30, ber.wrap(0x04, b"netlogon") + ber.wrap(0x31, ber.wrap(0x04, blob))
                        ),
                    ),
                )
                return fields, ("LDAP_RECON", "LOW"), ber.ldap_message(message_id, entry) + done
            entry = ber.search_entry("", self._rootdse_for(attributes))
            fields |= {"entries_returned": 1, "result_code": SUCCESS}
            return fields, ("LDAP_RECON", "LOW"), ber.ldap_message(message_id, entry) + done
        fields |= {"entries_returned": 0, "result_code": OPERATIONS_ERROR}
        done = ber.ldap_result(0x65, OPERATIONS_ERROR, diagnostic=DIAG_BIND_REQUIRED)
        return fields, ("LDAP_RECON", "MEDIUM"), ber.ldap_message(message_id, done)

    # ---- the other operations ---------------------------------------------------------------

    @staticmethod
    def _attribute_names(sequence: bytes) -> list[str]:
        return [
            ber.text(ber.children(item, 1)[0][1], 128) for _, item in ber.children(sequence) if item
        ]

    def _write_or_compare(
        self, op_tag: int, value: bytes
    ) -> tuple[str, dict, tuple[str, str], int]:
        """(phase, event fields, verdict, reply tag) for add, modify, delete, modifyDN, compare."""
        attack = ("LDAP_ATTACK", "HIGH")
        if op_tag == 0x4A:
            return "delete_request", {"target_dn": ber.text(value)}, attack, 0x6B
        parts = ber.children(value, 4)
        target = ber.text(parts[0][1]) if parts else ""
        fields: dict[str, Any] = {"target_dn": target}
        if op_tag == 0x66:
            changes: list[dict[str, Any]] = []
            names: list[str] = []
            for _, change in ber.children(parts[1][1] if len(parts) > 1 else b""):
                inner = ber.children(change, 2)
                if len(inner) < 2:
                    continue
                modification = ber.children(inner[1][1], 2)
                attribute = ber.text(modification[0][1], 128) if modification else ""
                names.append(attribute)
                changes.append(
                    {
                        "op": _CHANGE_OPS.get(ber.read_int(inner[0][1]), "unknown"),
                        "attribute": attribute,
                        "values": len(ber.children(modification[1][1]))
                        if len(modification) > 1
                        else 0,
                    }
                )
            fields |= {
                "changes": changes,
                "attributes": names,
                "intent": search_intent(target, None, "", names) or None,
            }
            return "modify_request", fields, attack, 0x67
        if op_tag == 0x68:
            names = self._attribute_names(parts[1][1] if len(parts) > 1 else b"")
            fields |= {
                "attributes": names,
                "intent": search_intent(target, None, "", names) or None,
            }
            return "add_request", fields, attack, 0x69
        if op_tag == 0x6C:
            fields |= {
                "new_rdn": ber.text(parts[1][1]) if len(parts) > 1 else None,
                "delete_old_rdn": bool(parts[2][1] and parts[2][1][0]) if len(parts) > 2 else None,
                "new_superior": ber.text(parts[3][1]) if len(parts) > 3 else None,
            }
            return "modify_dn_request", fields, attack, 0x6D
        assertion = ber.children(parts[1][1], 2) if len(parts) > 1 else []
        fields |= {
            "attributes": [ber.text(assertion[0][1], 128)] if assertion else [],
            "compare_value": ber.text(assertion[1][1], 256) if len(assertion) > 1 else None,
        }
        return "compare_request", fields, ("LDAP_RECON", "MEDIUM"), 0x6F

    def _extended(
        self, value: bytes, tls_active: bool = False
    ) -> tuple[dict, tuple[str, str], bytes]:
        """(event fields, verdict, ExtendedResponse operation) for one ExtendedRequest."""
        oid, request_value = "", b""
        for tag, v in ber.children(value, 2):
            if tag == 0x80:
                oid = ber.text(v, 128)
            elif tag == 0x81:
                request_value = v
        name = EXTENDED_NAMES.get(oid, "unknown")
        fields: dict[str, Any] = {
            "ext_oid": oid,
            "ext_name": name,
            "ext_value_len": len(request_value),
        }
        echo = ber.wrap(0x8A, oid.encode())
        if name == "starttls":
            fields["starttls_offered"] = self.tls_context is not None and not tls_active
            if fields["starttls_offered"]:
                return fields, ("LDAP_RECON", "LOW"), ber.ldap_result(0x78, SUCCESS, extra=echo)
            # A DC with no certificate enrolled answers exactly this, and the client may go on
            # in clear.
            return (
                fields,
                ("LDAP_RECON", "LOW"),
                ber.ldap_result(0x78, UNAVAILABLE, diagnostic=DIAG_TLS_UNAVAILABLE, extra=echo),
            )
        if name == "whoami":
            return fields, ("LDAP_RECON", "LOW"), ber.ldap_result(0x78, SUCCESS)
        if name == "password_modify":
            _, sequence, _ = ber.read_element(request_value, 0)
            for tag, v in ber.children(sequence, 3):
                key = {0x80: "target_dn", 0x81: "old_password", 0x82: "new_password"}.get(tag)
                if key:
                    fields[key] = v.decode("utf-8", errors="replace")[:MAX_PASSWORD_CAPTURE]
            return (
                fields,
                ("LDAP_ATTACK", "HIGH"),
                ber.ldap_result(0x78, OPERATIONS_ERROR, diagnostic=DIAG_BIND_REQUIRED),
            )
        fields["ext_value_hex"] = request_value[:64].hex() or None
        return (
            fields,
            ("LDAP_RECON", "MEDIUM"),
            ber.ldap_result(0x78, PROTOCOL_ERROR, diagnostic=DIAG_UNKNOWN_EXTENDED),
        )

    # ---- connection handler -----------------------------------------------------------------

    async def _read_message(self, reader) -> tuple[bytes, bytes | None, str]:
        """(bytes consumed, message body or None, defect). The body is None when the stream is
        not an LDAP message; ``defect`` then says why ("" for a clean end of stream)."""
        consumed = b""
        try:
            consumed = await asyncio.wait_for(reader.readexactly(1), timeout=30)
            if consumed[0] != 0x30:
                return consumed, None, "not_a_sequence"
            consumed += await asyncio.wait_for(reader.readexactly(1), timeout=10)
            length = consumed[1]
            if length >= 0x80:
                count = length & 0x7F
                if count == 0 or count > 4:
                    return consumed, None, "bad_length"
                raw = await asyncio.wait_for(reader.readexactly(count), timeout=10)
                consumed += raw
                length = int.from_bytes(raw, "big")
            if length < 3 or length > MAX_MESSAGE:
                return consumed, None, "bad_length"
            body = await asyncio.wait_for(reader.readexactly(length), timeout=30)
            return consumed + body, body, ""
        except asyncio.IncompleteReadError as exc:
            consumed += exc.partial
            return consumed, None, "truncated" if consumed else ""
        except TimeoutError:
            return consumed, None, "stalled" if consumed else ""

    async def handle_connection(self, reader, writer, peer):
        session = _Session()
        session.port = _LISTENER_PORT.get()
        try:
            if session.port in TLS_PORTS:
                failure = await self._start_tls(writer, session, "port")
                if failure is not None:
                    self._record(
                        peer,
                        session,
                        "tls_handshake_failed",
                        {"error": failure},
                        ("SCANNER", "LOW"),
                    )
                    return
            for _ in range(MAX_MESSAGES):
                raw, body, defect = await self._read_message(reader)
                if body is None:
                    if defect in ("truncated", "stalled"):
                        self._record(
                            peer,
                            session,
                            "truncated_message",
                            {
                                "defect": defect,
                                "bytes_seen": len(raw),
                                "first_bytes_hex": raw[:64].hex(),
                            },
                            ("SCANNER", "LOW"),
                            raw=raw,
                        )
                    elif defect:
                        await self._foreign(peer, session, reader, raw, defect)
                    break

                tag, id_bytes, offset = ber.read_element(body, 0)
                op_tag, op_value, offset = ber.read_element(body, offset)
                if tag != 0x02 or op_tag == 0:
                    await self._foreign(peer, session, reader, raw, "no_message_id")
                    break
                message_id = ber.read_int(id_bytes)
                session.messages += 1
                controls_tag, controls, _ = ber.read_element(body, offset)
                if controls_tag != 0xA0:
                    controls = b""

                if op_tag == 0x60:
                    fields, verdict, operation = self._bind(session, op_value)
                    self.logger.warning(
                        "[LDAP] %s bind %s dn=%s",
                        peer[0],
                        fields.get("bind_kind"),
                        fields.get("bind_dn"),
                    )
                    self._record(peer, session, "bind_request", fields, verdict, raw, message_id)
                    writer.write(ber.ldap_message(message_id, operation))
                elif op_tag == 0x63:
                    fields, verdict, reply = self._search(message_id, op_value, controls)
                    self.logger.info(
                        "[LDAP] %s search base=%s filter=%s",
                        peer[0],
                        fields["base_dn"],
                        fields["filter"],
                    )
                    self._record(peer, session, "search_request", fields, verdict, raw, message_id)
                    writer.write(reply)
                elif op_tag in (0x66, 0x68, 0x4A, 0x6C, 0x6E):
                    phase, fields, verdict, reply_tag = self._write_or_compare(op_tag, op_value)
                    self.logger.warning(
                        "[LDAP] %s %s dn=%s", peer[0], phase, fields.get("target_dn")
                    )
                    self._record(peer, session, phase, fields, verdict, raw, message_id)
                    writer.write(
                        ber.ldap_message(
                            message_id,
                            ber.ldap_result(
                                reply_tag, OPERATIONS_ERROR, diagnostic=DIAG_BIND_REQUIRED
                            ),
                        )
                    )
                elif op_tag == 0x77:
                    fields, verdict, operation = self._extended(op_value, bool(session.tls))
                    self._record(
                        peer, session, "extended_request", fields, verdict, raw, message_id
                    )
                    writer.write(ber.ldap_message(message_id, operation))
                    if fields.get("starttls_offered"):
                        await writer.drain()
                        failure = await self._start_tls(writer, session, "starttls")
                        if failure is not None:
                            self._record(
                                peer,
                                session,
                                "tls_handshake_failed",
                                {"error": failure, "tls_via": "starttls"},
                                ("SCANNER", "LOW"),
                            )
                            break
                        continue
                elif op_tag == 0x50:
                    self._record(
                        peer,
                        session,
                        "abandon_request",
                        {"abandoned_id": ber.read_int(op_value)},
                        ("LDAP_RECON", "LOW"),
                        raw,
                        message_id,
                    )
                elif op_tag == 0x42:
                    break
                else:
                    self._record(
                        peer,
                        session,
                        "unknown_operation",
                        {
                            "op_tag": f"0x{op_tag:02x}",
                            "op_len": len(op_value),
                            "first_bytes_hex": raw[:64].hex(),
                        },
                        ("LDAP_RECON", "LOW"),
                        raw,
                        message_id,
                    )
                    break
                await writer.drain()
        except (ConnectionError, OSError):
            pass  # silent: the peer went away mid-reply
        finally:
            if session.seq == 0 and session.messages == 0:
                self._record(peer, session, "connect_only", {}, ("SCANNER", "LOW"))


if __name__ == "__main__":
    LDAPHoneypot().run()
