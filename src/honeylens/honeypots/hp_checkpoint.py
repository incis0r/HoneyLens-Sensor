"""
honeypots/hp_checkpoint.py — a Check Point management server and gateway
=========================================================================
Measured 2026-11-24, 30 days, after a published intrusion campaign against Check Point
Security Management Servers: the fleet presented no Check Point product, so the product's
scanners were visible only as port touches in the IDS (264, 18264, 18210, 18190, 19009, 4434 on
one sensor: 294 rows) and as portal paths landing on decoys of other products. Nothing answered,
so nothing after the first packet was ever recorded. This decoy answers.

One process, five TCP ports, one persona (a gateway host name and the management server that
issued its certificate):

    4434   HTTPS  the SSL Network Extender portal (stock vendor layout), the management API
    19009  HTTPS  the CPM service a SmartConsole talks to (everything is recorded)
    18264  HTTP   the Internal CA's certificate revocation list
    18190  raw    CPMI, the legacy management protocol (first bytes are recorded)
    264    raw    the topology service, which tells anyone who asks the gateway's name

4434 is the port the Gaia Portal moves to when 443 is taken, and it is probed in its own right;
a sensor with a free 443 forwards 443 to it.

What it does and does not do:

* **Every login is refused** and what was typed is kept: the Gaia form, the SSL VPN form and
  `/web_api/login`. Only those rows carry a verdict of the decoy's own (`CREDENTIAL`).
* **Every other HTTP request carries no verdict.** A decoy verdict switches the central
  classifier off for that row, and the rules that name Check Point requests
  (`classification/rules/appliance.py`) label the same request on every decoy of the fleet.
* **The management API never opens a session**, so a command such as `run-script` gets the
  API's own "wrong session id" answer and its body — the script — is stored.
* **The file read of CVE-2024-24919 gets a 404.** Nothing is read from disk for a client.
* **The raw ports say as little as the product does.** 264 answers the two-step name query;
  18190 reads and stays silent.

The identity (the Internal CA's name with its random suffix, the CA and the portal certificate
it issued) is created on first start in the identity volume. A suffix or certificate shared by
every sensor would be a fingerprint.

The portal's login document and every response header come from a production gateway
(`checkpoint_pages.py`). Not verified against a real appliance: the three small scripts the page
loads, the portal's root document, the 404 body, the answer of the CPM service to an unknown
request, and the framing of the topology reply.

Run standalone (one plain HTTP port, the portal):  HP_CHECKPOINT_PORT=8434 python -m honeylens.honeypots.hp_checkpoint
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import hashlib
import json
import logging
import os
import posixpath
import secrets
import ssl
import struct
import tempfile
import time
import urllib.parse
import zlib
from datetime import UTC, datetime, timedelta
from email.utils import formatdate
from pathlib import Path
from typing import Any

from honeylens.honeypots import checkpoint_pages as pages
from honeylens.honeypots._base import BaseHoneypot, log_event
from honeylens.honeypots.body_capture import capture as capture_body
from honeylens.honeypots.hp_express import ExpressHoneypot
from honeylens.honeypots.hp_ldap import TLS_HANDSHAKE_TIMEOUT, build_tls_context
from honeylens.honeypots.ics.foreign import guess_foreign, preview

PORTAL, CPM, ICA, CPMI, TOPOLOGY = 4434, 19009, 18264, 18190, 264
TLS_PORTS = frozenset({PORTAL, CPM})
SURFACES = {PORTAL: "portal", CPM: "cpm", ICA: "ica", CPMI: "cpmi", TOPOLOGY: "topology"}
MAX_PASSWORD_CAPTURE = 1024

TOPOLOGY_HELLO = b"\x51\x00\x00\x00\x00\x00\x00\x21"
TOPOLOGY_ACK = b"Y\x00\x00\x00"
TOPOLOGY_QUERY = b"securemote"

_LISTENER_PORT: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "checkpoint_port", default=None
)


def _png(width: int, height: int, pixel) -> bytes:
    """An RGBA PNG built here, so it is valid by construction. ``pixel(x, y)`` gives (r, g, b, a).
    The first placeholder was typed in as hex and had a bad checksum: browsers drew a broken image."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    rows = b"".join(
        b"\x00" + b"".join(bytes(pixel(x, y)) for x in range(width)) for y in range(height)
    )
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(rows, 9))
        + chunk(b"IEND", b"")
    )


def _banner_pixel(_x: int, y: int) -> tuple[int, int, int, int]:
    # A dark blue strip that fades out: the page's title is white and sits on this image.
    top, bottom, height = (26, 54, 104), (72, 108, 170), 66
    if y >= height:
        return (241, 245, 255, 255)
    r, g, b = (top[i] + (bottom[i] - top[i]) * y // (height - 1) for i in range(3))
    return (r, g, b, 255)


BLANK_GIF = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b"
)
BLANK_PNG = _png(1, 1, lambda _x, _y: (0, 0, 0, 0))
# Stand-ins with the right dimensions, so the layout holds. The real artwork is the vendor's and
# is not in this repository; a deployment may supply it (see ``_asset``).
IMAGES = {
    "small_logo.png": (_png(30, 56, lambda _x, _y: (0, 0, 0, 0)), "image/png"),
    "small_banner_bg.png": (_png(4, 80, _banner_pixel), "image/png"),
    # The portal's root page: the banner strip and the wide logo that sits on it.
    "banner_background.png": (
        _png(1, 97, lambda _x, y: _banner_pixel(_x, y * 66 // 97)),
        "image/png",
    ),
    "cp_logo.png": (_png(197, 97, lambda _x, _y: (0, 0, 0, 0)), "image/png"),
    "bkg.gif": (BLANK_GIF, "image/gif"),
    "spacer.gif": (BLANK_GIF, "image/gif"),
}
STATIC = {
    "/cookies.js": (pages.COOKIES_JS, "application/x-javascript"),
    "/language/chkp/english/messages.js": (pages.MESSAGES_JS, "application/x-javascript"),
    "/theme/js/code.js": (pages.CODE_JS, "application/x-javascript"),
}
# Where a login form may be posted, and the names its two fields have there. `/post` is the
# SSL Network Extender's own; the others are the paths scanners of this product ask for.
LOGIN_FORMS = {
    "/post": ("username", "password"),
    "/sslvpn/Login/Login": ("userName", "password"),
    "/Login/Login": ("userName", "password"),
    "/cgi-bin/home.tcl": ("userName", "userPass"),
}
LOGIN_PAGES = frozenset(
    {"/extender.html", "/sslvpn/Login/Login", "/Login/Login", "/cgi-bin/login.tcl"}
)
NOT_FOUND = (
    "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n"
)


# ---- CVE-2024-24919: the file read behind POST /clients/MyCRL --------------------------------
#
# The vulnerable gateway takes the request body as a path under its client-download directory,
# checks only that it contains the name of something it is allowed to serve (`CSHELL/` is the
# one every public checker uses) and returns the file the traversal ends at. Measured
# 2026-12-03: six such requests in two passes, two and a half days apart, all asking for the
# password file, and the decoy answered 404 to each -- to a checker, a gateway that is patched
# or not a gateway.
#
# The decoy now returns the two files that request is after. Nothing in them is real: the
# account list is the appliance's stock one, and each hash is random-looking text derived from
# the deployment's CA name -- it has the shape of a SHA-512 crypt and is the hash of no
# password, so there is nothing to crack and nothing to leak. What it buys is the next step: a
# login as one of these accounts, here or on another decoy, is the same actor coming back.

_MYCRL_PATH = "/clients/MyCRL"
_MYCRL_ALLOWED = "CSHELL/"
_CRYPT64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

_GAIA_PASSWD = """root:x:0:0:root:/root:/bin/bash
bin:x:1:1:bin:/bin:/sbin/nologin
daemon:x:2:2:daemon:/sbin:/sbin/nologin
adm:x:3:4:adm:/var/adm:/sbin/nologin
shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown
halt:x:7:0:halt:/sbin:/sbin/halt
nobody:x:99:99:Nobody:/:/sbin/nologin
ntp:x:38:38::/etc/ntp:/sbin/nologin
rpm:x:37:37::/var/lib/rpm:/sbin/nologin
sshd:x:74:74:Privilege-separated SSH:/var/empty/sshd:/sbin/nologin
admin:x:0:0:Admin:/home/admin:/etc/cli.sh
monitor:x:102:100:Monitor:/home/monitor:/etc/cli.sh
cp_postgres:x:1000:1000::/home/cp_postgres:/sbin/nologin
"""
_GAIA_LOGIN_ACCOUNTS = ("root", "admin", "monitor")


def _fake_crypt(seed: str, account: str) -> str:
    """Text with the shape of a `$6$` crypt, derived from the deployment and the account, so a
    gateway gives the same file every time it is asked. It is not the hash of anything."""
    material = hashlib.sha512(f"{seed}/{account}".encode()).digest()
    material += hashlib.sha512(material).digest()
    text = "".join(_CRYPT64[b & 0x3F] for b in material)
    return f"$6${text[:16]}${text[16:102]}"


def gaia_file(seed: str, target: str) -> bytes | None:
    """The contents the decoy has for an absolute path, or None for a file it does not have."""
    if target == "/etc/passwd":
        return _GAIA_PASSWD.encode()
    if target == "/etc/shadow":
        changed = 19600 + int(hashlib.sha256(seed.encode()).hexdigest()[:4], 16) % 300
        lines = []
        for row in _GAIA_PASSWD.splitlines():
            account = row.split(":", 1)[0]
            if account in _GAIA_LOGIN_ACCOUNTS:
                lines.append(f"{account}:{_fake_crypt(seed, account)}:{changed}:0:99999:8:::")
            else:
                lines.append(f"{account}:*:{changed - 400}:0:99999:7:::")
        return ("\n".join(lines) + "\n").encode()
    return None


def mycrl_target(body: bytes) -> str | None:
    """The absolute path a MyCRL body resolves to, or None when the gateway would refuse it:
    no allowed name in it, or a path that never leaves the download directory."""
    text = body.decode("latin-1").split("\x00", 1)[0].strip()
    if _MYCRL_ALLOWED not in text or ".." not in text:
        return None
    # The download directory is five levels deep on the appliance; the checkers send seven
    # `../`, which is two to spare. Resolving from that depth keeps "not enough dots" a miss.
    resolved = posixpath.normpath("/opt/CPsuite/fw1/conf/extender/" + text)
    return None if resolved.startswith("/opt/CPsuite/fw1/conf/extender") else resolved


class Identity:
    """The Internal CA's name, the CA and the portal certificate it issued, and a current CRL."""

    def __init__(self, directory: Path, hostname: str, management: str) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        directory.mkdir(parents=True, exist_ok=True)
        meta_path = directory / "checkpoint.json"
        self.cert_path, self.key_path = (
            directory / "checkpoint-portal.crt",
            directory / "checkpoint-portal.key",
        )
        ca_cert_path, ca_key_path = (
            directory / "checkpoint-ica.crt",
            directory / "checkpoint-ica.key",
        )
        if not all(
            p.exists()
            for p in (meta_path, self.cert_path, self.key_path, ca_cert_path, ca_key_path)
        ):
            suffix = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz23456789") for _ in range(6))
            ica_name = f"{management}..{suffix}"
            now = datetime.now(UTC)
            ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, ica_name)])
            ca_cert = (
                x509.CertificateBuilder()
                .subject_name(issuer).issuer_name(issuer).public_key(ca_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=400)).not_valid_after(now + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(ca_key, hashes.SHA256())
            )  # fmt: skip
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, ica_name),
                    x509.NameAttribute(NameOID.COMMON_NAME, f"{hostname} VPN Certificate"),
                ]
            )
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=200)).not_valid_after(now + timedelta(days=1625))
                .sign(ca_key, hashes.SHA256())
            )  # fmt: skip
            pem = serialization.Encoding.PEM
            for path, private in ((ca_key_path, ca_key), (self.key_path, key)):
                path.write_bytes(
                    private.private_bytes(
                        pem,
                        serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption(),
                    )
                )
                path.chmod(0o600)
            ca_cert_path.write_bytes(ca_cert.public_bytes(pem))
            self.cert_path.write_bytes(cert.public_bytes(pem))
            meta_path.write_text(json.dumps({"ica_name": ica_name, "hostname": hostname}))
        self.ica_name: str = json.loads(meta_path.read_text())["ica_name"]
        signing_key: Any = serialization.load_pem_private_key(
            ca_key_path.read_bytes(), password=None
        )
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        now = datetime.now(UTC)
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(ca_cert.subject).last_update(now - timedelta(hours=3)).next_update(now + timedelta(days=7))
            .sign(signing_key, hashes.SHA256())
        )  # fmt: skip
        self.crl: bytes = crl.public_bytes(serialization.Encoding.DER)


class _Session:
    def __init__(self, port: int) -> None:
        self.session_id = os.urandom(6).hex()
        self.port = port
        self.seq = 0
        self.tls: dict[str, Any] = {}


class CheckPointHoneypot(BaseHoneypot):
    PROTOCOL = "checkpoint"
    DEFAULT_PORT = PORTAL
    TTL_PROFILE = "linux"
    CONNECTION_TIMEOUT = 60
    MAX_HEADER_BYTES = 64 * 1024  # read by ExpressHoneypot._read_request

    def __init__(self, identity_dir: str | None = None):
        super().__init__()
        self.hostname = self.profile.get("hostname", "gw-fw01")
        self.management = self.profile.get("management", "mgmt-sms01")
        self.version = self.profile.get("version", "R81.20")
        self._identity_dir = identity_dir or os.environ.get("HP_CHECKPOINT_IDENTITY_DIR")
        self._identity: Identity | None = None
        self.tls_context: ssl.SSLContext | None = None

    # ---- identity and listeners -------------------------------------------------------------

    @property
    def identity(self) -> Identity:
        if self._identity is None:
            directory = self._identity_dir or tempfile.mkdtemp(prefix="hp-checkpoint-")
            self._identity = Identity(Path(directory), self.hostname, self.management)
        return self._identity

    def listen_ports(self) -> list[tuple[int, int]]:
        """``[(port to bind, protocol port)]`` from the manifest; a custom ``HP_CHECKPOINT_PORT``
        means one plain portal listener (a developer's run)."""
        from honeylens.honeypots.manifest import get

        ports = get(self.PROTOCOL).port_map
        configured = os.environ.get("HP_CHECKPOINT_PORT")
        if configured and int(configured) not in {bound for bound, _ in ports}:
            return [(int(configured), 0)]
        return ports

    async def _handler_on(self, protocol_port: int, reader, writer) -> None:
        _LISTENER_PORT.set(protocol_port)
        await self._handler(reader, writer)

    async def serve(self, host: str, ports: list[tuple[int, int]]) -> list[asyncio.Server]:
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

    def load_tls(self) -> None:
        try:
            self.tls_context = build_tls_context(
                str(self.identity.cert_path), str(self.identity.key_path)
            )
        except Exception as exc:  # no certificate must not stop the plain ports
            self.logger.warning("TLS not available: %s", exc)

    def run(self):
        logging.basicConfig(
            level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        )
        self.load_tls()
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

    # ---- recording --------------------------------------------------------------------------

    def _record(
        self, peer, session: _Session, phase: str, fields: dict[str, Any],
        verdict: tuple[str, str] | None = None, raw: bytes | None = None, proto: str | None = None,
    ) -> None:  # fmt: skip
        session.seq += 1
        event = {
            "phase": phase,
            "surface": SURFACES.get(session.port, "portal"),
            "session_id": session.session_id,
            "dst_port": session.port,
            **session.tls,
            **{k: v for k, v in fields.items() if v is not None},
        }
        if verdict:
            event["rule"] = f"checkpoint_{phase}"
        log_event(
            self.PROTOCOL, peer, event,
            attack_type=verdict[0] if verdict else None, severity=verdict[1] if verdict else None,
            proto=proto, raw=raw,
        )  # fmt: skip

    # ---- HTTP -------------------------------------------------------------------------------

    def _reply(
        self,
        status: str,
        body: bytes,
        content_type: str = "text/html",
        extra: str = "",
        tls: bool = True,
    ) -> bytes:
        """A response with the header set, order and protocol version a gateway's portal sends
        (captured 2026-11-24): HTTP/1.0, the SVN foundation server name, the IE7 compatibility
        header, and HSTS on the TLS ports."""
        hsts = "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n" if tls else ""
        return (
            f"HTTP/1.0 {status}\r\nDate: {formatdate(time.time(), usegmt=True)}\r\n"
            f"Server: Check Point SVN foundation\r\nContent-Type: {content_type}\r\n"
            f"X-UA-Compatible: IE=EmulateIE7\r\nConnection: close\r\nX-Frame-Options: SAMEORIGIN\r\n"
            f"{hsts}{extra}Content-Length: {len(body)}\r\n\r\n"
        ).encode() + body

    def _asset(self, name: str) -> tuple[bytes, str]:
        """An image of the portal: the deployment's own file when there is one, else the stand-in.
        ``name`` is always a key of ``IMAGES``, never a path from the request, and the file is
        looked for in ``<identity directory>/assets`` only."""
        fallback, content_type = IMAGES[name]
        if self._identity_dir:
            supplied = Path(self._identity_dir) / "assets" / name
            try:
                if supplied.is_file() and supplied.stat().st_size <= 1_000_000:
                    return supplied.read_bytes(), content_type
            except OSError:
                pass
        return fallback, content_type

    def _login_page(self, action: str = "/post") -> bytes:
        page = (
            pages.LOGIN_PAGE
            if action == "/post"
            else pages.LOGIN_PAGE.replace('action="/post"', f'action="{action}"')
        )
        return self._reply("200 OK", page.encode())

    @staticmethod
    def _form(body: bytes) -> dict[str, str]:
        try:
            return {
                k: v[0]
                for k, v in urllib.parse.parse_qs(
                    body.decode("utf-8", "replace"), keep_blank_values=True
                ).items()
            }
        except ValueError:
            return {}

    @staticmethod
    def _credentials(username: Any, password: Any) -> dict[str, Any]:
        password = "" if password is None else str(password)
        return {
            "username": None if username is None else str(username)[:256],
            "password": password[:MAX_PASSWORD_CAPTURE],
            "password_len": len(password),
        }

    def _route(
        self, port: int, method: str, path: str, body: bytes
    ) -> tuple[bytes, dict[str, Any], bool]:
        """(reply, extra event fields, whether the request carried credentials)."""
        tls = port != ICA
        not_found = self._reply("404 Not Found", NOT_FOUND.encode(), tls=tls)
        if port == ICA:
            if path.startswith("/ICA_CRL") and path.endswith(".crl"):
                reply = self._reply("200 OK", self.identity.crl, "application/pkix-crl", tls=False)
                return reply, {"ica_crl_served": True}, False
            return not_found, {}, False
        if port == CPM:
            service = (
                path.split("/")[2] if path.startswith("/cpmws/") and path.count("/") >= 2 else None
            )
            return not_found, {"cpm_service": service}, False
        if path.startswith("/web_api/"):
            command = path.rstrip("/").rsplit("/", 1)[-1]
            fields: dict[str, Any] = {"api_command": command}
            try:
                payload = json.loads(body or b"{}")
            except ValueError:
                payload = {}
            payload = payload if isinstance(payload, dict) else {}
            if command == "login":
                fields |= self._credentials(
                    payload.get("user"), payload.get("password") or payload.get("api-key")
                )
                fields["api_key_login"] = "api-key" in payload or None
                answer = {"code": "err_login_failed", "message": "Authentication to server failed."}
                return (
                    self._reply(
                        "400 Bad Request", json.dumps(answer, indent=2).encode(), "application/json"
                    ),
                    fields,
                    True,
                )
            answer = {
                "code": "generic_err_wrong_session_id",
                "message": "Wrong session id []. Session may be expired. Please check session id and resend the request.",
            }
            return (
                self._reply(
                    "401 Unauthorized", json.dumps(answer, indent=2).encode(), "application/json"
                ),
                fields,
                False,
            )
        if method == "POST" and path == _MYCRL_PATH:
            target = mycrl_target(body)
            contents = gaia_file(self.identity.ica_name, target) if target else None
            fields = {"exploit": "CVE-2024-24919", "file_requested": target}
            if contents is None:
                return not_found, {**fields, "file_served": False}, False
            return (
                self._reply("200 OK", contents, "text/plain"),
                {**fields, "file_served": True},
                False,
            )
        if method == "POST" and path in LOGIN_FORMS:
            user_field, password_field = LOGIN_FORMS[path]
            form = self._form(body)
            # The page appends the SecurID code to the password before it posts; a client that
            # posts the form itself may send the two apart.
            fields = {
                "page": "snx_login" if path == "/post" else "portal_login",
                **self._credentials(form.get(user_field), form.get(password_field)),
                "securid_len": len(form.get("iSecureId", "")) or None,
                "realm": form.get("selectedRealm"),
            }
            if not (fields["username"] or fields["password"]):
                # The portal posts an empty form once on load; that is not a login.
                return self._login_page(path), {"page": fields["page"], "empty_form": True}, False
            return self._login_page(path), fields, True
        if path == "/":
            return self._reply("200 OK", pages.ROOT_PAGE.encode()), {"page": "snx_portal"}, False
        if path in LOGIN_PAGES:
            action = (
                "/post"
                if path == "/extender.html"
                else "/cgi-bin/home.tcl"
                if path == "/cgi-bin/login.tcl"
                else path
            )
            return (
                self._login_page(action),
                {"page": "snx_login" if action == "/post" else "portal_login"},
                False,
            )
        if path in STATIC:
            text, content_type = STATIC[path]
            return self._reply("200 OK", text.encode(), content_type), {"page": "static"}, False
        name = path.rsplit("/", 1)[-1]
        if name in IMAGES and path in (f"/{name}", f"/theme/images/{name}"):
            data, content_type = self._asset(name)
            return self._reply("200 OK", data, content_type), {"page": "static"}, False
        return not_found, {}, False

    async def _http(self, session: _Session, reader, writer, peer) -> None:
        data = await ExpressHoneypot._read_request(self, reader)  # type: ignore[arg-type]
        if not data:
            self._record(peer, session, "connect_only", {}, ("SCANNER", "LOW"))
            return
        request = ExpressHoneypot._parse_request(data)
        if not request["method"] or not (request["path"] or "").startswith("/"):
            self._record(
                peer, session, "foreign_protocol",
                {"foreign_guess": guess_foreign(data), "bytes_seen": len(data), "first_bytes_hex": data[:64].hex(), "preview": preview(data)},
                ("SCANNER", "LOW"), raw=data,
            )  # fmt: skip
            return
        headers, body = request["headers"], request["body_raw"]
        path = request["path"].split("?", 1)[0]
        reply, extra, has_credentials = self._route(
            session.port, request["method"].upper(), path, body
        )
        event = {
            "method": request["method"],
            "path": request["path"],
            "query_string": request["query_string"],
            "http_version": request["version"],
            "user_agent": headers.get("user-agent"),
            "host": headers.get("host"),
            "content_type": headers.get("content-type"),
            "headers": headers,
            "status": int(reply[9:12]),
            **capture_body(body, request["path"], headers.get("content-type", ""), headers=headers),
            **extra,
        }
        self._record(
            peer, session, "request", event,
            ("CREDENTIAL", "MEDIUM") if has_credentials else None, raw=data if body else None, proto="HTTP",
        )  # fmt: skip
        self.logger.info(
            "[CHECKPOINT] %s %s %s -> %s", peer[0], request["method"], path[:80], event["status"]
        )
        writer.write(reply)
        await writer.drain()

    # ---- the raw ports ----------------------------------------------------------------------

    @staticmethod
    async def _read_some(reader, limit: int, wait: float) -> bytes:
        try:
            return await asyncio.wait_for(reader.read(limit), timeout=wait)
        except (TimeoutError, ConnectionError, OSError):
            return b""

    async def _topology(self, session: _Session, reader, writer, peer) -> None:
        first = await self._read_some(reader, 64, 10)
        if not first.startswith(TOPOLOGY_HELLO):
            await self._raw(session, peer, first)
            return
        writer.write(TOPOLOGY_ACK)
        await writer.drain()
        second = first[len(TOPOLOGY_HELLO) :] or await self._read_some(reader, 256, 10)
        answered = TOPOLOGY_QUERY in second
        if answered:
            name = f"CN={self.hostname},O={self.identity.ica_name}".encode() + b"\x00"
            writer.write(len(name).to_bytes(4, "big") + name)
            await writer.drain()
        self._record(
            peer, session, "topology_request",
            {"stage": 2 if answered else 1, "name_disclosed": answered, "bytes_seen": len(first) + len(second), "first_bytes_hex": (first + second)[:64].hex()},
            ("VPN_RECON", "LOW"), raw=first + second,
        )  # fmt: skip

    async def _raw(self, session: _Session, peer, data: bytes) -> None:
        if not data:
            self._record(peer, session, "connect_only", {}, ("SCANNER", "LOW"))
            return
        guess = guess_foreign(data)
        phase = "cpmi_connect" if session.port == CPMI and guess == "binary" else "foreign_protocol"
        self._record(
            peer, session, phase,
            {"foreign_guess": guess, "bytes_seen": len(data), "first_bytes_hex": data[:64].hex(), "preview": preview(data)},
            ("VPN_RECON", "LOW") if phase == "cpmi_connect" else ("SCANNER", "LOW"), raw=data,
        )  # fmt: skip

    # ---- connection handler -----------------------------------------------------------------

    async def handle(self, protocol_port: int, reader, writer, peer, tls: bool = False) -> None:
        session = _Session(protocol_port)
        try:
            if tls:
                try:
                    await writer.start_tls(
                        self.tls_context, ssl_handshake_timeout=TLS_HANDSHAKE_TIMEOUT
                    )
                except (ssl.SSLError, OSError, TimeoutError, asyncio.IncompleteReadError) as exc:
                    reason = str(getattr(exc, "reason", None) or exc or type(exc).__name__)[:200]
                    self._record(
                        peer, session, "tls_handshake_failed", {"error": reason}, ("SCANNER", "LOW")
                    )
                    return
                tls_object = writer.get_extra_info("ssl_object")
                cipher = tls_object.cipher() if tls_object else None
                details = {
                    "tls": True,
                    "tls_version": tls_object.version() if tls_object else None,
                    "tls_cipher": cipher[0] if cipher else None,
                    "tls_sni": getattr(tls_object, "honeylens_sni", None),
                }
                session.tls = {k: v for k, v in details.items() if v is not None}
            if protocol_port == TOPOLOGY:
                await self._topology(session, reader, writer, peer)
            elif protocol_port == CPMI:
                await self._raw(session, peer, await self._read_some(reader, 4096, 5))
            else:
                await self._http(session, reader, writer, peer)
        except (ConnectionError, OSError):
            pass  # silent: the peer went away mid-reply

    async def handle_connection(self, reader, writer, peer):
        port = _LISTENER_PORT.get()
        # Called directly (a test, a developer's single-port run): the portal, in clear.
        await self.handle(port or PORTAL, reader, writer, peer, tls=port in TLS_PORTS)


if __name__ == "__main__":
    CheckPointHoneypot().run()
