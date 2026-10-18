"""Pseudonyms for source addresses in a prompt that leaves the sensor.

A prompt sent to a model outside the operator's network must not carry the address of the
source it describes: an address is personal data, and part of what a sensor records is its
operators' own traffic. The model does not need the address itself. It needs to see that two
events came from the same place, so the replacement is a token that is stable for one key.

Three rules, each learned from a way the first version leaked or did damage:

* The address is replaced wherever it appears and however it is spelled, not only as a clean
  token in the field that names it. Clients write their own address into ``X-Forwarded-For``,
  ``Host`` and callback URLs, percent-encoded, dashed into a host name, reversed under
  ``in-addr.arpa``, or straight after a colon.
* What comes back is what was written. Every spelling of one address shares the token's first
  part, so the model sees one source; a spelling other than the plain one carries a suffix, so
  ``restore`` returns the attacker's own literal and never rewrites it into another form.
* The sensor's own name is replaced only when it is a full host name. A sensor called
  ``prod`` must not turn ``GET /prod/.env`` into something the analyst never saw.

Addresses of anyone else stay, because a dropper host or a relay target is what the analysis
is about.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import ipaddress
import logging
import re
import secrets
from collections.abc import Iterable
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

OWN_PLACEHOLDER = "sensor.invalid"

_HEX = "0-9A-Fa-f"
# IPv6 candidates for spellings no literal pattern lists; ``ipaddress`` decides.
_V6_CANDIDATE = re.compile(rf"(?<![{_HEX}:])[{_HEX}:]{{2,39}}(?![{_HEX}:])")
_TOKEN = re.compile(r"SRC-[0-9a-f]{8}(?:-\d+)?")

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _parse(text: str) -> _Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


@functools.lru_cache(maxsize=256)
def _v4_spellings(address: ipaddress.IPv4Address) -> re.Pattern[str]:
    """Every way one IPv4 address is commonly written inside a request.

    Matching is by the address's own digits with a boundary that only refuses a longer
    number: 10.0.0.1 is not found inside 110.0.0.10 or 10.0.0.12, and it IS found after a dot
    or before ``.example``, because a leak that is not a clean token is still a leak.
    """
    octets = str(address).split(".")
    sep = r"(?:\.|%2[Ee]|%252[Ee]|\[\.\]|-|_)"
    spelled = sep.join(f"0*{o}" for o in octets)
    reverse = r"\.".join(reversed(octets)) + r"\.in-addr\.arpa"
    number = int(address)
    mapped = f"{number >> 16:x}:{number & 0xFFFF:x}"
    return re.compile(
        rf"(?<!\d){reverse}"
        rf"|(?<!\d){spelled}(?!\d)"
        rf"|(?<![\d.]){number}(?![\d.])"
        rf"|(?<![0-9A-Za-z])0[xX]0*{number:x}(?![{_HEX}])"
        rf"|(?<![{_HEX}])::ffff:{mapped}(?![{_HEX}])",
        re.IGNORECASE,
    )


@functools.lru_cache(maxsize=256)
def _v6_spellings(address: ipaddress.IPv6Address) -> re.Pattern[str]:
    """The compressed and the full form, with ``:`` or ``%3A`` between the groups. A colon on
    either side does not stop a match (``For:2001:db8::1``, ``2001:db8::1:8080``); another hex
    digit does, so 2001:db8::1 is not found inside 2001:db8::10."""
    forms = []
    for text in {address.compressed, address.exploded}:
        forms.append("(?:%3[Aa]|:)".join(re.escape(part) for part in text.split(":")))
    body = "|".join(sorted(forms, key=len, reverse=True))
    return re.compile(rf"(?<![{_HEX}])(?:{body})(?![{_HEX}])", re.IGNORECASE)


class Scrubber:
    """Replaces chosen addresses with stable tokens and can put back what was written."""

    def __init__(self, key: bytes, own_names: Iterable[str] = ()) -> None:
        self._key = key
        self._own_addresses: set[_Address] = set()
        own_hosts: list[str] = []
        for name in own_names:
            name = name.strip()
            if not name:
                continue
            address = _parse(name)
            if address is not None:
                self._own_addresses.add(address)
            elif "." in name:  # a bare label ("prod") is an ordinary word in a payload
                own_hosts.append(name)
        self._own_hosts = [
            re.compile(rf"(?<![A-Za-z0-9.-]){re.escape(h)}(?![A-Za-z0-9-])", re.IGNORECASE)
            for h in sorted(own_hosts, key=len, reverse=True)
        ]
        self._back: dict[str, str] = {}
        self._variants: dict[tuple[str, str], str] = {}
        self._own_seen: set[str] = set()

    def _token(self, address: _Address, written: str) -> str:
        plain = address.compressed
        digest = hmac.new(self._key, plain.encode(), hashlib.sha256).hexdigest()
        base = f"SRC-{digest[:8]}"
        self._back.setdefault(base, plain)
        if written == plain:
            return base
        key = (base, written)
        if key not in self._variants:
            self._variants[key] = f"{base}-{len(self._variants) + 1}"
            self._back[self._variants[key]] = written
        return self._variants[key]

    def _own(self, written: str) -> str:
        self._own_seen.add(written)
        return OWN_PLACEHOLDER

    def _replace(self, text: str, address: _Address, own: bool) -> str:
        def swap(match: re.Match[str]) -> str:
            return self._own(match.group()) if own else self._token(address, match.group())

        if isinstance(address, ipaddress.IPv4Address):
            return _v4_spellings(address).sub(swap, text)
        return _v6_spellings(address).sub(swap, text)

    def scrub(self, text: str, addresses: Iterable[str]) -> str:
        wanted: set[_Address] = set()
        for item in addresses:
            address = _parse(str(item).strip())
            if address is None:
                continue
            mapped = getattr(address, "ipv4_mapped", None)
            wanted.add(mapped if mapped is not None else address)

        for address in wanted:
            text = self._replace(text, address, own=False)
        for address in self._own_addresses - wanted:
            text = self._replace(text, address, own=True)

        def odd_spelling(match: re.Match[str]) -> str:
            found = _parse(match.group())
            if found is None:
                return match.group()
            if found in wanted:
                return self._token(found, match.group())
            if found in self._own_addresses:
                return self._own(match.group())
            return match.group()

        if any(isinstance(a, ipaddress.IPv6Address) for a in wanted | self._own_addresses):
            text = _V6_CANDIDATE.sub(odd_spelling, text)
        for pattern in self._own_hosts:
            text = pattern.sub(lambda m: self._own(m.group()), text)
        return text

    def restore(self, text: str) -> str:
        """Put back what this instance replaced, as it was written. A token it never issued
        stays. The sensor's placeholder comes back only when it stood for one thing."""
        text = _TOKEN.sub(lambda m: self._back.get(m.group(), m.group()), text)
        if len(self._own_seen) == 1:
            text = text.replace(OWN_PLACEHOLDER, next(iter(self._own_seen)))
        return text


# Named one by one: ``ipaddress.is_private`` also says yes to documentation and benchmark
# ranges, which are not anybody's own network.
_OPERATOR_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def stays_on_operator_network(url: str) -> bool:
    """True only when ``url`` names an ADDRESS on the operator's own network.

    A host name proves nothing about where it leads, so only a loopback or private address
    literal (or ``localhost``) counts; an empty URL means the vendor's default endpoint. An
    operator whose local model is reached by name still gets working analysis, with
    pseudonyms; switching them off is ``AI_SCRUB_CLOUD_PROMPTS=false``.
    """
    if not url:
        return False
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if host == "localhost":
        return True
    address = _parse(host)
    return address is not None and any(address in network for network in _OPERATOR_NETWORKS)


_MIN_KEY_BYTES = 16
_process_key: bytes | None = None


def cloud_scrubber() -> Scrubber | None:
    """A fresh scrubber for one prompt that leaves the network, or ``None`` when the operator
    switched scrubbing off. Every caller that sends a prompt outside goes through this."""
    global _process_key
    from honeylens import config

    if not getattr(config, "AI_SCRUB_CLOUD_PROMPTS", True):
        return None
    if _process_key is None:
        configured = str(getattr(config, "AI_SCRUB_KEY", "") or "").strip()
        key = b""
        if configured:
            try:
                key = bytes.fromhex(configured)
            except ValueError:
                key = b""
            if len(key) < _MIN_KEY_BYTES:
                logger.warning(
                    "AI_SCRUB_KEY is not at least %d bytes of hex; using a key drawn for this process",
                    _MIN_KEY_BYTES,
                )
                key = b""
        _process_key = key or secrets.token_bytes(32)
    return Scrubber(_process_key, own_names=[str(getattr(config, "SENSOR_HOSTNAME", "") or "")])
