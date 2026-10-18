"""Names a decoy invents for itself on first start: one per deployment, never one per fleet.

A certificate subject that is the same string on every sensor lets a single observation find
all the others. Both paths that create a decoy's certificate use this module: ``honeylens-hp``
inside the decoy container (the fleet) and ``honeylens-setup`` (the packaged sensor). It lives
under ``honeypots`` because decoy images ship that package and not ``honeylens.setup``.
"""

from __future__ import annotations

import string
from pathlib import Path
from typing import Any

_LOWER = string.ascii_lowercase
LLM_DECOYS = ("llm", "llm-tls")


def word(rng: Any, lo: int = 5, hi: int = 8) -> str:
    return "".join(rng.choice(_LOWER) for _ in range(rng.randint(lo, hi)))


# Letters for `brand`: consonants that start a syllable cleanly, and the five vowels. No q, w,
# x or y — they are what makes a generated name look generated.
_ONSETS = "bcdfghjklmnprstvz"
_VOWELS = "aeiou"
_CODAS = ("", "", "", "n", "r", "s", "l")


def brand(rng: Any, min_letters: int = 7) -> str:
    """An invented product or company name that can be said aloud: "Velorin", "Kasumet".

    Consonant-vowel syllables until the name has at least ``min_letters`` letters, then
    possibly a closing consonant. The names used to be four to seven letters drawn at random
    from the alphabet ("Xqzjv"), which reads as the output of a generator and, at four or five
    letters, is short enough to occur by chance inside encoded data — a problem for anything
    that later looks for the name in what attackers send.
    """
    out = ""
    while len(out) < min_letters:
        out += rng.choice(_ONSETS) + rng.choice(_VOWELS)
    out += rng.choice(_CODAS)
    return out.capitalize()


def digits(rng: Any, n: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(n))


def common_name(hp_name: str, cert: str, rng: Any) -> str:
    """A plausible host-like subject, random per installation. Never the manifest's shared
    default, never the real hostname, never the project name."""
    stem = Path(cert).stem
    if hp_name == "fortigate":
        return f"FGT{digits(rng, 2)}{rng.choice('EF')}{digits(rng, 10)}"
    if hp_name == "paloalto":
        return digits(rng, 12)  # PAN-OS issues the management certificate to a serial
    if hp_name in LLM_DECOYS:
        return f"assistant.{word(rng)}.internal"
    if hp_name in ("netscaler", "sharepoint"):
        return f"{rng.choice(('gw', 'vpn', 'portal', 'intranet'))}{digits(rng, 2)}.{word(rng)}.{rng.choice(('com', 'net', 'org'))}"
    return f"{'www' if stem == 'nginx' else word(rng, 3, 5)}.{word(rng)}.{rng.choice(('com', 'net', 'io'))}"
