"""Reading one HTTP/1.x request off a stream, for the decoys that speak it by hand.

Moved out of ``hp_express`` when the canary collector needed the same two functions. Headers
are decoded as text; the body is kept as bytes, because a compressed or binary body is not
text and decoding it is the first thing that destroys it.
"""

from __future__ import annotations

import asyncio

from honeylens.honeypots.body_capture import MAX_CAPTURE

#: Ceiling on the header block, so a client cannot make us buffer without limit by never
#: sending the terminator.
MAX_HEADER_BYTES = 64 * 1024


def parse_request(data: bytes) -> dict:
    """Request line, lower-cased header names, the body as bytes."""
    out: dict = {
        "method": None,
        "path": None,
        "version": None,
        "headers": {},
        "body_raw": b"",
        "query_string": None,
    }
    head = data
    if b"\r\n\r\n" in data:
        head, out["body_raw"] = data.split(b"\r\n\r\n", 1)

    lines = head.decode("latin-1", "replace").split("\r\n")
    if lines:
        parts = lines[0].split(" ", 2)
        if len(parts) >= 2:
            out["method"], out["path"] = parts[0], parts[1]
            if "?" in parts[1]:
                out["query_string"] = parts[1].split("?", 1)[1]
        if len(parts) >= 3:
            out["version"] = parts[2]
    for line in lines[1:]:
        if ": " in line:
            k, v = line.split(": ", 1)
            out["headers"][k.lower()] = v
    return out


async def read_request(reader, max_header_bytes: int = MAX_HEADER_BYTES) -> bytes:
    """Read until the header terminator, then the declared Content-Length, bounded.

    A single read() returns whatever one TCP segment carried, and this matters twice over.
    A body larger than the MTU arrives in pieces, so stopping at the first read is how a
    decoy records a 20 KB POST as a 1.4 KB one -- the defect found on the honeypotng family
    in October. Less obviously, the *headers* can also be split: if the first segment ends
    mid-header there is no `\\r\\n\\r\\n` yet, and a decoy that gives up there loses the
    entire body. So the terminator is waited for rather than assumed.
    """
    data = b""
    while b"\r\n\r\n" not in data and len(data) < max_header_bytes:
        chunk = await asyncio.wait_for(reader.read(16384), timeout=30)
        if not chunk:
            break
        data += chunk
    if not data or b"\r\n\r\n" not in data:
        return data
    head, body = data.split(b"\r\n\r\n", 1)
    want = 0
    for line in head.decode("latin-1", "replace").split("\r\n")[1:]:
        if line.lower().startswith("content-length:"):
            try:
                want = int(line.split(":", 1)[1].strip())
            except ValueError:
                want = 0
            break
    want = min(want, MAX_CAPTURE)
    while len(body) < want:
        try:
            chunk = await asyncio.wait_for(reader.read(min(65536, want - len(body))), timeout=10)
        except TimeoutError:
            break  # a stalled sender still leaves us what did arrive
        if not chunk:
            break
        body += chunk
    return head + b"\r\n\r\n" + body
