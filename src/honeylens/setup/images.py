"""Load decoy images from the shipped OCI layout into the service account's
podman storage, refusing anything that does not match the list of digests.

What this code verifies (root reads the root-owned layout directly, and all of
it for every requested name BEFORE the first pull):

* the digest listed in ``image-digests.txt`` equals the descriptor for
  ``hp-<name>`` in ``<layout>/index.json``;
* the manifest bytes hash to that digest (an image index is resolved to its
  single manifest, every hop hash-verified); each small document is read once
  into a capped buffer and the same buffer is hashed and parsed;
* the config blob and every layer blob in the layout hash to the digests the
  manifest names, and the config's ``rootfs.diff_ids`` count matches the layers;
* after ``podman pull``, the printed image ID equals the config digest, which is
  how podman names an image; a different ID is removed.

What it relies on podman for: binding the stored layers to the config's
``rootfs.diff_ids``. The service account's own podman configuration (storage,
signature policy, additional image stores) is outside what a layout check can
protect.

``podman image inspect --format {{.Digest}}`` is deliberately not used:
measured on Rocky 9.8 / podman 5.8.2 (2026-11-21), it does not return the
layout's manifest digest after a pull from ``oci:``, so comparing it would
reject every image. The same measurement showed the pull names the image
``docker.io/library/hp-<name>:latest``; that name is untagged after tagging.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from honeylens.setup.runner import Runner

_CHUNK = 1 << 20
_DOC_CAP = 4 << 20  # manifests, indexes and configs are small; refuse more
_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_INDEX = "application/vnd.oci.image.index.v1+json"
_REF_NAME = "org.opencontainers.image.ref.name"

SERVICE_USER = "sensor"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class UnknownImage(Exception):
    def __init__(self, name: str) -> None:
        super().__init__(f"image {name!r} is not in the digest list")
        self.name = name


class LayoutDamaged(Exception):
    """The shipped layout is unreadable or structurally wrong (not a digest question)."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason


class DigestMismatch(Exception):
    def __init__(
        self, name: str, expected: str, got: str, rmi_failed: bool = False, what: str = "digest"
    ) -> None:
        note = "; the image could not be removed and is still in storage" if rmi_failed else ""
        super().__init__(f"image {name!r}: {what}: expected {expected}, got {got}{note}")
        self.what = what
        self.rmi_failed = rmi_failed
        self.name = name
        self.expected = expected
        self.got = got


def _parse_digests(path: Path) -> dict[str, str]:
    table: dict[str, str] = {}
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split()
        if len(parts) != 2 or not _DIGEST.fullmatch(parts[1]):
            raise ValueError(f"{path}: line {number}: expected '<name> sha256:<64 hex>'")
        table[parts[0]] = parts[1]
    return table


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _hex(digest: str) -> str:
    return digest.strip().lower().removeprefix("sha256:")


def _blob_path(layout: Path, name: str, digest: str, what: str) -> tuple[Path, str]:
    hexd = _hex(digest)
    if not re.fullmatch(r"[0-9a-f]{64}", hexd):
        raise DigestMismatch(name, "sha256:<64 hex>", digest, what=f"{what} (bad digest)")
    path = layout / "blobs" / "sha256" / hexd
    if not path.is_file():
        raise DigestMismatch(name, f"sha256:{hexd}", "missing", what=f"{what} {hexd[:12]} missing")
    return path, hexd


def _check_blob(layout: Path, name: str, digest: str, what: str) -> None:
    """A large blob (a layer): chunked hashing, never held in memory."""
    path, hexd = _blob_path(layout, name, digest, what)
    got = _sha256_file(path)
    if got != hexd:
        raise DigestMismatch(name, f"sha256:{hexd}", f"sha256:{got}", what=what)


def _read_doc(layout: Path, name: str, digest: str, what: str) -> bytes:
    """A small document: read ONCE into a capped buffer, hashed here; the caller
    parses these same bytes, so what was hashed is what is parsed."""
    path, hexd = _blob_path(layout, name, digest, what)
    with path.open("rb") as fh:
        buf = fh.read(_DOC_CAP + 1)
    if len(buf) > _DOC_CAP:
        raise DigestMismatch(name, f"at most {_DOC_CAP} bytes", "larger", what=f"{what} too large")
    got = hashlib.sha256(buf).hexdigest()
    if got != hexd:
        raise DigestMismatch(name, f"sha256:{hexd}", f"sha256:{got}", what=what)
    return buf


def _parse_doc(buf: bytes, path: Path, name: str, what: str) -> dict[str, Any]:
    try:
        doc = json.loads(buf)
    except ValueError:
        raise LayoutDamaged(path, f"image {name!r}: {what} is not valid JSON") from None
    if not isinstance(doc, dict):
        raise LayoutDamaged(path, f"image {name!r}: {what} is not a JSON object")
    return doc


def _field(doc: dict[str, Any], path: Path, name: str, what: str, *keys: str) -> Any:
    cur: Any = doc
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            raise LayoutDamaged(path, f"image {name!r}: {what} lacks {'.'.join(keys)}")
        cur = cur[key]
    return cur


def _find_descriptor(layout: Path, name: str) -> dict[str, Any]:
    path = layout / "index.json"
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise LayoutDamaged(path, f"cannot be read: {exc.strerror or exc}") from None
    index = _parse_doc(raw, path, name, "index.json")
    entries = _field(index, path, name, "index.json", "manifests")
    if not isinstance(entries, list):
        raise LayoutDamaged(path, "manifests is not a list")
    descs = [
        m
        for m in entries
        if isinstance(m, dict) and (m.get("annotations") or {}).get(_REF_NAME) == f"hp-{name}"
    ]
    if not descs:
        raise UnknownImage(name)
    if len(descs) != 1:
        raise LayoutDamaged(path, f"image {name!r}: the ref appears {len(descs)} times")
    return descs[0]


def _verify_layout(layout: Path, name: str, listed: str) -> str:
    """Verify image ``name`` in the layout; return its config digest (``sha256:<hex>``)."""
    digest = str(_find_descriptor(layout, name).get("digest", ""))
    if digest != listed:
        raise DigestMismatch(name, listed, digest, what="index")
    where = layout / "blobs" / "sha256"
    for _hop in range(4):
        buf = _read_doc(layout, name, digest, "manifest")
        doc = _parse_doc(buf, where / _hex(digest), name, "manifest")
        kind = doc.get("mediaType")
        if kind == _MANIFEST:
            break
        if kind != _INDEX:
            raise LayoutDamaged(
                where / _hex(digest), f"image {name!r}: unsupported media type {kind!r}"
            )
        entries = _field(doc, where / _hex(digest), name, "index", "manifests")
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise LayoutDamaged(
                where / _hex(digest), f"image {name!r}: an index must hold exactly one image"
            )
        digest = str(entries[0].get("digest", ""))
    else:
        raise LayoutDamaged(layout / "index.json", f"image {name!r}: index nesting too deep")
    mpath = where / _hex(digest)
    config = str(_field(doc, mpath, name, "manifest", "config", "digest"))
    layer_descs = _field(doc, mpath, name, "manifest", "layers")
    if not isinstance(layer_descs, list) or not all(
        isinstance(x, dict) and "digest" in x for x in layer_descs
    ):
        raise LayoutDamaged(mpath, f"image {name!r}: manifest layers are malformed")
    layers = [str(x["digest"]) for x in layer_descs]
    cbuf = _read_doc(layout, name, config, "config blob")
    cdoc = _parse_doc(cbuf, where / _hex(config), name, "config")
    diff_ids = _field(cdoc, where / _hex(config), name, "config", "rootfs", "diff_ids")
    if not isinstance(diff_ids, list) or len(diff_ids) != len(layers):
        raise LayoutDamaged(
            where / _hex(config),
            f"image {name!r}: rootfs.diff_ids does not match the manifest's {len(layers)} layers",
        )
    for layer in layers:
        _check_blob(layout, name, layer, f"layer blob {_hex(layer)[:12]}")
    return f"sha256:{_hex(config)}"


def load(
    names: Sequence[str],
    *,
    layout: Path,
    digests: Path,
    version: str,
    run: Runner,
) -> None:
    """Verify, pull and tag each image as ``localhost/honeylens/hp-<name>:<version>``.

    The layout is verified for every name before the first command runs (see the
    module docstring). Then per name: pull, check the image ID against the
    manifest's config digest, tag, drop podman's own ``docker.io/library`` name.
    On an ID mismatch the pulled image is removed (a failed removal is carried on
    the exception, never raised in its place), ``DigestMismatch`` is raised and no
    later name is touched; images tagged for earlier names in the same call stay.
    """
    table = _parse_digests(digests)
    for name in names:
        if name not in table:
            raise UnknownImage(name)
    configs = {name: _verify_layout(layout, name, table[name]) for name in names}
    for name in names:
        pulled = run.run(["podman", "pull", f"oci:{layout}:hp-{name}"], as_user=SERVICE_USER)
        lines = pulled.out.strip().splitlines()
        if not lines:
            raise RuntimeError(f"podman pull printed no image ID for {name!r}")
        ref = lines[-1].strip()
        if _hex(ref) != _hex(configs[name]):
            removed = run.run(["podman", "rmi", ref], as_user=SERVICE_USER, check=False)
            raise DigestMismatch(
                name, configs[name], ref, rmi_failed=removed.rc != 0, what="image id"
            )
        run.run(
            ["podman", "tag", ref, f"localhost/honeylens/hp-{name}:{version}"], as_user=SERVICE_USER
        )
        run.run(
            ["podman", "untag", ref, f"docker.io/library/hp-{name}:latest"],
            as_user=SERVICE_USER,
            check=False,
        )
