"""Loading decoy images: the layout is verified before any pull, then the pulled image ID."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from honeylens.setup import images, runner
from tests.setup_apply_fakes import build_layout

LAYOUT_NAMES = ["ssh", "http", "telnet"]


def _hex(digest: str) -> str:
    return digest.removeprefix("sha256:")


def _setup(tmp_path: Path, *, wrap_index: bool = False) -> tuple[Path, Path, dict[str, dict]]:
    layout = tmp_path / "images"
    built = build_layout(layout, LAYOUT_NAMES, wrap_index=wrap_index)
    d = tmp_path / "image-digests.txt"
    d.write_text("# list\n\n" + "".join(f"{n} {b['manifest']}\n" for n, b in built.items()))
    return layout, d, built


def _rec(built: dict[str, dict], *, ids: dict[str, str] | None = None) -> runner.Recording:
    """Script podman: pull prints a warning line then the image ID (the config hex)."""

    def answer(argv, as_user, input):  # type: ignore[no-untyped-def]
        if argv[:2] == ["podman", "pull"]:
            name = argv[2].rsplit(":hp-", 1)[1]
            got = (ids or {}).get(name, _hex(built[name]["config"]))
            return runner.Result(0, f"warn\n{got}\n", "")
        return runner.Result(0, "", "")

    return runner.Recording(answer)


def _load(tmp_path: Path, names: list[str], rec: runner.Recording, layout: Path, d: Path) -> None:
    images.load(names, layout=layout, digests=d, version="1.2.3", run=rec)


def test_a_correct_layout_is_pulled_tagged_and_never_inspected(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    rec = _rec(built)
    _load(tmp_path, ["ssh", "http"], rec, layout, d)
    assert {c.as_user for c in rec.calls} == {"sensor"}
    argvs = [c.argv for c in rec.calls]
    assert argvs[0] == ["podman", "pull", f"oci:{layout}:hp-ssh"]
    cid = _hex(built["ssh"]["config"])
    assert ["podman", "tag", cid, "localhost/honeylens/hp-ssh:1.2.3"] in argvs
    assert ["podman", "untag", cid, "docker.io/library/hp-ssh:latest"] in argvs
    assert not any(a[:3] == ["podman", "image", "inspect"] for a in argvs)
    assert not any(a[:2] == ["podman", "rmi"] for a in argvs)


def test_untag_is_issued_unchecked(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)

    def answer(argv, as_user, input):  # type: ignore[no-untyped-def]
        if argv[:2] == ["podman", "pull"]:
            return runner.Result(0, _hex(built["ssh"]["config"]) + "\n", "")
        if argv[:2] == ["podman", "untag"]:
            return runner.Result(125, "", "no such tag")
        return None

    rec = runner.Recording(answer)
    _load(tmp_path, ["ssh"], rec, layout, d)  # must not raise
    assert rec.calls[-1].argv[:2] == ["podman", "untag"]


def test_an_index_wrapped_manifest_resolves(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path, wrap_index=True)
    rec = _rec(built)
    _load(tmp_path, ["ssh"], rec, layout, d)
    assert ["podman", "tag", _hex(built["ssh"]["config"]), "localhost/honeylens/hp-ssh:1.2.3"] in [
        c.argv for c in rec.calls
    ]


def test_a_listed_digest_that_differs_from_the_index_is_a_mismatch_before_any_pull(
    tmp_path: Path,
) -> None:
    layout, d, built = _setup(tmp_path)
    d.write_text(f"ssh sha256:{'f' * 64}\n")
    rec = _rec(built)
    with pytest.raises(images.DigestMismatch) as exc:
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert exc.value.name == "ssh"
    assert exc.value.expected == f"sha256:{'f' * 64}"
    assert exc.value.got == built["ssh"]["manifest"]
    assert exc.value.what == "index"
    assert rec.calls == []


def _tamper(layout: Path, digest: str) -> None:
    p = layout / "blobs" / "sha256" / _hex(digest)
    p.write_bytes(p.read_bytes() + b"x")


@pytest.mark.parametrize(
    ("which", "what"),
    [("manifest", "manifest"), ("config", "config blob"), ("layer", "layer blob")],
)
def test_a_tampered_blob_is_a_mismatch_before_any_pull(
    tmp_path: Path, which: str, what: str
) -> None:
    layout, d, built = _setup(tmp_path)
    target = built["ssh"]["layers"][1] if which == "layer" else built["ssh"][which]
    _tamper(layout, target)
    rec = _rec(built)
    with pytest.raises(images.DigestMismatch) as exc:
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert exc.value.name == "ssh"
    assert exc.value.what.startswith(what)
    if which == "layer":
        assert _hex(target)[:12] in exc.value.what
    assert rec.calls == []


def test_a_missing_blob_is_a_mismatch_naming_the_blob(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    (layout / "blobs" / "sha256" / _hex(built["ssh"]["layers"][0])).unlink()
    rec = _rec(built)
    with pytest.raises(images.DigestMismatch) as exc:
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert "missing" in exc.value.what and _hex(built["ssh"]["layers"][0])[:12] in exc.value.what
    assert rec.calls == []


def test_a_non_manifest_blob_is_refused(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    idx = json.loads((layout / "index.json").read_text())
    # point the descriptor at a layer blob: it hashes right but is not a manifest
    layer = built["ssh"]["layers"][0]
    idx["manifests"][0]["digest"] = layer
    (layout / "index.json").write_text(json.dumps(idx))
    d.write_text(f"ssh {layer}\n")
    rec = _rec(built)
    with pytest.raises(images.LayoutDamaged, match="ssh"):
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert rec.calls == []


def test_a_pulled_id_that_is_not_the_config_digest_removes_the_image_and_stops(
    tmp_path: Path,
) -> None:
    layout, d, built = _setup(tmp_path)
    rec = _rec(built, ids={"http": "f" * 64})
    with pytest.raises(images.DigestMismatch) as exc:
        _load(tmp_path, ["ssh", "http", "telnet"], rec, layout, d)
    assert (exc.value.name, exc.value.what) == ("http", "image id")
    assert exc.value.expected == built["http"]["config"]
    argvs = [c.argv for c in rec.calls]
    assert argvs[-1] == ["podman", "rmi", "f" * 64]
    assert not any(a[:2] == ["podman", "tag"] and a[2] == "f" * 64 for a in argvs)
    assert [
        "podman",
        "tag",
        _hex(built["ssh"]["config"]),
        "localhost/honeylens/hp-ssh:1.2.3",
    ] in argvs
    assert not any("telnet" in " ".join(a) for a in argvs)


def test_the_id_may_carry_the_sha256_prefix_and_any_case(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    rec = _rec(built, ids={"ssh": built["ssh"]["config"].upper().replace("SHA256", "sha256")})
    _load(tmp_path, ["ssh"], rec, layout, d)
    assert any(c.argv[:2] == ["podman", "tag"] for c in rec.calls)


def test_a_ref_missing_from_the_index_is_unknown_before_any_pull(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    d.write_text(d.read_text() + f"ftp sha256:{'c' * 64}\n")
    rec = _rec(built)
    with pytest.raises(images.UnknownImage) as exc:
        _load(tmp_path, ["ssh", "ftp"], rec, layout, d)
    assert exc.value.name == "ftp"
    assert rec.calls == []


def test_a_name_missing_from_the_list_raises_before_any_command(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    rec = _rec(built)
    with pytest.raises(images.UnknownImage) as exc:
        _load(tmp_path, ["ssh", "ftp"], rec, layout, d)
    assert exc.value.name == "ftp"
    assert rec.calls == []


def test_when_the_second_name_is_bad_nothing_is_pulled_at_all(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    _tamper(layout, built["http"]["config"])
    rec = _rec(built)
    with pytest.raises(images.DigestMismatch) as exc:
        _load(tmp_path, ["ssh", "http"], rec, layout, d)
    assert exc.value.name == "http"
    assert rec.calls == []


@pytest.mark.parametrize("text", ["ssh\n", f"ssh sha256:{'a' * 64} extra\n", "ssh sha256:xyz\n"])
def test_a_malformed_line_names_its_line_number(tmp_path: Path, text: str) -> None:
    layout, d, built = _setup(tmp_path)
    d.write_text(f"# comment\n\n{text}")
    with pytest.raises(ValueError, match="line 3"):
        _load(tmp_path, ["ssh"], _rec(built), layout, d)


@pytest.mark.parametrize("damage", ["missing", "truncated", "not-an-object", "no-manifests"])
def test_a_damaged_index_json_is_layout_damaged_not_unknown(tmp_path: Path, damage: str) -> None:
    layout, d, built = _setup(tmp_path)
    p = layout / "index.json"
    if damage == "missing":
        p.unlink()
    elif damage == "truncated":
        p.write_text(p.read_text()[:30])
    elif damage == "not-an-object":
        p.write_text("[1, 2]")
    else:
        p.write_text("{}")
    rec = _rec(built)
    with pytest.raises(images.LayoutDamaged) as exc:
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert exc.value.path == p
    assert rec.calls == []


def _rewrite_manifest(layout: Path, built: dict[str, dict], doc: dict) -> Path:
    """Replace ssh's manifest blob by ``doc`` (a correctly hashed blob) and re-point everything."""
    import hashlib

    data = json.dumps(doc).encode()
    hexd = hashlib.sha256(data).hexdigest()
    (layout / "blobs" / "sha256" / hexd).write_bytes(data)
    idx = json.loads((layout / "index.json").read_text())
    idx["manifests"][0]["digest"] = f"sha256:{hexd}"
    (layout / "index.json").write_text(json.dumps(idx))
    return layout / "index.json"


def _manifest_of(layout: Path, built: dict[str, dict]) -> dict:
    return json.loads((layout / "blobs" / "sha256" / _hex(built["ssh"]["manifest"])).read_bytes())


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.update(mediaType="application/x-other"),
        lambda m: m.pop("config"),
        lambda m: m.pop("layers"),
        lambda m: m.update(
            mediaType="application/vnd.oci.image.index.v1+json",
            manifests=[{"digest": "sha256:" + "1" * 64}, {"digest": "sha256:" + "2" * 64}],
        ),
    ],
    ids=["media-type", "no-config", "no-layers", "index-of-two"],
)
def test_a_structural_problem_is_layout_damaged_naming_the_image_once(
    tmp_path: Path, mutate
) -> None:  # type: ignore[no-untyped-def]
    layout, d, built = _setup(tmp_path)
    doc = _manifest_of(layout, built)
    mutate(doc)
    _rewrite_manifest(layout, built, doc)
    idx = json.loads((layout / "index.json").read_text())
    d.write_text(f"ssh {idx['manifests'][0]['digest']}\n")
    rec = _rec(built)
    with pytest.raises(images.LayoutDamaged) as exc:
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert "'ssh'" in str(exc.value)
    assert str(exc.value).count("image 'ssh'") == 1
    assert rec.calls == []


def test_index_nesting_too_deep_is_layout_damaged(tmp_path: Path) -> None:
    layout, d, built = _setup(tmp_path)
    digest = built["ssh"]["manifest"]
    self_ref = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"digest": digest}],
    }
    # an index whose single entry is another index, five deep
    import hashlib

    inner = digest
    for _ in range(5):
        data = json.dumps({**self_ref, "manifests": [{"digest": inner}]}).encode()
        hexd = hashlib.sha256(data).hexdigest()
        (layout / "blobs" / "sha256" / hexd).write_bytes(data)
        inner = f"sha256:{hexd}"
    idx = json.loads((layout / "index.json").read_text())
    idx["manifests"][0]["digest"] = inner
    (layout / "index.json").write_text(json.dumps(idx))
    d.write_text(f"ssh {inner}\n")
    with pytest.raises(images.LayoutDamaged, match="deep"):
        _load(tmp_path, ["ssh"], _rec(built), layout, d)


def test_a_manifest_larger_than_the_cap_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout, d, built = _setup(tmp_path)
    monkeypatch.setattr(images, "_DOC_CAP", 100)
    rec = _rec(built)
    with pytest.raises(images.DigestMismatch) as exc:
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert exc.value.what == "manifest too large"
    assert rec.calls == []


def test_the_documents_are_read_once_and_the_same_bytes_are_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout, d, built = _setup(tmp_path)
    opened: list[str] = []
    real_open = Path.open

    def spy(self, *a, **kw):  # type: ignore[no-untyped-def]
        opened.append(self.name)
        return real_open(self, *a, **kw)

    real_read = Path.read_bytes

    def no_second_read(self):  # type: ignore[no-untyped-def]
        if self.parent.name == "sha256":
            raise AssertionError("a blob was read a second time")
        return real_read(self)

    monkeypatch.setattr(Path, "open", spy)
    monkeypatch.setattr(Path, "read_bytes", no_second_read)
    _load(tmp_path, ["ssh"], _rec(built), layout, d)
    blobs = [_hex(built["ssh"]["manifest"]), _hex(built["ssh"]["config"])]
    for b in blobs:
        assert opened.count(b) == 1


def test_diff_ids_that_do_not_match_the_layer_count_are_layout_damaged(tmp_path: Path) -> None:
    layout = tmp_path / "images"
    built = build_layout(layout, ["ssh"], diff_ids=3)
    d = tmp_path / "d.txt"
    d.write_text(f"ssh {built['ssh']['manifest']}\n")
    rec = _rec(built)
    with pytest.raises(images.LayoutDamaged, match="diff_ids"):
        _load(tmp_path, ["ssh"], rec, layout, d)
    assert rec.calls == []
