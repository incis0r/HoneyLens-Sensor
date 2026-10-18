"""Reach the maps of a loaded BPF program through the bpf(2) system call, with nothing but ctypes.

Why this exists: the stack-deception programs are loaded by ``tc`` from a prebuilt object, so
the sensor carries neither BCC nor a compiler. What is left for Python is to put the port
profiles into the programs' maps and to read the counters back, and that is five commands of
one system call. ``bpftool`` would do it too, and is not installed on any sensor.

The maps are found through the program: ``tc filter show`` prints the program id, the program
lists its map ids, each map knows its name. Nothing is pinned, so there is no path to agree on
and no map left over from a previous version with a different value layout.

Linux only, root only (CAP_BPF and CAP_SYS_ADMIN to turn an id into a descriptor).
"""

from __future__ import annotations

import ctypes
import os
import platform

# bpf(2) commands (include/uapi/linux/bpf.h)
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_PROG_GET_FD_BY_ID = 13
BPF_MAP_GET_FD_BY_ID = 14
BPF_OBJ_GET_INFO_BY_FD = 15

BPF_ANY = 0

_SYSCALL_NR = {"x86_64": 321, "aarch64": 280}

_ATTR_SIZE = 128  # larger than any attr used here; the kernel wants the unused tail zeroed


class BpfError(OSError):
    pass


def _bpf(cmd: int, attr: ctypes.Array) -> int:
    nr = _SYSCALL_NR.get(platform.machine())
    if nr is None:
        raise BpfError(0, f"bpf(2): no system call number known for {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ret = libc.syscall(
        ctypes.c_long(nr), ctypes.c_int(cmd), ctypes.byref(attr), ctypes.c_uint(_ATTR_SIZE)
    )
    if ret < 0:
        err = ctypes.get_errno()
        raise BpfError(err, f"bpf(cmd={cmd}): {os.strerror(err)}")
    return ret


def _attr(*words: tuple[int, int, int]) -> ctypes.Array:
    """A zeroed attr with (offset, size, value) fields written in native byte order."""
    raw = bytearray(_ATTR_SIZE)
    for offset, size, value in words:
        raw[offset : offset + size] = value.to_bytes(size, "little")
    return (ctypes.c_ubyte * _ATTR_SIZE).from_buffer_copy(raw)


def prog_fd_by_id(prog_id: int) -> int:
    return _bpf(BPF_PROG_GET_FD_BY_ID, _attr((0, 4, prog_id)))


def map_fd_by_id(map_id: int) -> int:
    return _bpf(BPF_MAP_GET_FD_BY_ID, _attr((0, 4, map_id)))


def _info(fd: int, size: int, preset: bytes = b"") -> bytes:
    info = (ctypes.c_ubyte * size).from_buffer_copy(preset.ljust(size, b"\0"))
    # struct { __u32 bpf_fd; __u32 info_len; __aligned_u64 info; }
    _bpf(BPF_OBJ_GET_INFO_BY_FD, _attr((0, 4, fd), (4, 4, size), (8, 8, ctypes.addressof(info))))
    return bytes(info)


# struct bpf_prog_info, the head of it: type, id, tag[8], jited_prog_len, xlated_prog_len,
# jited_prog_insns, xlated_prog_insns, load_time, created_by_uid, nr_map_ids, map_ids, name[16]
_PROG_NR_MAP_IDS = 52
_PROG_MAP_IDS = 56
_PROG_INFO_SIZE = 80


def prog_map_ids(prog_fd: int) -> list[int]:
    """The ids of the maps a program uses."""
    count = int.from_bytes(
        _info(prog_fd, _PROG_INFO_SIZE)[_PROG_NR_MAP_IDS : _PROG_NR_MAP_IDS + 4], "little"
    )
    if not count:
        return []
    ids = (ctypes.c_uint32 * count)()
    preset = bytearray(_PROG_INFO_SIZE)
    preset[_PROG_NR_MAP_IDS : _PROG_NR_MAP_IDS + 4] = count.to_bytes(4, "little")
    preset[_PROG_MAP_IDS : _PROG_MAP_IDS + 8] = ctypes.addressof(ids).to_bytes(8, "little")
    _info(prog_fd, _PROG_INFO_SIZE, bytes(preset))
    return list(ids)


# struct bpf_map_info: type, id, key_size, value_size, max_entries, map_flags, name[16]
_MAP_INFO_SIZE = 40


def map_info(map_fd: int) -> dict:
    raw = _info(map_fd, _MAP_INFO_SIZE)
    word = lambda at: int.from_bytes(raw[at : at + 4], "little")  # noqa: E731
    return {
        "type": word(0),
        "id": word(4),
        "key_size": word(8),
        "value_size": word(12),
        "max_entries": word(16),
        "name": raw[24:40].split(b"\0", 1)[0].decode("ascii", "replace"),
    }


class Map:
    """One map of a loaded program, by descriptor. Close it when done."""

    def __init__(self, fd: int):
        self.fd = fd
        self.info = map_info(fd)
        self.name: str = self.info["name"]

    def update(self, key: bytes, value: bytes) -> None:
        if len(key) != self.info["key_size"] or len(value) != self.info["value_size"]:
            raise BpfError(
                0,
                f"map {self.name}: key/value of {len(key)}/{len(value)} bytes, the map has "
                f"{self.info['key_size']}/{self.info['value_size']}",
            )
        k = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
        v = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
        # struct { __u32 map_fd; __aligned_u64 key; __aligned_u64 value; __u64 flags; }
        _bpf(
            BPF_MAP_UPDATE_ELEM,
            _attr(
                (0, 4, self.fd),
                (8, 8, ctypes.addressof(k)),
                (16, 8, ctypes.addressof(v)),
                (24, 8, BPF_ANY),
            ),
        )

    def lookup(self, key: bytes) -> bytes | None:
        k = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
        v = (ctypes.c_ubyte * self.info["value_size"])()
        try:
            _bpf(
                BPF_MAP_LOOKUP_ELEM,
                _attr((0, 4, self.fd), (8, 8, ctypes.addressof(k)), (16, 8, ctypes.addressof(v))),
            )
        except BpfError as exc:
            if exc.errno == 2:  # ENOENT: no such key
                return None
            raise
        return bytes(v)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def program_maps(prog_id: int) -> dict[str, Map]:
    """The maps of the program with this id, by name."""
    prog_fd = prog_fd_by_id(prog_id)
    try:
        maps = [Map(map_fd_by_id(map_id)) for map_id in prog_map_ids(prog_fd)]
    finally:
        os.close(prog_fd)
    return {m.name: m for m in maps}
