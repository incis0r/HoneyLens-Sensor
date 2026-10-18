"""honeypots/stage_units.py — quadlets for the staged-payload fetcher and its Tor container.

Four units, generated together and kept out of the generic honeypot quadlet path because their
networking is the opposite of a bait's:

* ``honeylens-tor.network`` — an **internal** podman network (no gateway, no outbound). Both
  containers below join it. A member whose *only* network is this one therefore has no route to
  the internet at all. This carries the fetcher↔Tor SOCKS traffic.
* ``honeylens-torout.network`` — a normal (non-internal) bridge, the **egress** path, joined by
  ``hp-tor`` only. Tor needs a route out to build circuits; podman refuses to combine a bridge
  network with ``pasta`` on one container ("pasta conflicts with bridge"), so Tor's egress is a
  second bridge rather than pasta. The fetcher never joins it.
* ``hp-tor.container`` — the Tor SOCKS proxy. It joins the internal network (to serve the
  fetcher) **and** the egress network (so Tor itself can reach the internet). It publishes no
  host port, so nothing outside the sensor — and no other container — can use it as a proxy; only
  a container on the internal network can, and only the fetcher is there.
* ``stage-fetcher.container`` — the fetcher, on the internal network **only**, never the egress
  one. Its single path out is Tor via ``hp-tor``; it cannot reach any host directly. It mounts the
  shared log volume (to read jobs and write result events), a private quarantine volume (encrypted
  samples), and a private identity volume (the at-rest key). It publishes no port and listens on
  nothing.

Decoys never join either Tor network. They reach the fetcher only by dropping a job file on the
shared log volume (``stage_fetch.submit``), so a compromised decoy still has no socket to the
internet — the isolation is structural, not a matter of trusting decoy code.
"""

from __future__ import annotations

from pathlib import Path

from honeylens.honeypots.manifest import (
    CONTAINER_IDENTITY_DIR,
    CONTAINER_LOG_ROOT,
    HOST_LOG_DIR_NAME,
)

NETWORK_NAME = "honeylens-tor"
NETWORK_UNIT = f"{NETWORK_NAME}.network"
EGRESS_NAME = "honeylens-torout"
EGRESS_UNIT = f"{EGRESS_NAME}.network"
CONTAINER_QUARANTINE_DIR = "/var/lib/honeylens/quarantine"


def network_unit() -> str:
    """The internal network both support units share. Internal: no outbound of its own."""
    return "\n".join(
        [
            "# Generated from honeylens.honeypots.stage_units — do not edit by hand.",
            "[Unit]",
            "Description=HoneyLens internal network for the Tor stage-fetcher (no external route)",
            "",
            "[Network]",
            f"NetworkName={NETWORK_NAME}",
            # No gateway: a container whose only network is this one cannot reach the internet. The
            # fetcher has only this one; Tor reaches out on the separate egress network below.
            "Internal=true",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def egress_network_unit() -> str:
    """Tor's egress network: a normal bridge (NOT internal), joined by hp-tor only.

    Why a second bridge rather than pasta on hp-tor: podman rejects a container that is on both a
    bridge network and pasta ("selected mode pasta conflicts with bridge"). Tor must be on the
    internal bridge to serve the fetcher, so its route out is a second bridge. The fetcher never
    joins this one, so it still has no direct egress.
    """
    return "\n".join(
        [
            "# Generated from honeylens.honeypots.stage_units — do not edit by hand.",
            "[Unit]",
            "Description=HoneyLens egress network for hp-tor (Tor circuit traffic only)",
            "",
            "[Network]",
            f"NetworkName={EGRESS_NAME}",
            # No Internal flag: this one has a gateway, so hp-tor can reach the internet through it.
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def tor_unit(*, registry: str, image_tag: str) -> str:
    """The Tor SOCKS proxy container. Internal network + egress bridge; no published port."""
    return "\n".join(
        [
            "# Generated from honeylens.honeypots.stage_units — do not edit by hand.",
            "[Unit]",
            "Description=HoneyLens Tor SOCKS proxy (egress for the stage-fetcher only)",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Container]",
            f"Image={registry}/honeylens/tor:{image_tag}",
            "ContainerName=hp-tor",
            # Internal network to serve the fetcher; the egress bridge so Tor can build circuits.
            # Two bridges, never bridge+pasta (podman rejects that combination).
            f"Network={NETWORK_UNIT}",
            f"Network={EGRESS_UNIT}",
            # No volume: the data directory is a tmpfs, so no circuit state survives a restart —
            # which is what we want for a throwaway egress proxy. No keep-id needed without a volume.
            "Environment=TZ=UTC",
            "ReadOnly=true",
            "Tmpfs=/var/lib/tor:mode=0700",
            "Tmpfs=/tmp",
            "NoNewPrivileges=true",
            "DropCapability=ALL",
            "",
            "[Service]",
            "Restart=always",
            "RestartSec=5",
            "TimeoutStartSec=600",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def fetcher_unit(*, state_dir: str, registry: str, image_tag: str) -> str:
    """The stage-fetcher container. Internal network only — its sole route out is Tor."""
    return "\n".join(
        [
            "# Generated from honeylens.honeypots.stage_units — do not edit by hand.",
            "[Unit]",
            "Description=HoneyLens stage-fetcher (fetches queued payloads over Tor, stores them encrypted)",
            "After=network-online.target hp-tor.service",
            "Wants=network-online.target hp-tor.service",
            "",
            "[Container]",
            f"Image={registry}/honeylens/hp-stage-fetcher:{image_tag}",
            "ContainerName=stage-fetcher",
            # Only the internal network: no direct route to any host, only Tor via hp-tor.
            f"Network={NETWORK_UNIT}",
            "UserNS=keep-id:uid=1000,gid=1000",
            "Environment=TZ=UTC",
            "Environment=HONEYLENS_STAGE_SOCKS_HOST=hp-tor",
            "Environment=HONEYLENS_STAGE_SOCKS_PORT=9050",
            # Shared log volume: the jobs directory (stage-jobs) and the result event file both live
            # here, so the host ingest picks the results up like any other decoy's events.
            f"Volume={state_dir}/{HOST_LOG_DIR_NAME}:{CONTAINER_LOG_ROOT}:z",
            # Private to the fetcher: the encrypted samples and the key that encrypts them. No decoy
            # mounts either, so a decoy cannot read a fetched payload or the key.
            f"Volume={state_dir}/quarantine:{CONTAINER_QUARANTINE_DIR}:Z",
            f"Volume={state_dir}/identity/stage-fetcher:{CONTAINER_IDENTITY_DIR}:Z",
            "ReadOnly=true",
            "Tmpfs=/tmp",
            "NoNewPrivileges=true",
            "DropCapability=ALL",
            "",
            "[Service]",
            "Restart=always",
            "RestartSec=5",
            "TimeoutStartSec=600",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def write_units(out_dir: Path, *, state_dir: str, registry: str, image_tag: str) -> list[Path]:
    """Write the three units into ``out_dir``; return the paths written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in (
        (NETWORK_UNIT, network_unit()),
        (EGRESS_UNIT, egress_network_unit()),
        ("hp-tor.container", tor_unit(registry=registry, image_tag=image_tag)),
        (
            "stage-fetcher.container",
            fetcher_unit(state_dir=state_dir, registry=registry, image_tag=image_tag),
        ),
    ):
        path = out_dir / name
        path.write_text(text)
        written.append(path)
    return written
