# Staged-payload fetcher over Tor

Attackers who deliver a loader — a `curl … | sh`, a Node `http.request(...)` fetch-and-pipe,
a Redis cron line — name a **second-stage URL** in the body they send a decoy. The bytes behind
that URL are what we actually want: the miner, the bot, the backdoor. This component fetches them
safely, from a container that is the only thing on the sensor with a route out, and over Tor so
the fetch does not come from the sensor's own address.

It exists because of what the React2Shell staging host `94.249.230[.]216/rondo.aqu` taught us on
2026-12-07: fetched directly it returns a taunt page, not the payload, and the page is built to
report the requester's path back to the operator. The stage must be collected the way a victim
would reach it — not from an analyst's browser, and not from the decoy's own address.

## The shape

Three containers and a drop directory:

```
  decoy (hp-express, …)                stage-fetcher                 hp-tor
  ─────────────────────                ─────────────                 ──────
  sees a stage URL in a body           watches the drop dir          Tor SOCKS proxy
  writes a job file  ───────────────▶  claims the job                internal net + pasta
  (stage_fetch.submit)                 fetches via hp-tor  ────────▶  (egress)
  never fetches, never                 stores the bytes encrypted
  learns the result                    writes a result event (no body)
```

* **`honeylens-tor.network`** — an **internal** podman network (no gateway). A container whose
  only network is this one cannot reach the internet. Carries the fetcher↔Tor traffic.
* **`honeylens-torout.network`** — a normal (non-internal) bridge, Tor's egress, joined by
  `hp-tor` only. podman refuses to put one container on both a bridge network and `pasta`
  ("pasta conflicts with bridge"), and Tor must be on the internal bridge to serve the fetcher,
  so its route out is a second bridge. The fetcher never joins it.
* **`hp-tor`** — a plain Tor daemon (`containers/tor/`). Joins the internal network (to serve the
  fetcher) and the egress bridge (so Tor can build circuits). Publishes no host port, so nothing
  outside the sensor can use it as a proxy.
* **`stage-fetcher`** — `honeypots/stage_fetcher.py`, on the internal network **only**. Its sole
  route out is Tor. It mounts the shared log volume (jobs in, result events out), a private
  quarantine volume (encrypted samples) and a private identity volume (the at-rest key).

## Why a decoy cannot be turned into an outbound proxy

The isolation is structural, not a matter of trusting decoy code:

* A decoy has **no socket to the fetcher and no proxy** — only a directory it drops a JSON job
  into (`stage_fetch.submit`). Even a fully subverted decoy still cannot reach the internet: it
  has no route and no credentials to Tor.
* The fetcher **never hands the bytes back**. Its result event carries a SHA-256, a size, the
  content type, the response's own headers and the TLS certificate fingerprint — never the body.
  So a decoy cannot be used to read what a fetch returned.
* The fetcher **refuses** redirects, and any literal private/loopback/link-local/reserved target
  (defence in depth behind Tor, which does not route them anyway), so it cannot be aimed at our
  own infrastructure.
* It **does not decode**. The body is stored exactly as it arrived; running a decoder over bytes
  crafted to break a decoder is the thing a collector must not do. The hash is over the stored
  bytes.
* A hard size cap enforced during the read, a timeout, a per-host rate limit and a per-URL dedup
  window keep one job from becoming a flood.

TLS certificate verification is **off** in the fetcher, deliberately: staging hosts are routinely
self-signed or host-less, and the goal is to collect whatever bytes the server returns, not to
trust it. The socket carries no secret of ours and only reads; the certificate is recorded as an
IOC (`tls_cert_sha256`) instead of trusted.

## Turning it on

The capability is **off by default**, per host, like the WAF canary:

1. Build the images (adds the Tor image and `hp-stage-fetcher`):
   `containers/honeypot/build.sh tor stage-fetcher` (or the full `build.sh`).
2. Generate the units — `honeylens-hp --quadlets <dir> --state-dir <state>` now also writes
   `honeylens-tor.network`, `hp-tor.container` and `stage-fetcher.container`.
3. Enable the decoy-side hook on the hosts that should queue URLs by setting
   `HONEYLENS_STAGE_FETCH=true` in the decoy's environment (the Express quadlet reads it). With
   the flag unset, decoys record the URLs they see but queue nothing, and with the two containers
   absent nothing is fetched regardless.

Samples land encrypted under `<state>/quarantine/<job>.bin.enc`; the key is
`<state>/identity/stage-fetcher/stage-fetch.key` (0600, generated on first start). Decrypt with
the project's Fernet key off the sensor — the bytes never enter the repository.

## What to verify on a sensor (not checkable here)

- The internal network truly denies the fetcher direct egress (`stage-fetcher` can reach
  `hp-tor:9050` but not a public address except through it), and the egress bridge
  `honeylens-torout` actually routes `hp-tor` out on this host.
- Tor bootstraps from the sensor's network (some hosts need a bridge/`obfs4`); the fetcher writes
  `outcome: fetch_failed` with the SOCKS error when it cannot.
