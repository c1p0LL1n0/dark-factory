# Exposure — stage 4

A dependency-free HTTP service (Python stdlib only) that tracks vulnerability
exposures across a fleet of deployments in four ecosystems (`plain`, `wren`,
`heron`, `crane`). The feed amends and withdraws advisories and may flag an
exploit with a `since` day; a scan may arrive up to 14 days late and rewrite the
days it covers; `GET /exposures` and `GET /summary` read the fleet as it stood at
the end of an earlier day (`as_of`) and as the service knew it at an earlier
moment (`known`), reconstructed from a durable event log and per-day history. A
team accepts the risk of an exposure until a day (`POST /acceptances`); an
accepted exposure is not overdue, weighs nothing and is left off the plan. State
lives in a SQLite file on the container's disk and survives a restart of the
container, including one that kills the process with no chance to shut down.

## Build

From the repository root (the build context is this `stage-4/` directory):

```sh
docker build -t exposure-stage4 stage-4
```

There is nothing to install: the image is pure Python stdlib, so the build makes
no network calls.

## Start

The image listens on `$PORT` (default `8080`). Publish the port you want to reach:

```sh
docker run --rm -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage4
```

Confirm it is up:

```sh
curl -s http://127.0.0.1:8080/health    # -> {"status": "ok"}
```

## Notes

- `GET /health` answers `{"status": "ok"}` as soon as the service can serve
  requests; it is the readiness probe the harness waits on.
- `GET /dashboard` serves the operations dashboard (no token, served by this
  service, loads nothing from any other host).
- State is stored in `/app/exposure.db` (WAL mode). It is kept across `docker
  restart`, including `docker restart --signal KILL`, so every response the
  service has already sent stays true after a restart — and so do the event log,
  the acceptances and the per-day history the `as_of` and `known` reads
  reconstruct from.
- `POST /_test/import` accepts this service's own exports (event log, acceptances
  and history and all, so `as_of` and `known` read every day), a stage-3 export
  (its advisories were never amended or withdrawn, there are no acceptances, and
  a scan dated before the highest day that document records is `409 stale_time`
  and `known` must be at least that day), a stage-2 export (its releases require
  nothing, every package keeps its ecosystem, and `as_of` must be at least the
  highest day that document records) and a stage-1 export (every package in it is
  `plain`).
- The service makes no outbound network calls at run time.
- Set `EXPOSURE_DB` to override the database path (used for local testing only;
  the harness relies on the default).
