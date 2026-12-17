# Exposure — stage 3

A dependency-free HTTP service (Python stdlib only) that tracks vulnerability
exposures across a fleet of deployments in four ecosystems (`plain`, `wren`,
`heron`, `crane`). Releases may carry `requires` — other packages of the same
ecosystem and a range of their versions the release works with — so exposures
carry `via` (the top-level packages that bring the vulnerable one in) and a plan
never breaks what an upgraded package requires of another. `GET /exposures`,
`GET /summary` and `GET /deployments/{id}` read the fleet as it stood at the end
of an earlier day (`as_of`), reconstructed from a durable per-day history. State
lives in a SQLite file on the container's disk and survives a restart of the
container, including one that kills the process with no chance to shut down.

## Build

From the repository root (the build context is this `stage-3/` directory):

```sh
docker build -t exposure-stage3 stage-3
```

There is nothing to install: the image is pure Python stdlib, so the build makes
no network calls.

## Start

The image listens on `$PORT` (default `8080`). Publish the port you want to reach:

```sh
docker run --rm -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage3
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
  service has already sent stays true after a restart — and so does the per-day
  history `as_of` reads reconstruct from.
- `POST /_test/import` accepts this service's own exports (history and all, so
  `as_of` reads every day), a stage-2 export (its releases require nothing, every
  package keeps its ecosystem, the quarter continues from where the export left
  it, and `as_of` must be at least the highest day that document records —
  earlier is `422 validation_failed`) and a stage-1 export (every package in it
  is `plain`).
- The service makes no outbound network calls at run time.
- Set `EXPOSURE_DB` to override the database path (used for local testing only;
  the harness relies on the default).