# Exposure — stage 1

A dependency-free HTTP service (Python stdlib only) that tracks vulnerability
exposures across a fleet of deployments and plans upgrades. State lives in a
SQLite file on the container's disk and survives a restart of the container,
including one that kills the process with no chance to shut down.

## Build

From the repository root (the build context is this `stage-1/` directory):

```sh
docker build -t exposure-stage1 stage-1
```

There is nothing to install: the image is pure Python stdlib, so the build makes
no network calls.

## Start

The image listens on `$PORT` (default `8080`). Publish the port you want to reach:

```sh
docker run --rm -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage1
```

Confirm it is up:

```sh
curl -s http://127.0.0.1:8080/health    # -> {"status": "ok"}
```

## Notes

- `GET /health` answers `{"status": "ok"}` as soon as the service can serve
  requests; it is the readiness probe the harness waits on.
- State is stored in `/app/exposure.db` (WAL mode). It is kept across `docker
  restart`, including `docker restart --signal KILL`, so every response the
  service has already sent stays true after a restart.
- The service makes no outbound network calls at run time.
- Set `EXPOSURE_DB` to override the database path (used for local testing only;
  the harness relies on the default).