# Dark Factory v7 — Exposure result

Submission repository for the **Exposure** track of the Starfield Labs Dark
Factory hackathon. This is the result of one clean Band run in the room
**Dark Factory v7** (`c155a204-5b14-4f9d-bab9-77b9d8a46031`): one human kickoff
at `2026-12-17T08:31:45Z`, four seats, no human steering afterwards, all four
stages delivered and independently accepted.

- Factory design and run evidence: [FACTORY.md](FACTORY.md)
- Full Band room transcript: [room.json](room.json) (full-session export)
- Seat mandates: [mandates/](mandates/)
- Usage report: [usage.json](usage.json)

## What is in the stages

The service is a dependency-free Python 3.12 (stdlib only) HTTP API with SQLite
WAL persistence. Each stage is a self-contained snapshot of the service at its
accepted and frozen revision.

| Folder | Scope | Build and run |
|---|---|---|
| `stage-1/` | Stage-1 HTTP API and durable state | `docker build -t exposure-stage1 stage-1`; see `stage-1/RUN.md` |
| `stage-2/` | Adds ecosystems, version ordering, yanks, freezes, slot-sharing and the dashboard | `docker build -t exposure-stage2 stage-2`; see `stage-2/RUN.md` |
| `stage-3/` | Adds dependency constraints, `via` paths, historical day reads and policy plans | `docker build -t exposure-stage3 stage-3`; see `stage-3/RUN.md` |
| `stage-4/` | Adds amendments, withdrawals, late reports/scans, accepted risk and known-at-day reads | `docker build -t exposure-stage4 stage-4`; see `stage-4/RUN.md` |

Every stage listens on `$PORT` (default `8080`), answers `GET /health` with
`{"status": "ok"}`, and needs no outbound network at build or run time.

```sh
docker build -t exposure-stage4 stage-4
docker run --rm -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage4
curl -s http://127.0.0.1:8080/health
```

## Accepted evidence

Every stage was checked from its exact committed revision and accepted by the
independent Reviewer seat before freeze:

| Stage | Accepted commit | Reviewer acceptance (UTC) | Isolated harness result |
|---|---|---|---|
| 1 | `a4533b5` | 2026-12-17T09:15:06Z | 8/8 |
| 2 | `512a449` | 2026-12-17T11:42:06Z | 8/8 + 12/12 |
| 3 | `7972afa` | 2026-12-17T22:27:13Z | 8/8 + 12/12 + 6/6 |
| 4 | `a12f751` (HEAD) | 2026-12-18T01:08:58Z | 8/8 + 12/12 + 6/6 + 6/6 |

Final clean-archive isolated run at `a12f7514d4c07cc1b8d06f87b021ef7b71f13294`:

- mode `isolated`, every stage passed; checks: **8/8, 12/12, 6/6, 6/6**
- `highest_contiguous = 4`, `claimed_stage = 4`, `overshoot = null`, `share = 1.0` for stages 1–4
- `stage-1/`, `stage-2/` and `stage-3/` are byte-identical to their accepted
  revisions (`git diff` empty against `a4533b5`, `512a449`, `7972afa`)

Room evidence (single dispatch, handoffs, acceptance verdicts and final report)
is in `room.json`; the design and verification process are described in
`FACTORY.md`.

## Verify a fresh clone

Using the event harness (the kickoff checkout that contains the `harness`
package):

```sh
# 1. Offline repository check: layout, mandates, room export, credentials
python -m harness check <path-to-this-repo> --track exposure

# 2. Final grading-style run: build every stage, isolated network, fresh --out
python -m harness run --track exposure --repo <path-to-this-repo> --all --mode isolated \
  --out /tmp/verify-$(date +%s)
```

On the build machine the Docker shim is selected with
`export PATH=<workspace>/band-work/tools/docker-shim:$PATH` before the harness
command.

## Repository layout

```
README.md            this file
FACTORY.md           factory design, seats, process, evidence and limitations
mandates/            standing instructions for the four seats (planner, coder, reviewer, watcher)
room.json            unchanged Band full-session download for the room
usage.json           harness-generated usage report
stage-1/ .. stage-4/ accepted stage snapshots (Dockerfile, RUN.md, Python source)
```

## Usage and cost note

`usage.json` is the report written by `python -m harness usage` for the
workspace. It counts Claude Code and Codex session logs, so it reports zero
sessions here: all four seats ran as OpenCode runtimes on an owner-provided
NVIDIA NIM API endpoint ($0 subscription; no per-token billing was captured by
the harness). The model each seat ran is declared in its `mandates/*.md` file
and in the kickoff message in `room.json`.
