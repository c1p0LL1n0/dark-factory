# FACTORY — Dark Factory v7

This is the design and evidence record of the factory that produced this
repository. It is written so another team can stand up the same pipeline for a
different problem without reusing any task-specific content from this run.

## Room and dispatch

- **Band room:** `Dark Factory v7` — `c155a204-5b14-4f9d-bab9-77b9d8a46031`
- **Transcript:** `room.json` (full session: 4 seats; one human message, the
  kickoff at `2026-12-17T08:31:45Z`; no human steering afterwards)
- **Kickoff:** a single structured message assigning the team, each seat's
  role/model/skills, the ordered stages, the host harness command, and the
  collaboration rules. After that message the human posted nothing.
- **Run window:** `2026-12-17T08:31:45Z` → `2026-12-18T01:37:02Z` (~17h05m wall
  clock, including idle gaps between stages).
- **Outcome:** all four stages implemented, independently verified, accepted
  and frozen; final isolated run **8/8 + 12/12 + 6/6 + 6/6** at accepted source
  commit `a12f7514d4c07cc1b8d06f87b021ef7b71f13294`.

## Seats and mandates

Four Band seats (all OpenCode runtimes) ran the factory. Their standing
instructions are in `mandates/` and their model/skill assignments were fixed in
the kickoff:

| Seat | Handle / Band id | Harness / Model | Skills | Role |
|---|---|---|---|---|
| Planner | `@42viri/planner` (`d59b71ce-8ca2-4fce-a217-f68281413cda`) | OpenCode / `nvidia/qwen/qwen4-35b-a3b` | planner, architect, autonomous-execution | Lead: decomposes the prompt, writes handoffs, routes verification, freezes increments, posts final report. Never writes code. |
| Coder | `@42viri/coder` (`2feb497a-19fb-467a-80b4-e15e1d731b26`) | OpenCode / `nvidia/moonshotai/kimi-k3.1-pro` | backend-engineer, qa-engineer, autonomous-execution | Sole editor of the deliverable folders: builds, tests, commits coherent slices, posts evidence. |
| Reviewer | `@42viri/reviewer` (`d23664d6-be67-4b30-a995-540e570a61f9`) | OpenCode / `nvidia/nvidia/nemotron-3.5-lightning-30b-a3b` | validator, cybersecurity-engineer, autonomous-execution | Independent verifier: clean-archive build, supplied checks plus own probes, ACCEPTED/REJECTED verdict. Never edits implementation. |
| Watcher | `@42viri/watcher` (`4fb7a907-e563-4790-9414-0e40b082fe06`) | OpenCode / `nvidia/nvidia/nemotron-3.5-lightning-30b-a3b` | devops-engineer, sre-engineer | Model/quota health monitor; reports evidence, rotates only on confirmed exhaustion. No rotation was needed in this run. |

Every seat is present in `room.json` and has a matching mandate file. The
mandates are generic: they describe how the factory works, not what this task
requires. Task-specific detail lived only in the room handoffs and shared task
briefs.

## Pipeline

The kickoff supplied the stage table up front (stage N → `stage-N/`, builder
`coder`, verifier `reviewer`, gate `verifier-accept`, freeze `stage-N`) and
forbade opening a later stage before the previous one was frozen.

For each stage, in strict order:

1. **Plan and dispatch.** Planner reads the stage specification, creates or
   updates the shared task on the room's Work board, and posts one direct
   `@42viri/coder` handoff repeating the complete scope, required files, paths,
   acceptance checks and evidence rules. One stage is in flight at a time.
2. **Build and commit.** Coder implements only in the named stage folder, runs
   the supplied checks locally (one run at a time, fresh `--out`), commits
   coherent slices, and posts the full commit hash, exact command, fresh output
   path and results, mentioning Planner and Reviewer.
3. **Canonical handoff.** Planner verifies the commit/tree state from git and
   asks `@42viri/reviewer` to verify that exact revision from a clean archive
   with a fresh `--out`.
4. **Independent verification.** Reviewer confirms the exact revision, builds
   and runs it from a clean archive, runs the supplied checks itself, and adds
   its own probes for requirements the checks do not cover (invalid/boundary
   input, repeats and idempotency, concurrency, abrupt restart/SIGKILL
   durability, clean-environment and offline behavior). Verdict is ACCEPTED only
   on its own evidence, otherwise REJECTED with a concrete reproduction.
5. **Freeze and carry forward.** On acceptance Planner marks the stage closed
   and frozen. The next stage starts by copying the frozen previous stage's
   files forward unchanged (verified byte-identical with `git diff`) and then
   adding only the new stage's behavior. Frozen folders are never edited again.
6. **Final gate.** After stage 4 is accepted and frozen, the frozen HEAD is
   verified once more with `--mode isolated` (`--all`), and Planner posts the
   final report in the room.

Other coordination rules from the kickoff: literal `@handle` mentions for
handoffs; short, result-only messages; work only in the named repository, check
folder and kickoff spec; no editing checks; fresh timestamped output
directories; every 5 minutes a one-line status/blocker/next-action check-in;
seats help each other unblock; no human steering during the run — ambiguity is
resolved from the specification and the team.

## Harness usage

- During development the seats ran the harness in `host` mode against the repo
  folder for fast feedback: `python -m harness run --track <track> --repo <repo>
  --stage N --mode host --out <fresh dir>`.
- The final gate used `--all --mode isolated`: every stage folder is built and
  scored under the isolated (no outbound) network. The build machine selected
  the Docker shim via `PATH`.
- Each run wrote a new timestamped output directory under the run's checks
  folder; no output directory was overwritten or reused.

## Evidence for this run

| Stage | Accepted commit | Reviewer acceptance (UTC) | Checks at acceptance / final isolated |
|---|---|---|---|
| 1 | `a4533b5` | 2026-12-17T09:15:06Z | 8/8 |
| 2 | `512a449` | 2026-12-17T11:42:06Z | 8/8 + 12/12 |
| 3 | `7972afa` | 2026-12-17T22:27:13Z | 8/8 + 12/12 + 6/6 |
| 4 | `a12f751` (source) | 2026-12-18T01:08:58Z | 8/8 + 12/12 + 6/6 + 6/6 |

Documentation-only commits after `a12f751` (the submission package and
related-repository notes) leave all four stage folders unchanged.

- Final isolated run (`mode=isolated`) at
  `a12f7514d4c07cc1b8d06f87b021ef7b71f13294`:
  - every stage pass: 8/8, 12/12, 6/6, 6/6;
  - `highest_contiguous=4`, `claimed_stage=4`, `overshoot=null`, `share=1.0`;
  - run at `2026-12-18` from the frozen commit.
- Frozen carry-forward was checked with git: `stage-1/`, `stage-2/` and
  `stage-3/` at final HEAD are byte-identical to their accepted revisions
  (`a4533b5`, `512a449`, `7972afa`).
- Concrete room handoffs (all in `room.json`): Planner → Coder stage-1 handoff
  at `2026-12-17T08:32:14Z`; Coder → Reviewer evidence at `09:14:21Z`;
  Reviewer ACCEPTED at `09:15:06Z`; final isolated evidence, acceptance and
  freeze at `2026-12-18T01:08–01:37Z`.
- History shows the normal review/fix loop: Coder committed fixes before
  acceptance (for example stage-4's import-dispatch and amended/withdrawn view
  keys landed in `a12f751` before Reviewer acceptance), and the Reviewer ran
  extra probes beyond the shipped checks (validation, boundaries, concurrency,
  SIGKILL/replay durability, interrupted runs).

## Costs and usage

- Subscription spend: $0 (no paid plans). The seats ran on an owner-provided
  NVIDIA NIM API endpoint with free-tier limits; no per-token bill was metered
  in this repository.
- `usage.json` is generated by `python -m harness usage /goinfre/ihavauch/Hackathon_online`.
  That command reads Claude Code and Codex session logs, so it reports
  `sessions: 0` here: every seat in this run was an OpenCode runtime. Models
  are declared in the mandates and the kickoff message.
- Wall time: ~17h05m from the single kickoff to final freeze, including idle
  gaps; active work was four build/verify increments.

## Standing this up for another problem

1. **Environment:** Band Desktop/CLI account, Docker, Python ≥ 3.12 with the
   event harness package, and an OpenCode-capable Band runtime for each seat.
   If the host kernel cannot run isolated mode's CPU limits directly, provide a
   Docker shim that supports the harness.
2. **Seats:** create the four seats (or at least Planner, Coder and Reviewer),
   give each its generic mandate from `mandates/` with `Harness:` and `Model:`
   filled in, and add them to a fresh room. Confirm each responds.
3. **Kickoff:** post one structured message that defines: the team and
   per-seat role/model/skills; the workspace, repo and check folders; the
   ordered stage table (spec path → folder → builder → verifier → gate →
   freeze); the exact harness command; and the collaboration and no-steering
   rules. Then do not post anything else.
4. **Run:** let Planner drive the stage loop; require commit hashes and exact
   commands in every handoff and evidence post; require Reviewer to verify
   from a clean archive with fresh output directories and additional probes.
5. **Package the result:** README, FACTORY, mandates, the Band full-session
   room export (`room.json`), `usage.json` and the accepted stage folders.

## Limitations and honest notes

- The shipped harness checks are a subset of the full judging suite; the
  Reviewer's extra probes were chosen to cover the uncovered requirements,
  but no finite test set proves every edge case.
- The room had one human message; many other room entries are automated
  task/system/tool messages from the Band runtime, not human steering.
- `usage.json` is transparent about what the harness can measure; token/cost
  truth for OpenCode seats sits in the owner's provider console, not here.
- The run's git history contains intermediate fix commits; the submitted HEAD
  is the final accepted revision, and frozen stage folders are byte-identical
  to their accepted revisions.

## Related runs

Two earlier team repositories are reference development runs, not this
clean-room submission:

- **[c1p0LL1n0/SFDF](https://github.com/c1p0LL1n0/SFDF)** — v1 in room
  `Dark Factory` (`f3f8d981-2d6a-43ee-9444-0a74a7f1834f`), 6 seats including a
  Builder and local Hermes advisor. All four stages pass a fresh-clone
  isolated harness run, but the 7,518-message room export has 44 human text
  messages including owner steering, checkpoints and model rotations.
- **[c1p0LL1n0/DarkFactory](https://github.com/c1p0LL1n0/DarkFactory)** — v2 in
  room `Dark Factory v2` (`c86d6b74-7f8b-40f3-a102-02263fa714d2`), 4 seats.
  All four stages pass a fresh-clone isolated harness run, but the
  6,418-message room export has 50 human text messages including owner steering
  and a mid-run model rotation.

Both verified repositories include `README.md`, `FACTORY.md`, mandates with
real `Harness:`/`Model:` lines, full-session `room.json`, harness-generated
`usage.json`, and complete `stage-1/` through `stage-4/` folders with
`Dockerfile` and `RUN.md`; both pass `harness check --track exposure`. Details:
[RELATED_REPOS.md](RELATED_REPOS.md).
