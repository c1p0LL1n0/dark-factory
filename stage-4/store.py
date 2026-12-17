"""Durable state for the Exposure stage-4 service.

All state lives in one SQLite database (stdlib `sqlite3`, so the image needs no
pip installs and runs with no outbound network). The database is the source of
truth: it is opened at start, every committed mutation is durable before the
response is sent, and a container restart (even SIGKILL) recovers from the
write-ahead log. Idempotency records live beside the effects they record, in the
same transaction, so a repeat is recognised before stale_time and after a
restart.

Stage 4 adds three things to the stage-3 history:

- an append-only `events` log — one row per accepted (200/201) request, in the
  order the service accepted it (`rowid`) — so `known` reads can show a past day
  exactly as the service knew it then: as if only the requests it accepted
  before the first request with a greater day had been made;
- an `acceptances` table (accepted risk: a team accepts an exposure until a
  day), each acceptance recording the seq of the event that created it;
- exposure history by revision: a late scan (a scan dated below the highest
  accepted day) rewrites the days it covers, so a deployment's exposure timeline
  is re-simulated and stored as a new `rev`; reads pick the revision the day
  they ask for — the newest for `as_of`, the newest known before a `known`
  cutoff for `known`.

The per-day history of scans, settings and exposure changes commits in the same
transaction as the effect it records, so every read survives a restart that
gives the process no chance to shut down. WAL mode lets many readers run at
once; only writers serialise: one lock guards one write connection and a writer
wraps its work in an explicit `BEGIN IMMEDIATE ... COMMIT`.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS teams (
    team_id TEXT PRIMARY KEY,
    token   TEXT NOT NULL
);
-- currently-valid tokens: token -> caller identity ("feed"/"scanner"/"ops"/"team:<id>")
CREATE TABLE IF NOT EXISTS tokens (
    token  TEXT PRIMARY KEY,
    caller TEXT NOT NULL
);
-- every token any caller has ever held or holds (for the token_taken rule)
CREATE TABLE IF NOT EXISTS issued (
    token  TEXT PRIMARY KEY,
    caller TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id       TEXT NOT NULL,
    criticality   INTEGER NOT NULL,
    windows       TEXT NOT NULL
);
-- a release of a package in an ecosystem; version text as released; `requires`
-- is a JSON list of {"package", "range"}, [] when the release needs nothing
CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL,
    package   TEXT NOT NULL,
    version   TEXT NOT NULL,
    day       INTEGER NOT NULL,
    requires  TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (ecosystem, package, version)
);
-- advisories as they are now; ranges/severity are the current (amended) ones
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id   TEXT PRIMARY KEY,
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    ranges        TEXT NOT NULL,
    severity      INTEGER NOT NULL,
    likelihood    INTEGER NOT NULL,
    published_day INTEGER NOT NULL,
    exploited_day INTEGER,
    amended_day   INTEGER,
    withdrawn_day INTEGER
);
-- what each deployment runs right now (its latest scan), the §1 rule-1 truth
CREATE TABLE IF NOT EXISTS running (
    deployment_id TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    version       TEXT NOT NULL,
    PRIMARY KEY (deployment_id, ecosystem, package)
);
CREATE TABLE IF NOT EXISTS last_scan (
    deployment_id TEXT PRIMARY KEY,
    day           INTEGER NOT NULL
);
-- open exposures only (a closed-then-reopened exposure is a fresh row);
-- fix_by is not stored: it follows the advisory's severity on the day read
CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    version       TEXT NOT NULL,
    opened_day    INTEGER NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
);
CREATE TABLE IF NOT EXISTS plans (
    day      INTEGER PRIMARY KEY,
    slots    INTEGER NOT NULL,
    upgrades TEXT NOT NULL
);
-- releases the feed has yanked: a plan may never move to one (version as released)
CREATE TABLE IF NOT EXISTS yanks (
    ecosystem TEXT NOT NULL,
    package   TEXT NOT NULL,
    version   TEXT NOT NULL,
    day       INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, package, version)
);
-- deployment freezes: a plan has no upgrade of a frozen deployment on a frozen day
CREATE TABLE IF NOT EXISTS freezes (
    deployment_id TEXT NOT NULL,
    from_day      INTEGER NOT NULL,
    until_day     INTEGER NOT NULL,
    day           INTEGER NOT NULL
);
-- completed responses of §12, scoped to the caller (not the token)
CREATE TABLE IF NOT EXISTS idempotency (
    caller    TEXT NOT NULL,
    key       TEXT NOT NULL,
    path      TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    status    INTEGER NOT NULL,
    body      TEXT NOT NULL,
    PRIMARY KEY (caller, key)
);
-- stage 4: every accepted request, in the order it was accepted (rowid).
-- `day` is the request's day; `kind` names the request; `payload` carries what
-- the views need (an advisory's ranges/severity, an exploit's day, ...).
CREATE TABLE IF NOT EXISTS events (
    day     INTEGER NOT NULL,
    kind    TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_day ON events (day);
-- stage 4, accepted risk: a team (or ops) accepts an exposure until a day
CREATE TABLE IF NOT EXISTS acceptances (
    deployment_id TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
    from_day      INTEGER NOT NULL,
    until_day     INTEGER NOT NULL,
    day           INTEGER NOT NULL,
    seq           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_acceptances_pair
    ON acceptances (deployment_id, advisory_id);
-- stage 3, reading the past: every scan ever accepted, as JSON packages, with
-- the seq of the event that brought it, so `as_of` and `known` reads can pick
-- the scans a day (or a known cutoff) allows
CREATE TABLE IF NOT EXISTS scan_hist (
    deployment_id TEXT NOT NULL,
    day           INTEGER NOT NULL,
    seq           INTEGER NOT NULL,
    packages      TEXT NOT NULL
);
-- stage 3: every criticality/windows change, with its event seq
CREATE TABLE IF NOT EXISTS setting_hist (
    deployment_id TEXT NOT NULL,
    day           INTEGER NOT NULL,
    seq           INTEGER NOT NULL,
    criticality   INTEGER NOT NULL,
    windows       TEXT NOT NULL
);
-- stage 4: exposure openings and closings by revision. A late scan rewrites the
-- days it covers by re-simulating the deployment's timeline into a new rev;
-- `seq` is the seq of the event whose moment the row records.
CREATE TABLE IF NOT EXISTS exposure_hist (
    rev           INTEGER NOT NULL,
    seq           INTEGER NOT NULL,
    day           INTEGER NOT NULL,
    deployment_id TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
    op            TEXT NOT NULL,
    opened_day    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_exposure_hist_day ON exposure_hist (day);
CREATE INDEX IF NOT EXISTS idx_exposure_hist_dep ON exposure_hist (deployment_id, rev);
-- the seq of the event that created each revision of a deployment's timeline
CREATE TABLE IF NOT EXISTS exposure_rev (
    deployment_id TEXT NOT NULL,
    rev           INTEGER NOT NULL,
    seq           INTEGER NOT NULL,
    PRIMARY KEY (deployment_id, rev)
);
CREATE INDEX IF NOT EXISTS idx_running_package ON running (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_advisories_package ON advisories (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_exposures_order ON exposures (deployment_id, advisory_id);
CREATE INDEX IF NOT EXISTS idx_yanks_package ON yanks (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_freezes_day ON freezes (deployment_id, from_day, until_day);
CREATE INDEX IF NOT EXISTS idx_scan_hist ON scan_hist (deployment_id, day);
CREATE INDEX IF NOT EXISTS idx_setting_hist ON setting_hist (deployment_id, day);
"""

# Bumped whenever the on-disk/export shape changes; import refuses anything else.
# Stage 4 is format 4. Stage-1 (format 1), stage-2 (format 2) and stage-3
# (format 3) exports are still accepted on import: a format-3 import raises the
# scan and `known` floors to the highest day the document records (its past
# cannot be re-read or re-scanned), a format-1/2 import raises the `as_of` floor
# too (it carries no history at all).
STATE_FORMAT = 4

# Tables wiped by reset/import, in an order that is safe for FK-less deletes.
_TABLES = ("meta", "teams", "tokens", "issued", "deployments", "releases",
           "advisories", "running", "last_scan", "exposures", "plans", "yanks",
           "freezes", "idempotency", "events", "acceptances", "scan_hist",
           "setting_hist", "exposure_hist", "exposure_rev")


class Store:
    """One SQLite database: concurrent reads (WAL), one serialised writer."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()   # guards the single write connection
        self._local = threading.local()  # one read connection per serving thread
        self._conn = self._connect()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, check_same_thread=False,
                               isolation_level=None, timeout=60.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=60000")
        return conn

    @property
    def _reader(self) -> sqlite3.Connection:
        """This thread's read connection, created on first use (WAL: readers don't block)."""
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    # ---- transaction plumbing ---------------------------------------------------------

    @contextmanager
    def reading(self):
        """A concurrent read: this thread's connection, one consistent snapshot."""
        conn = self._reader
        cur = conn.cursor()
        cur.execute("BEGIN")
        try:
            yield cur
            conn.commit()
        except BaseException:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            cur.close()

    @contextmanager
    def writing(self):
        """Serialised atomic write: BEGIN IMMEDIATE ... COMMIT, rollback on error."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise
            finally:
                cur.close()

    # ---- small read helpers operating on a supplied cursor ----------------------------

    @staticmethod
    def rows(cur, sql, args=()):
        cur.execute(sql, args)
        return [dict(r) for r in cur.fetchall()]

    @staticmethod
    def row(cur, sql, args=()):
        cur.execute(sql, args)
        r = cur.fetchone()
        return dict(r) if r is not None else None

    # ---- meta / days --------------------------------------------------------------------

    @staticmethod
    def highest_day(cur) -> int:
        r = Store.row(cur, "SELECT value FROM meta WHERE key='highest_day'")
        return int(r["value"]) if r else 0

    @staticmethod
    def set_highest_day(cur, day: int) -> None:
        cur.execute("INSERT INTO meta(key,value) VALUES('highest_day',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(day),))

    @staticmethod
    def bump_highest_day(cur, day: int) -> None:
        if day > Store.highest_day(cur):
            Store.set_highest_day(cur, day)

    @staticmethod
    def _floor(cur, key: str) -> int:
        r = Store.row(cur, "SELECT value FROM meta WHERE key=?", (key,))
        return int(r["value"]) if r else 0

    @staticmethod
    def _set_floor(cur, key: str, day: int) -> None:
        cur.execute(f"INSERT INTO meta(key,value) VALUES(?,?) "
                    f"ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(day)))

    @classmethod
    def as_of_floor(cls, cur) -> int:
        """The earliest day `as_of` may name: 0 normally, the highest day the
        document records after importing a stage-1/2 export (no history)."""
        return cls._floor(cur, "as_of_floor")

    @classmethod
    def set_as_of_floor(cls, cur, day: int) -> None:
        cls._set_floor(cur, "as_of_floor", day)

    @classmethod
    def scan_floor(cls, cur) -> int:
        """The earliest day a scan may name: 0 normally (a scan may lag the
        highest accepted day by up to 14), the highest day the document records
        after importing an older export (its past cannot be re-scanned)."""
        return cls._floor(cur, "scan_floor")

    @classmethod
    def set_scan_floor(cls, cur, day: int) -> None:
        cls._set_floor(cur, "scan_floor", day)

    @classmethod
    def known_floor(cls, cur) -> int:
        """The earliest day `known` may name: 0 normally, the highest day the
        document records after importing an older export (the acceptance order
        of its requests is not recoverable, so only the whole world is known)."""
        return cls._floor(cur, "known_floor")

    @classmethod
    def set_known_floor(cls, cur, day: int) -> None:
        cls._set_floor(cur, "known_floor", day)

    # ---- tokens / callers -------------------------------------------------------------

    @staticmethod
    def caller_of(cur, token: str):
        r = Store.row(cur, "SELECT caller FROM tokens WHERE token=?", (token,))
        return r["caller"] if r else None

    @staticmethod
    def token_issued(cur, token: str) -> bool:
        return Store.row(cur, "SELECT 1 AS x FROM issued WHERE token=?", (token,)) is not None

    @staticmethod
    def team_exists(cur, team_id: str) -> bool:
        return Store.row(cur, "SELECT 1 AS x FROM teams WHERE team_id=?", (team_id,)) is not None

    @staticmethod
    def rotate_token(cur, caller: str, old_token, new_token: str) -> None:
        if old_token is not None:
            cur.execute("DELETE FROM tokens WHERE token=?", (old_token,))
        cur.execute("INSERT INTO tokens(token,caller) VALUES(?,?)", (new_token, caller))
        cur.execute("INSERT INTO issued(token,caller) VALUES(?,?)", (new_token, caller))
        if caller.startswith("team:"):
            cur.execute("UPDATE teams SET token=? WHERE team_id=?",
                        (new_token, caller[len("team:"):]))

    # ---- events (stage 4) ----------------------------------------------------------------

    @staticmethod
    def add_event(cur, day: int, kind: str, payload: dict) -> int:
        """Append one accepted request to the event log; returns its seq (rowid)."""
        cur.execute("INSERT INTO events(day,kind,payload) VALUES(?,?,?)",
                    (day, kind, json.dumps(payload, separators=(",", ":"))))
        return cur.lastrowid

    @staticmethod
    def cutoff_seq(cur, known: int):
        """The seq of the first accepted request with a day greater than `known`,
        or None when there is none: the acceptance-order cutoff of a `known` read."""
        r = Store.row(cur, "SELECT MIN(rowid) AS seq FROM events WHERE day>?", (known,))
        return r["seq"] if r and r["seq"] is not None else None

    # ---- deployments ------------------------------------------------------------------

    @staticmethod
    def get_deployment(cur, deployment_id: str):
        return Store.row(cur, "SELECT deployment_id, team_id, criticality, windows "
                              "FROM deployments WHERE deployment_id=?", (deployment_id,))

    @staticmethod
    def running_packages(cur, deployment_id: str) -> list:
        """What a deployment runs, as [(ecosystem, package, version)] in package order."""
        return [(r["ecosystem"], r["package"], r["version"]) for r in Store.rows(
            cur, "SELECT ecosystem, package, version FROM running WHERE deployment_id=? "
                 "ORDER BY ecosystem, package", (deployment_id,))]

    @staticmethod
    def last_scan_day(cur, deployment_id: str):
        r = Store.row(cur, "SELECT day FROM last_scan WHERE deployment_id=?", (deployment_id,))
        return r["day"] if r else None

    @staticmethod
    def set_running(cur, deployment_id: str, packages, day: int, seq: int) -> None:
        """Replace everything a deployment runs; `packages` is [(ecosystem, package, version)].
        The scan joins the history (with its event seq), so past reads can pick it up."""
        cur.execute("DELETE FROM running WHERE deployment_id=?", (deployment_id,))
        cur.executemany("INSERT INTO running(deployment_id,ecosystem,package,version) "
                        "VALUES(?,?,?,?)",
                        [(deployment_id, e, p, v) for e, p, v in packages])
        cur.execute("INSERT INTO last_scan(deployment_id,day) VALUES(?,?) "
                    "ON CONFLICT(deployment_id) DO UPDATE SET "
                    "day=MAX(day, excluded.day)", (deployment_id, day))
        cur.execute("INSERT INTO scan_hist(deployment_id,day,seq,packages) VALUES(?,?,?,?)",
                    (deployment_id, day, seq,
                     json.dumps([{"ecosystem": e, "package": p, "version": v}
                                 for e, p, v in packages], separators=(",", ":"))))

    @staticmethod
    def deployments_running(cur, ecosystem: str, package: str) -> list:
        return Store.rows(cur, "SELECT deployment_id, version FROM running "
                               "WHERE ecosystem=? AND package=?", (ecosystem, package))

    @staticmethod
    def all_deployments(cur) -> list:
        return Store.rows(cur, "SELECT deployment_id, team_id, criticality, windows "
                               "FROM deployments ORDER BY deployment_id")

    # ---- history of scans and settings (reading the past) -----------------------------------

    @staticmethod
    def add_setting_hist(cur, deployment_id: str, day: int, criticality: int,
                         windows: list, seq: int) -> None:
        cur.execute("INSERT INTO setting_hist(deployment_id,day,seq,criticality,windows) "
                    "VALUES(?,?,?,?,?)",
                    (deployment_id, day, seq, criticality,
                     json.dumps(windows, separators=(",", ":"))))

    @staticmethod
    def setting_at(cur, deployment_id: str, day: int, before=None):
        """The criticality and windows a deployment had at the end of `day`: its
        latest setting change on or before that day accepted before `before`
        (a known cutoff) or at all, or None when it had none yet."""
        sql = ("SELECT criticality, windows FROM setting_hist "
               "WHERE deployment_id=? AND day<=?")
        args = [deployment_id, day]
        if before is not None:
            sql += " AND seq<?"
            args.append(before)
        sql += " ORDER BY day DESC, seq DESC, rowid DESC LIMIT 1"
        r = Store.row(cur, sql, args)
        if r:
            r["windows"] = json.loads(r["windows"])
        return r

    @staticmethod
    def add_scan_hist(cur, deployment_id: str, day: int, packages: list, seq: int) -> None:
        """Seed one scan-history row directly (import of a document without history)."""
        cur.execute("INSERT INTO scan_hist(deployment_id,day,seq,packages) VALUES(?,?,?,?)",
                    (deployment_id, day, seq,
                     json.dumps(packages, separators=(",", ":"))))

    @staticmethod
    def running_at(cur, deployment_id: str, day: int, before=None):
        """What a deployment ran at the end of `day`: (scan_day, [(eco, package,
        version)]) of its latest scan on or before that day accepted before
        `before`, or None when it had no scan yet by then."""
        sql = "SELECT day, packages FROM scan_hist WHERE deployment_id=? AND day<=?"
        args = [deployment_id, day]
        if before is not None:
            sql += " AND seq<?"
            args.append(before)
        sql += " ORDER BY day DESC, seq DESC, rowid DESC LIMIT 1"
        r = Store.row(cur, sql, args)
        if r is None:
            return None
        packages = [{"ecosystem": p.get("ecosystem", "plain"), "package": p["package"],
                     "version": p["version"]} for p in json.loads(r["packages"])]
        return r["day"], [(p["ecosystem"], p["package"], p["version"]) for p in packages]

    # ---- exposure history by revision (stage 4) --------------------------------------------

    @staticmethod
    def add_exposure_row(cur, rev: int, seq: int, day: int, deployment_id: str,
                         advisory_id: str, op: str, opened_day) -> None:
        cur.execute("INSERT INTO exposure_hist(rev,seq,day,deployment_id,advisory_id,op,"
                    "opened_day) VALUES(?,?,?,?,?,?,?)",
                    (rev, seq, day, deployment_id, advisory_id, op, opened_day))

    @staticmethod
    def add_exposure_rev(cur, deployment_id: str, rev: int, seq: int) -> None:
        cur.execute("INSERT INTO exposure_rev(deployment_id,rev,seq) VALUES(?,?,?)",
                    (deployment_id, rev, seq))

    @staticmethod
    def current_rev(cur, deployment_id: str) -> int:
        r = Store.row(cur, "SELECT MAX(rev) AS rev FROM exposure_rev WHERE deployment_id=?",
                      (deployment_id,))
        return r["rev"] if r and r["rev"] is not None else 0

    @staticmethod
    def exposure_revs(cur, before=None) -> dict:
        """Per deployment, the newest revision a `known` cutoff allows: the
        newest revision created by an event before `before`, or 0 when the
        deployment was never rebuilt (or none of its rebuilds is before `before`)."""
        sql = "SELECT deployment_id, MAX(rev) AS rev FROM exposure_rev"
        args = ()
        if before is not None:
            sql += " WHERE seq<?"
            args = (before,)
        sql += " GROUP BY deployment_id"
        return {r["deployment_id"]: r["rev"] for r in Store.rows(cur, sql, args)}

    @classmethod
    def exposures_fold(cls, cur, day: int, before=None) -> list:
        """The exposures open at the end of `day`, as [{deployment_id, advisory_id,
        opened_day}]: the change rows of each deployment's allowed revision
        (the newest for a plain read, the newest known before a cutoff for a
        `known` read), folded in moment order (day, then acceptance seq)."""
        revs = cls.exposure_revs(cur, before)
        sql = ("SELECT rev, seq, day, deployment_id, advisory_id, op, opened_day "
               "FROM exposure_hist WHERE day<=?")
        args = [day]
        if before is not None:
            sql += " AND seq<?"
            args.append(before)
        sql += " ORDER BY day, seq, rowid"
        state = {}
        for r in cls.rows(cur, sql, args):
            dep = r["deployment_id"]
            if r["rev"] != revs.get(dep, 0):
                continue
            pair = (dep, r["advisory_id"])
            if r["op"] == "close":
                state.pop(pair, None)
            else:
                state[pair] = r["opened_day"]
        return [{"deployment_id": dep, "advisory_id": adv, "opened_day": opened}
                for (dep, adv), opened in sorted(state.items())]

    # ---- releases / advisories --------------------------------------------------------

    @staticmethod
    def add_release(cur, ecosystem: str, package: str, version: str, day: int,
                    requires: list | None = None) -> None:
        cur.execute("INSERT INTO releases(ecosystem,package,version,day,requires) "
                    "VALUES(?,?,?,?,?)",
                    (ecosystem, package, version, day,
                     json.dumps(requires or [], separators=(",", ":"))))

    @staticmethod
    def releases_for(cur, ecosystem: str, package: str) -> list:
        return [(r["version"], r["day"]) for r in Store.rows(
            cur, "SELECT version, day FROM releases WHERE ecosystem=? AND package=?",
            (ecosystem, package))]

    @staticmethod
    def get_advisory(cur, advisory_id: str):
        r = Store.row(cur, "SELECT advisory_id, ecosystem, package, ranges, severity, "
                           "likelihood, published_day, exploited_day, amended_day, "
                           "withdrawn_day FROM advisories WHERE advisory_id=?",
                      (advisory_id,))
        if r:
            r["ranges"] = json.loads(r["ranges"])
        return r

    @staticmethod
    def advisories_for_package(cur, ecosystem: str, package: str) -> list:
        """The advisories of one package that are not withdrawn (a withdrawn
        advisory covers nothing), as [{advisory_id, ranges, severity}]."""
        out = []
        for r in Store.rows(cur, "SELECT advisory_id, ranges, severity FROM advisories "
                                 "WHERE ecosystem=? AND package=? AND withdrawn_day IS NULL",
                            (ecosystem, package)):
            out.append({"advisory_id": r["advisory_id"],
                        "ranges": json.loads(r["ranges"]),
                        "severity": r["severity"]})
        return out

    @staticmethod
    def add_advisory(cur, adv: dict) -> None:
        cur.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,"
                    "likelihood,published_day,exploited_day,amended_day,withdrawn_day) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (adv["advisory_id"], adv["ecosystem"], adv["package"],
                     json.dumps(adv["ranges"], separators=(",", ":")),
                     adv["severity"], adv["likelihood"], adv["published_day"],
                     adv["exploited_day"], adv.get("amended_day"), adv.get("withdrawn_day")))

    @staticmethod
    def set_advisory_exploited(cur, advisory_id: str, day: int) -> None:
        cur.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
                    (day, advisory_id))

    @staticmethod
    def apply_amendment(cur, advisory_id: str, ranges, severity, amended_day: int) -> None:
        if ranges is not None:
            cur.execute("UPDATE advisories SET ranges=? WHERE advisory_id=?",
                        (json.dumps(ranges, separators=(",", ":")), advisory_id))
        cur.execute("UPDATE advisories SET severity=?, amended_day=? WHERE advisory_id=?",
                    (severity, amended_day, advisory_id))

    @staticmethod
    def set_advisory_withdrawn(cur, advisory_id: str, withdrawn_day: int) -> None:
        cur.execute("UPDATE advisories SET withdrawn_day=? WHERE advisory_id=?",
                    (withdrawn_day, advisory_id))

    # ---- exposures (the current open ones) --------------------------------------------------

    @staticmethod
    def open_exposures(cur, deployment_id=None, ecosystem=None) -> list:
        if deployment_id is not None:
            return Store.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                                   "version, opened_day FROM exposures "
                                   "WHERE deployment_id=? ORDER BY advisory_id",
                              (deployment_id,))
        if ecosystem is not None:
            return Store.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                                   "version, opened_day FROM exposures "
                                   "WHERE ecosystem=? ORDER BY deployment_id, advisory_id",
                              (ecosystem,))
        return Store.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                               "version, opened_day FROM exposures "
                               "ORDER BY deployment_id, advisory_id")

    @staticmethod
    def open_exposure(cur, deployment_id: str, advisory_id: str):
        return Store.row(cur, "SELECT deployment_id, advisory_id, ecosystem, package, version, "
                              "opened_day FROM exposures WHERE deployment_id=? "
                              "AND advisory_id=?", (deployment_id, advisory_id))

    @staticmethod
    def open_exposures_by_advisory(cur, advisory_id: str) -> list:
        return Store.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                               "version, opened_day FROM exposures WHERE advisory_id=? "
                               "ORDER BY deployment_id", (advisory_id,))

    @staticmethod
    def upsert_exposure(cur, deployment_id: str, advisory_id: str, ecosystem: str,
                        package: str, version: str, opened_day: int) -> None:
        cur.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,"
                    "version,opened_day) VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(deployment_id,advisory_id) DO UPDATE SET "
                    "ecosystem=excluded.ecosystem, package=excluded.package, "
                    "version=excluded.version, opened_day=excluded.opened_day",
                    (deployment_id, advisory_id, ecosystem, package, version, opened_day))

    @staticmethod
    def delete_exposure(cur, deployment_id: str, advisory_id: str) -> None:
        cur.execute("DELETE FROM exposures WHERE deployment_id=? AND advisory_id=?",
                    (deployment_id, advisory_id))

    # ---- plans ------------------------------------------------------------------------

    @staticmethod
    def plan_for_day(cur, day: int):
        r = Store.row(cur, "SELECT day, slots, upgrades FROM plans WHERE day=?", (day,))
        if r:
            r["upgrades"] = json.loads(r["upgrades"])
        return r

    @staticmethod
    def add_plan(cur, day: int, slots: int, upgrades: list) -> None:
        cur.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",
                    (day, slots, json.dumps(upgrades, separators=(",", ":"))))

    # ---- yanks ------------------------------------------------------------------------

    @staticmethod
    def add_yank(cur, ecosystem: str, package: str, version: str, day: int) -> None:
        cur.execute("INSERT OR IGNORE INTO yanks(ecosystem,package,version,day) "
                    "VALUES(?,?,?,?)", (ecosystem, package, version, day))

    @staticmethod
    def yanks_for(cur, ecosystem: str, package: str) -> list:
        return [r["version"] for r in Store.rows(
            cur, "SELECT version FROM yanks WHERE ecosystem=? AND package=?",
            (ecosystem, package))]

    # ---- freezes ----------------------------------------------------------------------

    @staticmethod
    def add_freeze(cur, deployment_id: str, from_day: int, until_day: int, day: int) -> None:
        cur.execute("INSERT INTO freezes(deployment_id,from_day,until_day,day) "
                    "VALUES(?,?,?,?)", (deployment_id, from_day, until_day, day))

    @staticmethod
    def frozen_deployments_on(cur, day: int) -> set:
        """The deployments frozen on `day` (a plan has no upgrade of one)."""
        return {r["deployment_id"] for r in Store.rows(
            cur, "SELECT DISTINCT deployment_id FROM freezes "
                 "WHERE from_day<=? AND until_day>=?", (day, day))}

    # ---- acceptances (stage 4) -------------------------------------------------------------

    @staticmethod
    def add_acceptance(cur, deployment_id: str, advisory_id: str, day: int,
                       until: int, seq: int) -> None:
        cur.execute("INSERT INTO acceptances(deployment_id,advisory_id,from_day,until_day,"
                    "day,seq) VALUES(?,?,?,?,?,?)",
                    (deployment_id, advisory_id, day, until, day, seq))

    @staticmethod
    def acceptances_for(cur, deployment_id: str, advisory_id: str, before=None) -> list:
        sql = ("SELECT from_day, until_day, day FROM acceptances "
               "WHERE deployment_id=? AND advisory_id=?")
        args = [deployment_id, advisory_id]
        if before is not None:
            sql += " AND seq<?"
            args.append(before)
        return Store.rows(cur, sql, args)

    @staticmethod
    def all_acceptances(cur, before=None) -> list:
        sql = "SELECT deployment_id, advisory_id, from_day, until_day, day FROM acceptances"
        args = ()
        if before is not None:
            sql += " WHERE seq<?"
            args = (before,)
        return Store.rows(cur, sql, args)

    # ---- idempotency ------------------------------------------------------------------

    @staticmethod
    def idempotency_get(cur, caller: str, key: str):
        return Store.row(cur, "SELECT path, body_hash, status, body FROM idempotency "
                              "WHERE caller=? AND key=?", (caller, key))

    @staticmethod
    def idempotency_put(cur, caller: str, key: str, path: str, body_hash: str,
                        status: int, body: str) -> None:
        cur.execute("INSERT INTO idempotency(caller,key,path,body_hash,status,body) "
                    "VALUES(?,?,?,?,?,?) ON CONFLICT(caller,key) DO NOTHING",
                    (caller, key, path, body_hash, status, body))

    # ---- reset / import / export ------------------------------------------------------

    @staticmethod
    def wipe(cur) -> None:
        for table in _TABLES:
            cur.execute(f"DELETE FROM {table}")

    @classmethod
    def apply_reset(cls, cur, body: dict) -> None:
        cls.wipe(cur)
        cls.set_highest_day(cur, 0)
        cls.set_as_of_floor(cur, 0)
        cls.set_scan_floor(cur, 0)
        cls.set_known_floor(cur, 0)
        for team in body["teams"]:
            cur.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",
                        (team["team_id"], team["token"]))
        for dep in body["deployments"]:
            cur.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) "
                        "VALUES(?,?,?,?)",
                        (dep["deployment_id"], dep["team_id"], dep["criticality"],
                         json.dumps(dep["windows"])))
            cls.add_setting_hist(cur, dep["deployment_id"], 0, dep["criticality"],
                                 dep["windows"], 0)
        for caller, token in (("feed", body["feed_token"]),
                              ("scanner", body["scanner_token"]),
                              ("ops", body["ops_token"])):
            cur.execute("INSERT INTO tokens(token,caller) VALUES(?,?)", (token, caller))
            cur.execute("INSERT INTO issued(token,caller) VALUES(?,?)", (token, caller))
        for team in body["teams"]:
            caller = f"team:{team['team_id']}"
            cur.execute("INSERT INTO tokens(token,caller) VALUES(?,?)", (team["token"], caller))
            cur.execute("INSERT INTO issued(token,caller) VALUES(?,?)", (team["token"], caller))

    @classmethod
    def export(cls, cur) -> dict:
        return {
            "exposure_state": STATE_FORMAT,
            "highest_day": cls.highest_day(cur),
            "teams": cls.rows(cur, "SELECT team_id, token FROM teams ORDER BY team_id"),
            "deployments": [
                {"deployment_id": r["deployment_id"], "team_id": r["team_id"],
                 "criticality": r["criticality"], "windows": json.loads(r["windows"])}
                for r in cls.rows(cur, "SELECT * FROM deployments ORDER BY deployment_id")],
            "active_tokens": cls.rows(cur, "SELECT token, caller FROM tokens ORDER BY token"),
            "issued_tokens": cls.rows(cur, "SELECT token, caller FROM issued ORDER BY token"),
            "releases": [
                {"ecosystem": r["ecosystem"], "package": r["package"],
                 "version": r["version"], "day": r["day"],
                 "requires": json.loads(r["requires"])}
                for r in cls.rows(cur, "SELECT * FROM releases "
                                       "ORDER BY ecosystem, package, version")],
            "advisories": [
                {"advisory_id": r["advisory_id"], "ecosystem": r["ecosystem"],
                 "package": r["package"], "ranges": json.loads(r["ranges"]),
                 "severity": r["severity"], "likelihood": r["likelihood"],
                 "published_day": r["published_day"], "exploited_day": r["exploited_day"],
                 "amended_day": r["amended_day"], "withdrawn_day": r["withdrawn_day"]}
                for r in cls.rows(cur, "SELECT * FROM advisories ORDER BY advisory_id")],
            "running": cls.rows(cur, "SELECT deployment_id, ecosystem, package, version "
                                      "FROM running ORDER BY deployment_id, ecosystem, package"),
            "last_scan": cls.rows(cur, "SELECT deployment_id, day FROM last_scan "
                                       "ORDER BY deployment_id"),
            "exposures": cls.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                                       "version, opened_day FROM exposures "
                                       "ORDER BY deployment_id, advisory_id"),
            "plans": [
                {"day": r["day"], "slots": r["slots"], "upgrades": json.loads(r["upgrades"])}
                for r in cls.rows(cur, "SELECT * FROM plans ORDER BY day")],
            "yanks": cls.rows(cur, "SELECT ecosystem, package, version, day FROM yanks "
                                   "ORDER BY ecosystem, package, version"),
            "freezes": cls.rows(cur, "SELECT deployment_id, from_day AS \"from\", "
                                     "until_day AS \"until\", day FROM freezes "
                                     "ORDER BY deployment_id, from_day"),
            "idempotency": cls.rows(cur, "SELECT caller, key, path, body_hash, status, body "
                                          "FROM idempotency ORDER BY caller, key"),
            # stage 4: the acceptance-order event log, accepted risk, and the
            # per-day history a restart cannot replay
            "events": [
                {"seq": r["rowid"], "day": r["day"], "kind": r["kind"],
                 "payload": json.loads(r["payload"])}
                for r in cls.rows(cur, "SELECT rowid, day, kind, payload FROM events "
                                       "ORDER BY rowid")],
            "acceptances": [
                {"deployment_id": r["deployment_id"], "advisory_id": r["advisory_id"],
                 "from": r["from_day"], "until": r["until_day"], "day": r["day"],
                 "seq": r["seq"]}
                for r in cls.rows(cur, "SELECT deployment_id, advisory_id, from_day, "
                                       "until_day, day, seq FROM acceptances "
                                       "ORDER BY rowid")],
            "scan_hist": [
                {"deployment_id": r["deployment_id"], "day": r["day"], "seq": r["seq"],
                 "packages": json.loads(r["packages"])}
                for r in cls.rows(cur, "SELECT * FROM scan_hist ORDER BY rowid")],
            "setting_hist": [
                {"deployment_id": r["deployment_id"], "day": r["day"], "seq": r["seq"],
                 "criticality": r["criticality"], "windows": json.loads(r["windows"])}
                for r in cls.rows(cur, "SELECT * FROM setting_hist ORDER BY rowid")],
            "exposure_hist": cls.rows(
                cur, "SELECT rev, seq, day, deployment_id, advisory_id, op, opened_day "
                     "FROM exposure_hist ORDER BY rowid"),
            "exposure_rev": cls.rows(
                cur, "SELECT deployment_id, rev, seq FROM exposure_rev "
                     "ORDER BY deployment_id, rev"),
        }

    @classmethod
    def apply_import(cls, cur, doc: dict) -> None:
        """Restore an exported document. Format 4 carries the event log, the
        acceptances and the per-day history with their seqs, so every read —
        `as_of` and `known` alike — works from day 0. Formats 1-3 carry no event
        log: their advisories were never amended or withdrawn and there are no
        acceptances; the floors rise to the highest day the document records, so
        its past cannot be re-scanned or read back as known (a format-3 import
        keeps its scan/setting/exposure history, so `as_of` still reads it)."""
        cls.wipe(cur)
        state = int(doc["exposure_state"])
        floor = int(doc["highest_day"])
        cls.set_highest_day(cur, floor)
        history = doc.get("scan_hist") is not None
        if state == 4:
            cls.set_as_of_floor(cur, 0)
            cls.set_scan_floor(cur, 0)
            cls.set_known_floor(cur, 0)
        elif state == 3:
            cls.set_as_of_floor(cur, 0)
            cls.set_scan_floor(cur, floor)
            cls.set_known_floor(cur, floor)
        else:
            cls.set_as_of_floor(cur, floor)
            cls.set_scan_floor(cur, floor)
            cls.set_known_floor(cur, floor)
        for t in doc["teams"]:
            cur.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
        for d in doc["deployments"]:
            cur.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) "
                        "VALUES(?,?,?,?)",
                        (d["deployment_id"], d["team_id"], d["criticality"],
                         json.dumps(d["windows"])))
            if not history:
                cls.add_setting_hist(cur, d["deployment_id"], floor, d["criticality"],
                                     d["windows"], 0)
        for t in doc["active_tokens"]:
            cur.execute("INSERT INTO tokens(token,caller) VALUES(?,?)", (t["token"], t["caller"]))
        for t in doc["issued_tokens"]:
            cur.execute("INSERT INTO issued(token,caller) VALUES(?,?)", (t["token"], t["caller"]))
        for r in doc["releases"]:
            cls.add_release(cur, r.get("ecosystem", "plain"), r["package"], r["version"],
                            r["day"], r.get("requires"))
        for a in doc["advisories"]:
            cur.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,"
                        "likelihood,published_day,exploited_day,amended_day,withdrawn_day) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (a["advisory_id"], a.get("ecosystem", "plain"), a["package"],
                         json.dumps(a["ranges"], separators=(",", ":")), a["severity"],
                         a["likelihood"], a["published_day"], a["exploited_day"],
                         a.get("amended_day"), a.get("withdrawn_day")))
        for r in doc["running"]:
            cur.execute("INSERT INTO running(deployment_id,ecosystem,package,version) "
                        "VALUES(?,?,?,?)",
                        (r["deployment_id"], r.get("ecosystem", "plain"), r["package"],
                         r["version"]))
        scanned = {}
        for r in doc["last_scan"]:
            cur.execute("INSERT INTO last_scan(deployment_id,day) VALUES(?,?)",
                        (r["deployment_id"], r["day"]))
            scanned[r["deployment_id"]] = r["day"]
        running_by_dep = {}
        for r in doc["running"]:
            running_by_dep.setdefault(r["deployment_id"], []).append(
                {"ecosystem": r.get("ecosystem", "plain"), "package": r["package"],
                 "version": r["version"]})
        if state == 4:
            for e in doc["events"]:
                cur.execute("INSERT INTO events(rowid,day,kind,payload) VALUES(?,?,?,?)",
                            (e["seq"], e["day"], e["kind"],
                             json.dumps(e["payload"], separators=(",", ":"))))
            for a in doc.get("acceptances", ()):
                cls.add_acceptance(cur, a["deployment_id"], a["advisory_id"], a["day"],
                                   a["until"], a["seq"])
            for row in doc["scan_hist"]:
                cls.add_scan_hist(cur, row["deployment_id"], row["day"], row["packages"],
                                  row["seq"])
            for row in doc["setting_hist"]:
                cls.add_setting_hist(cur, row["deployment_id"], row["day"],
                                     row["criticality"], row["windows"], row["seq"])
            for row in doc["exposure_hist"]:
                cls.add_exposure_row(cur, row["rev"], row["seq"], row["day"],
                                     row["deployment_id"], row["advisory_id"], row["op"],
                                     row.get("opened_day"))
            for row in doc.get("exposure_rev", ()):
                cls.add_exposure_rev(cur, row["deployment_id"], row["rev"], row["seq"])
        else:
            # Formats 1-3 carry no event log and (for 1 and 2) no history. Seed
            # what the reads need: one publish event per advisory (its advisories
            # were never amended or withdrawn), the history rows in document
            # order, and — for a document without history — the state at the
            # import day.
            for i, a in enumerate(doc["advisories"], start=1):
                cur.execute("INSERT INTO events(day,kind,payload) VALUES(?,?,?)",
                            (a["published_day"], "advisory",
                             json.dumps({"advisory_id": a["advisory_id"],
                                         "ranges": a["ranges"], "severity": a["severity"]},
                                        separators=(",", ":"))))
            if history:
                for i, row in enumerate(doc["scan_hist"], start=1):
                    cls.add_scan_hist(cur, row["deployment_id"], row["day"], row["packages"], i)
                for i, row in enumerate(doc["setting_hist"], start=1):
                    cls.add_setting_hist(cur, row["deployment_id"], row["day"],
                                         row["criticality"], row["windows"], i)
                for i, row in enumerate(doc["exposure_hist"], start=1):
                    # A stage-3 `update` row carried the version the exposure had
                    # then; the stage-4 fold takes versions from the scan history,
                    # so an update is a no-op here and only open/close rows matter.
                    if row["op"] == "update":
                        continue
                    cls.add_exposure_row(cur, 0, i, row["day"], row["deployment_id"],
                                         row["advisory_id"], row["op"],
                                         row.get("opened_day"))
            else:
                for dep_id, packages in running_by_dep.items():
                    cls.add_scan_hist(cur, dep_id, scanned.get(dep_id, floor), packages, 0)
                for dep_id in scanned:
                    if dep_id not in running_by_dep:
                        cls.add_scan_hist(cur, dep_id, scanned[dep_id], [], 0)
                for e in doc["exposures"]:
                    cls.add_exposure_row(cur, 0, 0, floor, e["deployment_id"],
                                         e["advisory_id"], "open", e["opened_day"])
        for e in doc["exposures"]:
            cur.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,"
                        "version,opened_day) VALUES(?,?,?,?,?,?)",
                        (e["deployment_id"], e["advisory_id"], e.get("ecosystem", "plain"),
                         e["package"], e["version"], e["opened_day"]))
        for p in doc["plans"]:
            cur.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",
                        (p["day"], p["slots"], json.dumps(p["upgrades"], separators=(",", ":"))))
        for y in doc.get("yanks", ()):
            cur.execute("INSERT OR IGNORE INTO yanks(ecosystem,package,version,day) "
                        "VALUES(?,?,?,?)",
                        (y.get("ecosystem", "plain"), y["package"], y["version"], y["day"]))
        for f in doc.get("freezes", ()):
            cur.execute("INSERT INTO freezes(deployment_id,from_day,until_day,day) "
                        "VALUES(?,?,?,?)", (f["deployment_id"], f["from"], f["until"], f["day"]))
        for i in doc["idempotency"]:
            cur.execute("INSERT INTO idempotency(caller,key,path,body_hash,status,body) "
                        "VALUES(?,?,?,?,?,?)",
                        (i["caller"], i["key"], i["path"], i["body_hash"], i["status"], i["body"]))
