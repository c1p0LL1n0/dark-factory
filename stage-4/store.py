"""Durable state for the Exposure stage-3 service.

All state lives in one SQLite database (stdlib `sqlite3`, so the image needs no
pip installs and runs with no outbound network). The database is the source of
truth: it is opened at start, every committed mutation is durable before the
response is sent, and a container restart (even SIGKILL) recovers from the write-
ahead log. Idempotency records live beside the effects they record, in the same
transaction, so a repeat is recognised before stale_time and after a restart.

Stage 3 adds release `requires` (what a release needs of other packages of its
ecosystem) and a per-day history — scan, deployment-setting and exposure-change
events — so `as_of` reads can reconstruct any past day after a restart, including
one that killed the process. The history is append-only and commits in the same
transaction as the effect it records. Stage 2's ecosystems, yanks and freezes are
unchanged: a package is its ecosystem and its name together. Version text is
stored exactly as written; the "same version" comparisons happen in the service
layer (versions.py), never here, because the same version may be written more than
one way.

WAL mode lets many readers run at once, so reads take a thread-local connection
and do not contend with each other (spec §2 allows 50 requests in flight, each
inside 1 s). Only writers serialise: one lock guards one write connection, and a
writer wraps its work in an explicit `BEGIN IMMEDIATE ... COMMIT` so a mutation
and its idempotency record commit atomically.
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
-- is a JSON list of {"package", "range"} (stage 3), [] when the release needs
-- nothing
CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL,
    package   TEXT NOT NULL,
    version   TEXT NOT NULL,
    day       INTEGER NOT NULL,
    requires  TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (ecosystem, package, version)
);
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id   TEXT PRIMARY KEY,
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    ranges        TEXT NOT NULL,
    severity      INTEGER NOT NULL,
    likelihood    INTEGER NOT NULL,
    published_day INTEGER NOT NULL,
    exploited_day INTEGER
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
-- open exposures only; a closed-then-reopened exposure is a fresh row
CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,
    package       TEXT NOT NULL,
    version       TEXT NOT NULL,
    opened_day    INTEGER NOT NULL,
    fix_by        INTEGER NOT NULL,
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
-- stage 3, reading the past: every scan ever accepted, as JSON packages, so
-- `as_of` can show what a deployment ran at the end of any day
CREATE TABLE IF NOT EXISTS scan_hist (
    deployment_id TEXT NOT NULL,
    day           INTEGER NOT NULL,
    packages      TEXT NOT NULL
);
-- stage 3: every criticality/windows change, so `as_of` shows the setting a
-- deployment had at the end of any day
CREATE TABLE IF NOT EXISTS setting_hist (
    deployment_id TEXT NOT NULL,
    day           INTEGER NOT NULL,
    criticality   INTEGER NOT NULL,
    windows       TEXT NOT NULL
);
-- stage 3: every exposure open/update/close, so `as_of` can fold the exposures
-- that were open at the end of any day with the version and fix-by they had then
CREATE TABLE IF NOT EXISTS exposure_hist (
    day           INTEGER NOT NULL,
    deployment_id TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
    op            TEXT NOT NULL,
    ecosystem     TEXT,
    package       TEXT,
    version       TEXT,
    opened_day    INTEGER,
    fix_by        INTEGER
);
CREATE INDEX IF NOT EXISTS idx_running_package ON running (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_advisories_package ON advisories (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_exposures_order ON exposures (deployment_id, advisory_id);
CREATE INDEX IF NOT EXISTS idx_yanks_package ON yanks (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_freezes_day ON freezes (deployment_id, from_day, until_day);
CREATE INDEX IF NOT EXISTS idx_scan_hist ON scan_hist (deployment_id, day);
CREATE INDEX IF NOT EXISTS idx_setting_hist ON setting_hist (deployment_id, day);
CREATE INDEX IF NOT EXISTS idx_exposure_hist_day ON exposure_hist (day);
"""

# Bumped whenever the on-disk/export shape changes; import refuses anything else.
# Stage 3 is format 3; a stage-1 export (format 1) or a stage-2 export (format 2)
# is still accepted on import (their releases require nothing, and the past before
# the import cannot be read back — see `as_of_floor`).
STATE_FORMAT = 3

# Tables wiped by reset/import, in an order that is safe for FK-less deletes.
_TABLES = ("meta", "teams", "tokens", "issued", "deployments", "releases",
           "advisories", "running", "last_scan", "exposures", "plans", "yanks",
           "freezes", "idempotency", "scan_hist", "setting_hist", "exposure_hist")


class Store:
    """One SQLite database: concurrent reads (WAL), one serialised writer."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()   # guards the single write connection
        self._local = threading.local()  # one read connection per serving thread
        self._conn = self._connect()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Bring a database written by an earlier stage up to this schema.

        A fresh database already has every table and column; this only adds what
        an older file lacks (stage 3 added `releases.requires`)."""
        cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(releases)")}
        if "requires" not in cols:
            self._conn.execute("ALTER TABLE releases ADD COLUMN requires TEXT "
                               "NOT NULL DEFAULT '[]'")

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

    # ---- meta / day -------------------------------------------------------------------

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

    # ---- as_of floor (stage 3) ------------------------------------------------------------

    @staticmethod
    def as_of_floor(cur) -> int:
        """The earliest day `as_of` may name. 0 after a reset or a format-3 import;
        after importing a stage-1/2 export (which carries no history) it is the
        highest day that document records, so the past before the import cannot be
        read back."""
        r = Store.row(cur, "SELECT value FROM meta WHERE key='as_of_floor'")
        return int(r["value"]) if r else 0

    @staticmethod
    def set_as_of_floor(cur, day: int) -> None:
        cur.execute("INSERT INTO meta(key,value) VALUES('as_of_floor',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(day),))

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
    def set_running(cur, deployment_id: str, packages, day: int) -> None:
        """Replace everything a deployment runs; `packages` is [(ecosystem, package, version)].
        The scan joins the history (stage 3), so `as_of` can read it back."""
        cur.execute("DELETE FROM running WHERE deployment_id=?", (deployment_id,))
        cur.executemany("INSERT INTO running(deployment_id,ecosystem,package,version) "
                        "VALUES(?,?,?,?)",
                        [(deployment_id, e, p, v) for e, p, v in packages])
        cur.execute("INSERT INTO last_scan(deployment_id,day) VALUES(?,?) "
                    "ON CONFLICT(deployment_id) DO UPDATE SET day=excluded.day",
                    (deployment_id, day))
        cur.execute("INSERT INTO scan_hist(deployment_id,day,packages) VALUES(?,?,?)",
                    (deployment_id, day,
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

    # ---- history of scans and settings (stage 3, reading the past) --------------------------

    @staticmethod
    def add_setting_hist(cur, deployment_id: str, day: int, criticality: int,
                         windows: list) -> None:
        cur.execute("INSERT INTO setting_hist(deployment_id,day,criticality,windows) "
                    "VALUES(?,?,?,?)",
                    (deployment_id, day, criticality,
                     json.dumps(windows, separators=(",", ":"))))

    @staticmethod
    def setting_at(cur, deployment_id: str, day: int):
        """The criticality and windows a deployment had at the end of `day`: its
        latest setting change on or before that day, or None when it had none yet."""
        r = Store.row(cur, "SELECT criticality, windows FROM setting_hist "
                           "WHERE deployment_id=? AND day<=? ORDER BY day DESC, rowid DESC "
                           "LIMIT 1", (deployment_id, day))
        if r:
            r["windows"] = json.loads(r["windows"])
        return r

    @staticmethod
    def add_scan_hist(cur, deployment_id: str, day: int, packages: list) -> None:
        """Seed one scan-history row directly (import of a document without history)."""
        cur.execute("INSERT INTO scan_hist(deployment_id,day,packages) VALUES(?,?,?)",
                    (deployment_id, day,
                     json.dumps(packages, separators=(",", ":"))))

    @staticmethod
    def running_at(cur, deployment_id: str, day: int):
        """What a deployment ran at the end of `day`: (scan_day, [(eco, package,
        version)]) of its latest scan on or before that day, or None when it had
        no scan yet by then."""
        r = Store.row(cur, "SELECT day, packages FROM scan_hist "
                           "WHERE deployment_id=? AND day<=? ORDER BY day DESC, rowid DESC "
                           "LIMIT 1", (deployment_id, day))
        if r is None:
            return None
        packages = [{"ecosystem": p.get("ecosystem", "plain"), "package": p["package"],
                     "version": p["version"]} for p in json.loads(r["packages"])]
        return r["day"], [(p["ecosystem"], p["package"], p["version"]) for p in packages]

    # ---- history of exposures (stage 3, reading the past) -----------------------------------

    @staticmethod
    def add_exposure_hist(cur, day: int, op: str, deployment_id: str, advisory_id: str,
                          ecosystem: str = None, package: str = None, version: str = None,
                          opened_day: int = None, fix_by: int = None) -> None:
        cur.execute("INSERT INTO exposure_hist(day,deployment_id,advisory_id,op,ecosystem,"
                    "package,version,opened_day,fix_by) VALUES(?,?,?,?,?,?,?,?,?)",
                    (day, deployment_id, advisory_id, op, ecosystem, package, version,
                     opened_day, fix_by))

    @staticmethod
    def exposures_at(cur, day: int) -> list:
        """The exposures open at the end of `day`: the change log folded over every
        event whose day is at most `day`, in event order, as rows in §9 order."""
        state = {}
        for r in Store.rows(cur, "SELECT deployment_id, advisory_id, op, ecosystem, package, "
                                 "version, opened_day, fix_by FROM exposure_hist "
                                 "WHERE day<=? ORDER BY rowid", (day,)):
            pair = (r["deployment_id"], r["advisory_id"])
            if r["op"] == "close":
                state.pop(pair, None)
            else:
                state[pair] = {"deployment_id": r["deployment_id"],
                               "advisory_id": r["advisory_id"],
                               "ecosystem": r["ecosystem"], "package": r["package"],
                               "version": r["version"], "opened_day": r["opened_day"],
                               "fix_by": r["fix_by"]}
        return [state[pair] for pair in sorted(state)]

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
    def releases_with_requires(cur, ecosystem: str, package: str) -> list:
        """[(version, day, requires)] of one package, version text as released."""
        out = []
        for r in Store.rows(cur, "SELECT version, day, requires FROM releases "
                                 "WHERE ecosystem=? AND package=?", (ecosystem, package)):
            out.append((r["version"], r["day"], json.loads(r["requires"])))
        return out

    @staticmethod
    def get_advisory(cur, advisory_id: str):
        r = Store.row(cur, "SELECT advisory_id, ecosystem, package, ranges, severity, "
                           "likelihood, published_day, exploited_day FROM advisories "
                           "WHERE advisory_id=?", (advisory_id,))
        if r:
            r["ranges"] = json.loads(r["ranges"])
        return r

    @staticmethod
    def advisories_for_package(cur, ecosystem: str, package: str) -> list:
        out = []
        for r in Store.rows(cur, "SELECT advisory_id, ranges, severity FROM advisories "
                                 "WHERE ecosystem=? AND package=?", (ecosystem, package)):
            out.append({"advisory_id": r["advisory_id"],
                        "ranges": json.loads(r["ranges"]),
                        "severity": r["severity"]})
        return out

    @staticmethod
    def add_advisory(cur, adv: dict) -> None:
        cur.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,"
                    "likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?,?)",
                    (adv["advisory_id"], adv["ecosystem"], adv["package"],
                     json.dumps(adv["ranges"], separators=(",", ":")),
                     adv["severity"], adv["likelihood"], adv["published_day"],
                     adv["exploited_day"]))

    @staticmethod
    def set_advisory_exploited(cur, advisory_id: str, day: int) -> None:
        cur.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
                    (day, advisory_id))

    # ---- exposures --------------------------------------------------------------------

    @staticmethod
    def open_exposures(cur, deployment_id=None, ecosystem=None) -> list:
        if deployment_id is not None:
            return Store.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                                   "version, opened_day, fix_by FROM exposures "
                                   "WHERE deployment_id=? ORDER BY advisory_id",
                              (deployment_id,))
        if ecosystem is not None:
            return Store.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                                   "version, opened_day, fix_by FROM exposures "
                                   "WHERE ecosystem=? ORDER BY deployment_id, advisory_id",
                              (ecosystem,))
        return Store.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                               "version, opened_day, fix_by FROM exposures "
                               "ORDER BY deployment_id, advisory_id")

    @staticmethod
    def open_exposure(cur, deployment_id: str, advisory_id: str):
        return Store.row(cur, "SELECT deployment_id, advisory_id, ecosystem, package, version, "
                              "opened_day, fix_by FROM exposures WHERE deployment_id=? "
                              "AND advisory_id=?", (deployment_id, advisory_id))

    @staticmethod
    def upsert_exposure(cur, deployment_id: str, advisory_id: str, ecosystem: str,
                        package: str, version: str, opened_day: int, fix_by: int) -> None:
        cur.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,"
                    "version,opened_day,fix_by) VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(deployment_id,advisory_id) DO UPDATE SET "
                    "ecosystem=excluded.ecosystem, package=excluded.package, "
                    "version=excluded.version",
                    (deployment_id, advisory_id, ecosystem, package, version,
                     opened_day, fix_by))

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
        for team in body["teams"]:
            cur.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",
                        (team["team_id"], team["token"]))
        for dep in body["deployments"]:
            cur.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) "
                        "VALUES(?,?,?,?)",
                        (dep["deployment_id"], dep["team_id"], dep["criticality"],
                         json.dumps(dep["windows"])))
            cls.add_setting_hist(cur, dep["deployment_id"], 0, dep["criticality"],
                                 dep["windows"])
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
                 "published_day": r["published_day"], "exploited_day": r["exploited_day"]}
                for r in cls.rows(cur, "SELECT * FROM advisories ORDER BY advisory_id")],
            "running": cls.rows(cur, "SELECT deployment_id, ecosystem, package, version "
                                     "FROM running ORDER BY deployment_id, ecosystem, package"),
            "last_scan": cls.rows(cur, "SELECT deployment_id, day FROM last_scan "
                                       "ORDER BY deployment_id"),
            "exposures": cls.rows(cur, "SELECT deployment_id, advisory_id, ecosystem, package, "
                                       "version, opened_day, fix_by FROM exposures "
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
            # stage 3, reading the past: the per-day history a restart cannot replay
            "scan_hist": [
                {"deployment_id": r["deployment_id"], "day": r["day"],
                 "packages": json.loads(r["packages"])}
                for r in cls.rows(cur, "SELECT * FROM scan_hist ORDER BY rowid")],
            "setting_hist": [
                {"deployment_id": r["deployment_id"], "day": r["day"],
                 "criticality": r["criticality"], "windows": json.loads(r["windows"])}
                for r in cls.rows(cur, "SELECT * FROM setting_hist ORDER BY rowid")],
            "exposure_hist": cls.rows(
                cur, "SELECT day, deployment_id, advisory_id, op, ecosystem, package, "
                     "version, opened_day, fix_by FROM exposure_hist ORDER BY rowid"),
        }

    @classmethod
    def apply_import(cls, cur, doc: dict) -> None:
        """Restore an exported document. Format 3 carries the per-day history, so
        `as_of` reads every day from 0. Formats 1 and 2 (stage-1 and stage-2
        exports) carry no history: their releases require nothing, the quarter
        continues from where the export left it, and the past before the import
        cannot be read back — `as_of_floor` rises to the highest day the document
        records, so anything earlier is refused."""
        cls.wipe(cur)
        floor = int(doc["highest_day"])
        cls.set_highest_day(cur, floor)
        history = doc.get("scan_hist") is not None
        if history:
            cls.set_as_of_floor(cur, 0)
        else:
            cls.set_as_of_floor(cur, floor)
        for t in doc["teams"]:
            cur.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
        for d in doc["deployments"]:
            cur.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) "
                        "VALUES(?,?,?,?)",
                        (d["deployment_id"], d["team_id"], d["criticality"],
                         json.dumps(d["windows"])))
            if not history:
                cls.add_setting_hist(cur, d["deployment_id"], floor, d["criticality"],
                                     d["windows"])
        for t in doc["active_tokens"]:
            cur.execute("INSERT INTO tokens(token,caller) VALUES(?,?)", (t["token"], t["caller"]))
        for t in doc["issued_tokens"]:
            cur.execute("INSERT INTO issued(token,caller) VALUES(?,?)", (t["token"], t["caller"]))
        for r in doc["releases"]:
            cls.add_release(cur, r.get("ecosystem", "plain"), r["package"], r["version"],
                            r["day"], r.get("requires"))
        for a in doc["advisories"]:
            cur.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,"
                        "likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?,?)",
                        (a["advisory_id"], a.get("ecosystem", "plain"), a["package"],
                         json.dumps(a["ranges"], separators=(",", ":")), a["severity"],
                         a["likelihood"], a["published_day"], a["exploited_day"]))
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
        if history:
            for row in doc["scan_hist"]:
                cls.add_scan_hist(cur, row["deployment_id"], row["day"], row["packages"])
            for row in doc["setting_hist"]:
                cls.add_setting_hist(cur, row["deployment_id"], row["day"],
                                     row["criticality"], row["windows"])
            for row in doc["exposure_hist"]:
                cls.add_exposure_hist(cur, row["day"], row["op"], row["deployment_id"],
                                      row["advisory_id"], row.get("ecosystem"),
                                      row.get("package"), row.get("version"),
                                      row.get("opened_day"), row.get("fix_by"))
        else:
            # Seed the history at the import so `as_of` can answer from the imported
            # state: what each deployment ran (as of its last scan) and its settings.
            for dep_id, packages in running_by_dep.items():
                cls.add_scan_hist(cur, dep_id, scanned.get(dep_id, floor), packages)
            for dep_id in scanned:
                if dep_id not in running_by_dep:
                    cls.add_scan_hist(cur, dep_id, scanned[dep_id], [])
            for e in doc["exposures"]:
                cls.add_exposure_hist(cur, floor, "open", e["deployment_id"], e["advisory_id"],
                                      e.get("ecosystem", "plain"), e["package"], e["version"],
                                      e["opened_day"], e["fix_by"])
        for e in doc["exposures"]:
            cur.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,"
                        "version,opened_day,fix_by) VALUES(?,?,?,?,?,?,?)",
                        (e["deployment_id"], e["advisory_id"], e.get("ecosystem", "plain"),
                         e["package"], e["version"], e["opened_day"], e["fix_by"]))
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
