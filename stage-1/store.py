"""Durable state for the Exposure stage-1 service.

All state lives in one SQLite database (stdlib `sqlite3`, so the image needs no
pip installs and runs with no outbound network). The database is the source of
truth: it is opened at start, every committed mutation is durable before the
response is sent, and a container restart (even SIGKILL) recovers from the write-
ahead log. Idempotency records live beside the effects they record, in the same
transaction, so a repeat is recognised before stale_time and after a restart.

WAL mode lets many readers run at once, so reads take a thread-local connection
and do not contend with each other (spec §2 allows 50 requests in flight, each
inside 1 s). Only writers serialise: one lock guards one write connection, and a
writer wraps its work in an explicit `BEGIN IMMEDIATE ... COMMIT` so a mutation
and its idempotency record commit atomically. A read runs inside its own short
`BEGIN ... COMMIT`, so the statements of one request agree on a single snapshot
and a reader never blocks a writer. WAL + synchronous=NORMAL keeps commits fast
while still surviving a process kill, which is the restart the checks exercise.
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
CREATE TABLE IF NOT EXISTS releases (
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    day     INTEGER NOT NULL,
    PRIMARY KEY (package, version)
);
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id   TEXT PRIMARY KEY,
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
    package       TEXT NOT NULL,
    version       TEXT NOT NULL,
    PRIMARY KEY (deployment_id, package)
);
CREATE TABLE IF NOT EXISTS last_scan (
    deployment_id TEXT PRIMARY KEY,
    day           INTEGER NOT NULL
);
-- open exposures only; a closed-then-reopened exposure is a fresh row
CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL,
    advisory_id   TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_running_package ON running (package);
CREATE INDEX IF NOT EXISTS idx_advisories_package ON advisories (package);
CREATE INDEX IF NOT EXISTS idx_exposures_order ON exposures (deployment_id, advisory_id);
"""

# Bumped whenever the on-disk/export shape changes; import refuses anything else.
STATE_FORMAT = 1

# Tables wiped by reset/import, in an order that is safe for FK-less deletes.
_TABLES = ("meta", "teams", "tokens", "issued", "deployments", "releases",
           "advisories", "running", "last_scan", "exposures", "plans", "idempotency")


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
        """A concurrent read: this thread's connection, one consistent snapshot.

        WAL lets any number of readers proceed at once and never blocks a writer,
        so this takes no lock; the `BEGIN ... COMMIT` only makes the statements of
        one request agree on a single point-in-time view.
        """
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
    def running_packages(cur, deployment_id: str) -> dict:
        return {r["package"]: r["version"] for r in Store.rows(
            cur, "SELECT package, version FROM running WHERE deployment_id=?", (deployment_id,))}

    @staticmethod
    def last_scan_day(cur, deployment_id: str):
        r = Store.row(cur, "SELECT day FROM last_scan WHERE deployment_id=?", (deployment_id,))
        return r["day"] if r else None

    @staticmethod
    def set_running(cur, deployment_id: str, packages: dict, day: int) -> None:
        cur.execute("DELETE FROM running WHERE deployment_id=?", (deployment_id,))
        cur.executemany("INSERT INTO running(deployment_id,package,version) VALUES(?,?,?)",
                        [(deployment_id, p, v) for p, v in packages.items()])
        cur.execute("INSERT INTO last_scan(deployment_id,day) VALUES(?,?) "
                    "ON CONFLICT(deployment_id) DO UPDATE SET day=excluded.day",
                    (deployment_id, day))

    @staticmethod
    def deployments_running(cur, package: str) -> list:
        return Store.rows(cur, "SELECT deployment_id, version FROM running WHERE package=?",
                          (package,))

    @staticmethod
    def all_deployments(cur) -> list:
        return Store.rows(cur, "SELECT deployment_id, team_id, criticality, windows "
                               "FROM deployments ORDER BY deployment_id")

    # ---- releases / advisories --------------------------------------------------------

    @staticmethod
    def release_exists(cur, package: str, version: str) -> bool:
        return Store.row(cur, "SELECT 1 AS x FROM releases WHERE package=? AND version=?",
                         (package, version)) is not None

    @staticmethod
    def add_release(cur, package: str, version: str, day: int) -> None:
        cur.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)",
                    (package, version, day))

    @staticmethod
    def releases_for(cur, package: str) -> list:
        return [(r["version"], r["day"]) for r in Store.rows(
            cur, "SELECT version, day FROM releases WHERE package=? ORDER BY version",
            (package,))]

    @staticmethod
    def get_advisory(cur, advisory_id: str):
        r = Store.row(cur, "SELECT advisory_id, package, ranges, severity, likelihood, "
                           "published_day, exploited_day FROM advisories WHERE advisory_id=?",
                      (advisory_id,))
        if r:
            r["ranges"] = json.loads(r["ranges"])
        return r

    @staticmethod
    def advisories_for_package(cur, package: str) -> list:
        out = []
        for r in Store.rows(cur, "SELECT advisory_id, ranges, severity FROM advisories "
                                 "WHERE package=?", (package,)):
            out.append({"advisory_id": r["advisory_id"],
                        "ranges": json.loads(r["ranges"]),
                        "severity": r["severity"]})
        return out

    @staticmethod
    def add_advisory(cur, adv: dict) -> None:
        cur.execute("INSERT INTO advisories(advisory_id,package,ranges,severity,likelihood,"
                    "published_day,exploited_day) VALUES(?,?,?,?,?,?,?)",
                    (adv["advisory_id"], adv["package"],
                     json.dumps(adv["ranges"], separators=(",", ":")),
                     adv["severity"], adv["likelihood"], adv["published_day"],
                     adv["exploited_day"]))

    @staticmethod
    def set_advisory_exploited(cur, advisory_id: str, day: int) -> None:
        cur.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
                    (day, advisory_id))

    # ---- exposures --------------------------------------------------------------------

    @staticmethod
    def open_exposures(cur, deployment_id=None) -> list:
        if deployment_id is None:
            return Store.rows(cur, "SELECT deployment_id, advisory_id, package, version, "
                                   "opened_day, fix_by FROM exposures "
                                   "ORDER BY deployment_id, advisory_id")
        return Store.rows(cur, "SELECT deployment_id, advisory_id, package, version, "
                               "opened_day, fix_by FROM exposures WHERE deployment_id=? "
                               "ORDER BY advisory_id", (deployment_id,))

    @staticmethod
    def open_exposure(cur, deployment_id: str, advisory_id: str):
        return Store.row(cur, "SELECT deployment_id, advisory_id, package, version, "
                              "opened_day, fix_by FROM exposures WHERE deployment_id=? "
                              "AND advisory_id=?", (deployment_id, advisory_id))

    @staticmethod
    def upsert_exposure(cur, deployment_id: str, advisory_id: str, package: str,
                        version: str, opened_day: int, fix_by: int) -> None:
        cur.execute("INSERT INTO exposures(deployment_id,advisory_id,package,version,"
                    "opened_day,fix_by) VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(deployment_id,advisory_id) DO UPDATE SET "
                    "package=excluded.package, version=excluded.version",
                    (deployment_id, advisory_id, package, version, opened_day, fix_by))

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
        for team in body["teams"]:
            cur.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",
                        (team["team_id"], team["token"]))
        for dep in body["deployments"]:
            cur.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) "
                        "VALUES(?,?,?,?)",
                        (dep["deployment_id"], dep["team_id"], dep["criticality"],
                         json.dumps(dep["windows"])))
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
            "releases": cls.rows(cur, "SELECT package, version, day FROM releases "
                                      "ORDER BY package, version"),
            "advisories": [
                {"advisory_id": r["advisory_id"], "package": r["package"],
                 "ranges": json.loads(r["ranges"]), "severity": r["severity"],
                 "likelihood": r["likelihood"], "published_day": r["published_day"],
                 "exploited_day": r["exploited_day"]}
                for r in cls.rows(cur, "SELECT * FROM advisories ORDER BY advisory_id")],
            "running": cls.rows(cur, "SELECT deployment_id, package, version FROM running "
                                     "ORDER BY deployment_id, package"),
            "last_scan": cls.rows(cur, "SELECT deployment_id, day FROM last_scan "
                                       "ORDER BY deployment_id"),
            "exposures": cls.rows(cur, "SELECT deployment_id, advisory_id, package, version, "
                                       "opened_day, fix_by FROM exposures "
                                       "ORDER BY deployment_id, advisory_id"),
            "plans": [
                {"day": r["day"], "slots": r["slots"], "upgrades": json.loads(r["upgrades"])}
                for r in cls.rows(cur, "SELECT * FROM plans ORDER BY day")],
            "idempotency": cls.rows(cur, "SELECT caller, key, path, body_hash, status, body "
                                         "FROM idempotency ORDER BY caller, key"),
        }

    @classmethod
    def apply_import(cls, cur, doc: dict) -> None:
        cls.wipe(cur)
        cls.set_highest_day(cur, int(doc["highest_day"]))
        for t in doc["teams"]:
            cur.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
        for d in doc["deployments"]:
            cur.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) "
                        "VALUES(?,?,?,?)",
                        (d["deployment_id"], d["team_id"], d["criticality"],
                         json.dumps(d["windows"])))
        for t in doc["active_tokens"]:
            cur.execute("INSERT INTO tokens(token,caller) VALUES(?,?)", (t["token"], t["caller"]))
        for t in doc["issued_tokens"]:
            cur.execute("INSERT INTO issued(token,caller) VALUES(?,?)", (t["token"], t["caller"]))
        for r in doc["releases"]:
            cur.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)",
                        (r["package"], r["version"], r["day"]))
        for a in doc["advisories"]:
            cur.execute("INSERT INTO advisories(advisory_id,package,ranges,severity,likelihood,"
                        "published_day,exploited_day) VALUES(?,?,?,?,?,?,?)",
                        (a["advisory_id"], a["package"],
                         json.dumps(a["ranges"], separators=(",", ":")), a["severity"],
                         a["likelihood"], a["published_day"], a["exploited_day"]))
        for r in doc["running"]:
            cur.execute("INSERT INTO running(deployment_id,package,version) VALUES(?,?,?)",
                        (r["deployment_id"], r["package"], r["version"]))
        for r in doc["last_scan"]:
            cur.execute("INSERT INTO last_scan(deployment_id,day) VALUES(?,?)",
                        (r["deployment_id"], r["day"]))
        for e in doc["exposures"]:
            cur.execute("INSERT INTO exposures(deployment_id,advisory_id,package,version,"
                        "opened_day,fix_by) VALUES(?,?,?,?,?,?)",
                        (e["deployment_id"], e["advisory_id"], e["package"], e["version"],
                         e["opened_day"], e["fix_by"]))
        for p in doc["plans"]:
            cur.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",
                        (p["day"], p["slots"], json.dumps(p["upgrades"], separators=(",", ":"))))
        for i in doc["idempotency"]:
            cur.execute("INSERT INTO idempotency(caller,key,path,body_hash,status,body) "
                        "VALUES(?,?,?,?,?,?)",
                        (i["caller"], i["key"], i["path"], i["body_hash"], i["status"], i["body"]))
