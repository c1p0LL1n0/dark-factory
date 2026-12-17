"""Request handling for the Exposure stage-1 service.

Implements the stage-1 contract (stage-1.md) exactly: the runtime contract (§4),
callers and tokens (§5), releases (§6), advisories (§7), deployments and scans
(§8), exposures (§9), plans (§10), risk and summary (§11), retries/idempotency
(§12), state transfer (§13) and the starting planning policy (§14).

Every request is checked in the spec's order — token, what the caller may do, the
ids in the path, the body, idempotency keys, stale_time, then the state the request
needs — and the first failure is the response. Mutations and their idempotency
records commit atomically so an acknowledged response stays true across a restart.
"""
from __future__ import annotations

import hashlib
import json

import domain
from store import Store


class ApiError(Exception):
    """A spec'd failure: an HTTP status and an `error.code`."""

    def __init__(self, status: int, code: str, message: str | None = None):
        super().__init__(f"{status} {code}")
        self.status = status
        self.code = code
        self.message = message or code

    def body(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def error_body(code: str) -> dict:
    return {"error": {"code": code, "message": code}}


# --- validation helpers ---------------------------------------------------------------

def bad():
    raise ApiError(422, "validation_failed")


def check_object(obj, allowed, required=()):
    """obj must be a dict whose keys are all in `allowed` and that has `required`."""
    if not isinstance(obj, dict):
        bad()
    for key in obj:
        if key not in allowed:
            bad()
    for key in required:
        if key not in obj:
            bad()


def need_int(value, lo=None, hi=None):
    if not domain.is_int(value):
        bad()
    if lo is not None and value < lo:
        bad()
    if hi is not None and value > hi:
        bad()
    return value


def need_day(value):
    return need_int(value, lo=0)


def need_version(value):
    if not domain.is_version(value):
        bad()
    return value


def need_package(value):
    if not domain.is_package(value):
        bad()
    return value


def need_id(value):
    if not domain.is_id(value):
        bad()
    return value


def need_token_str(value):
    if not isinstance(value, str) or not value:
        bad()
    return value


def need_windows(value):
    if not isinstance(value, list) or not value:
        bad()
    seen = set()
    for w in value:
        need_int(w, lo=0, hi=6)
        if w in seen:
            bad()
        seen.add(w)
    return value


def need_ranges(value):
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        bad()
    out = []
    for r in value:
        check_object(r, {"introduced", "fixed"}, ("introduced", "fixed"))
        intro, fixed = r["introduced"], r["fixed"]
        if intro is not None:
            need_version(intro)
        if fixed is not None:
            need_version(fixed)
        if intro is not None and fixed is not None and not domain.version_lt(intro, fixed):
            bad()
        out.append({"introduced": intro, "fixed": fixed})
    return out


def hash_body(body) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Service:
    """Stateless request handler over a durable `Store`."""

    def __init__(self, store: Store):
        self.store = store

    # ---- dispatch ---------------------------------------------------------------------

    def handle(self, method, path, query, headers, raw_body):
        """Route one request; returns (status, body) where body is dict | str | None."""
        seg = [s for s in path.split("/") if s]
        key = (method, tuple(seg))

        if key == ("GET", ("health",)):
            return self.health()
        if key == ("POST", ("_test", "reset")):
            return self.reset(raw_body)
        if key == ("GET", ("_test", "export")):
            return self.export()
        if key == ("POST", ("_test", "import")):
            return self.do_import(raw_body)
        if key == ("POST", ("tokens",)):
            return self.tokens(headers, raw_body)
        if key == ("POST", ("releases",)):
            return self.releases(headers, raw_body)
        if key == ("POST", ("advisories",)):
            return self.advisories(headers, raw_body)
        if len(seg) == 3 and seg[0] == "advisories" and seg[2] == "exploited":
            return self.exploited(headers, raw_body, seg[1])
        if len(seg) == 2 and seg[0] == "advisories":
            return self.get_advisory(headers, seg[1])
        if len(seg) == 3 and seg[0] == "deployments" and seg[2] == "scans":
            return self.scan(headers, raw_body, seg[1])
        if len(seg) == 3 and seg[0] == "deployments" and seg[2] == "changes":
            return self.change(headers, raw_body, seg[1])
        if len(seg) == 2 and seg[0] == "deployments":
            return self.get_deployment(headers, seg[1])
        if key == ("GET", ("exposures",)):
            return self.exposures(headers, query)
        if key == ("POST", ("plans",)):
            return self.plans(headers, raw_body)
        if key == ("GET", ("summary",)):
            return self.summary(headers)
        raise ApiError(404, "not_found")

    # ---- no-auth endpoints -------------------------------------------------------------

    def health(self):
        return 200, {"status": "ok"}

    def reset(self, raw_body):
        body = self.parse_object(raw_body)
        self.validate_reset(body)
        with self.store.writing() as cur:
            Store.apply_reset(cur, body)
        return 204, None

    def export(self):
        with self.store.reading() as cur:
            doc = Store.export(cur)
        return 200, doc

    def do_import(self, raw_body):
        body = self.parse_object(raw_body)
        self.validate_import(body)
        with self.store.writing() as cur:
            Store.apply_import(cur, body)
        return 204, None

    # ---- auth --------------------------------------------------------------------------

    def authenticate(self, headers) -> str:
        auth = headers.get("authorization")
        if not auth:
            raise ApiError(401, "unauthenticated")
        parts = auth.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            raise ApiError(401, "unauthenticated")
        with self.store.reading() as cur:
            caller = Store.caller_of(cur, parts[1])
        if caller is None:
            raise ApiError(401, "unauthenticated")
        return caller

    @staticmethod
    def require_role(caller, *roles):
        if caller not in roles:
            raise ApiError(403, "forbidden")

    def parse_object(self, raw_body) -> dict:
        if not raw_body:
            bad()
        try:
            obj = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            bad()
        if not isinstance(obj, dict):
            bad()
        return obj

    @staticmethod
    def idempotency_key(headers) -> str:
        key = headers.get("idempotency-key")
        if key is None or not (1 <= len(key) <= 200):
            raise ApiError(422, "validation_failed")
        return key

    # ---- idempotent POST pipeline (§12) --------------------------------------------------

    def idempotent_post(self, headers, path, body, process):
        """Run `process` once, caching its response under (caller is resolved by caller).

        `process(cur, body)` returns (status, body_dict) for every outcome, including
        refusals, so a repeat replays the first response and never re-applies an effect.
        """
        caller = process.caller  # set by the wrapping handler
        key = self.idempotency_key(headers)
        body_hash = hash_body(body)
        with self.store.writing() as cur:
            rec = Store.idempotency_get(cur, caller, key)
            if rec is not None:
                if rec["path"] == path and rec["body_hash"] == body_hash:
                    return rec["status"], rec["body"]
                raise ApiError(409, "idempotency_key_reuse")
            status, body_dict = process.fn(cur, body)
            body_str = json.dumps(body_dict)
            Store.idempotency_put(cur, caller, key, path, body_hash, status, body_str)
            if status in (200, 201):
                day = body.get("day")
                if day is not None:
                    Store.bump_highest_day(cur, day)
            return status, body_str

    # ---- POST /tokens (§5) ----------------------------------------------------------------

    def tokens(self, headers, raw_body):
        caller = self.authenticate(headers)
        self.require_role(caller, "ops")
        body = self.parse_object(raw_body)
        self.validate_tokens(body)
        return self.idempotent_post(headers, "/tokens", body,
                                    _Bound(self._process_tokens, caller))

    def validate_tokens(self, body):
        check_object(body, {"role", "team_id", "token", "day"}, ("token", "day"))
        has_role, has_team = "role" in body, "team_id" in body
        if has_role == has_team:  # exactly one of role / team_id
            bad()
        need_day(body["day"])
        need_token_str(body["token"])
        if has_role:
            if body["role"] not in ("feed", "scanner"):
                bad()
        else:
            need_id(body["team_id"])

    def _process_tokens(self, cur, body):
        day = need_day(body["day"])
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        new_token = body["token"]
        if Store.token_issued(cur, new_token):
            return 409, error_body("token_taken")
        if "role" in body:
            target = body["role"]
            caller = target
            view = {"role": target, "day": day}
        else:
            team_id = body["team_id"]
            if not Store.team_exists(cur, team_id):
                return 404, error_body("not_found")
            caller = f"team:{team_id}"
            view = {"team_id": team_id, "day": day}
        old = Store.row(cur, "SELECT token FROM tokens WHERE caller=?", (caller,))
        Store.rotate_token(cur, caller, old["token"] if old else None, new_token)
        return 200, {"token": view}

    # ---- POST /releases (§6) ---------------------------------------------------------------

    def releases(self, headers, raw_body):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        body = self.parse_object(raw_body)
        check_object(body, {"package", "version", "day"}, ("package", "version", "day"))
        need_package(body["package"])
        need_version(body["version"])
        need_day(body["day"])
        return self.idempotent_post(headers, "/releases", body,
                                    _Bound(self._process_release, caller))

    def _process_release(self, cur, body):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        package, version = body["package"], body["version"]
        if Store.release_exists(cur, package, version):
            return 409, error_body("already_released")
        Store.add_release(cur, package, version, day)
        return 201, {"release": {"package": package, "version": version, "day": day}}

    # ---- POST /advisories and /exploited (§7) ----------------------------------------------

    def advisories(self, headers, raw_body):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        body = self.parse_object(raw_body)
        check_object(body, {"advisory_id", "package", "ranges", "severity", "likelihood",
                            "day"}, ("advisory_id", "package", "ranges", "severity",
                                     "likelihood", "day"))
        need_id(body["advisory_id"])
        need_package(body["package"])
        body["ranges"] = need_ranges(body["ranges"])
        need_int(body["severity"], lo=0, hi=100)
        need_int(body["likelihood"], lo=0, hi=1000)
        need_day(body["day"])
        return self.idempotent_post(headers, "/advisories", body,
                                    _Bound(self._process_advisory, caller))

    def _process_advisory(self, cur, body):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        advisory_id = body["advisory_id"]
        if Store.get_advisory(cur, advisory_id) is not None:
            return 409, error_body("already_exists")
        adv = {"advisory_id": advisory_id, "package": body["package"],
               "ranges": body["ranges"], "severity": body["severity"],
               "likelihood": body["likelihood"], "published_day": day,
               "exploited_day": None}
        Store.add_advisory(cur, adv)
        self._open_for_advisory(cur, adv, day)
        return 201, {"advisory": self._advisory_view(adv)}

    def exploited(self, headers, raw_body, advisory_id):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        # path id exists (§4 order: ids before body)
        with self.store.reading() as cur:
            if Store.get_advisory(cur, advisory_id) is None:
                raise ApiError(404, "not_found")
        body = self.parse_object(raw_body)
        check_object(body, {"day"}, ("day",))
        need_day(body["day"])
        return self.idempotent_post(headers, f"/advisories/{advisory_id}/exploited", body,
                                    _Bound(self._process_exploited, caller, advisory_id))

    def _process_exploited(self, cur, body, advisory_id):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        adv = Store.get_advisory(cur, advisory_id)
        if adv is None:
            return 404, error_body("not_found")
        if adv["exploited_day"] is not None:
            return 409, error_body("already_exploited")
        Store.set_advisory_exploited(cur, advisory_id, day)
        adv["exploited_day"] = day
        return 200, {"advisory": self._advisory_view(adv)}

    def get_advisory(self, headers, advisory_id):
        caller = self.authenticate(headers)
        self.require_role(caller, "ops")
        with self.store.reading() as cur:
            adv = Store.get_advisory(cur, advisory_id)
        if adv is None:
            raise ApiError(404, "not_found")
        return 200, {"advisory": self._advisory_view(adv)}

    @staticmethod
    def _advisory_view(adv) -> dict:
        return {"advisory_id": adv["advisory_id"], "package": adv["package"],
                "ranges": adv["ranges"], "severity": adv["severity"],
                "likelihood": adv["likelihood"], "published_day": adv["published_day"],
                "exploited_day": adv["exploited_day"]}

    # ---- POST /deployments/{id}/scans and /changes (§8) --------------------------------------

    def scan(self, headers, raw_body, deployment_id):
        caller = self.authenticate(headers)
        self.require_role(caller, "scanner")
        with self.store.reading() as cur:
            if Store.get_deployment(cur, deployment_id) is None:
                raise ApiError(404, "not_found")
        body = self.parse_object(raw_body)
        check_object(body, {"day", "packages"}, ("day", "packages"))
        need_day(body["day"])
        packages = body["packages"]
        if not isinstance(packages, list):
            bad()
        seen = set()
        for entry in packages:
            check_object(entry, {"package", "version"}, ("package", "version"))
            need_package(entry["package"])
            need_version(entry["version"])
            if entry["package"] in seen:
                bad()
            seen.add(entry["package"])
        return self.idempotent_post(headers, f"/deployments/{deployment_id}/scans", body,
                                    _Bound(self._process_scan, caller, deployment_id))

    def _process_scan(self, cur, body, deployment_id):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        for entry in body["packages"]:
            if not Store.release_exists(cur, entry["package"], entry["version"]):
                return 409, error_body("unknown_release")
        running = {e["package"]: e["version"] for e in body["packages"]}
        Store.set_running(cur, deployment_id, running, day)
        self._recompute_exposures(cur, deployment_id, day)
        return 200, self._deployment_view(cur, deployment_id)

    def change(self, headers, raw_body, deployment_id):
        caller = self.authenticate(headers)
        self.require_role(caller, "ops")
        with self.store.reading() as cur:
            if Store.get_deployment(cur, deployment_id) is None:
                raise ApiError(404, "not_found")
        body = self.parse_object(raw_body)
        check_object(body, {"day", "criticality", "windows"}, ("day",))
        if "criticality" not in body and "windows" not in body:
            bad()
        need_day(body["day"])
        if "criticality" in body:
            need_int(body["criticality"], lo=1, hi=5)
        if "windows" in body:
            need_windows(body["windows"])
        return self.idempotent_post(headers, f"/deployments/{deployment_id}/changes", body,
                                    _Bound(self._process_change, caller, deployment_id))

    def _process_change(self, cur, body, deployment_id):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        if "criticality" in body:
            cur.execute("UPDATE deployments SET criticality=? WHERE deployment_id=?",
                        (body["criticality"], deployment_id))
        if "windows" in body:
            cur.execute("UPDATE deployments SET windows=? WHERE deployment_id=?",
                        (json.dumps(body["windows"]), deployment_id))
        return 200, self._deployment_view(cur, deployment_id)

    def get_deployment(self, headers, deployment_id):
        caller = self.authenticate(headers)
        is_team = caller.startswith("team:")
        if not is_team and caller != "ops":
            raise ApiError(403, "forbidden")
        with self.store.reading() as cur:
            dep = Store.get_deployment(cur, deployment_id)
            if dep is None:
                raise ApiError(404, "not_found")
            if is_team and dep["team_id"] != caller[len("team:"):]:
                raise ApiError(404, "not_found")  # another team's is 404, not 403
            return 200, self._deployment_view(cur, deployment_id)

    def _deployment_view(self, cur, deployment_id) -> dict:
        dep = Store.get_deployment(cur, deployment_id)
        running = Store.running_packages(cur, deployment_id)
        return {"deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": json.loads(dep["windows"]),
            "packages": [{"package": p, "version": v} for p, v in sorted(running.items())],
            "last_scan_day": Store.last_scan_day(cur, deployment_id),
        }}

    # ---- exposures lifecycle ---------------------------------------------------------------

    def _recompute_exposures(self, cur, deployment_id, day):
        """Open/close this deployment's exposures to match what it runs (§1 rules 1-2, §9)."""
        running = Store.running_packages(cur, deployment_id)
        current = {e["advisory_id"] for e in Store.open_exposures(cur, deployment_id)}
        holding = {}
        for package, version in running.items():
            for adv in Store.advisories_for_package(cur, package):
                if domain.inside(version, adv["ranges"]):
                    holding[adv["advisory_id"]] = (package, version, adv["severity"])
        for advisory_id in current:
            if advisory_id not in holding:
                Store.delete_exposure(cur, deployment_id, advisory_id)
        for advisory_id, (package, version, severity) in holding.items():
            if advisory_id in current:
                cur.execute("UPDATE exposures SET version=?, package=? "
                            "WHERE deployment_id=? AND advisory_id=?",
                            (version, package, deployment_id, advisory_id))
            else:
                Store.upsert_exposure(cur, deployment_id, advisory_id, package, version,
                                      day, domain.fix_by(day, severity))

    def _open_for_advisory(self, cur, adv, day):
        """A publication opens exposures for deployments already running its package (§9)."""
        for row in Store.deployments_running(cur, adv["package"]):
            version = row["version"]
            if domain.inside(version, adv["ranges"]):
                if Store.open_exposure(cur, row["deployment_id"], adv["advisory_id"]) is None:
                    Store.upsert_exposure(cur, row["deployment_id"], adv["advisory_id"],
                                          adv["package"], version, day,
                                          domain.fix_by(day, adv["severity"]))

    # ---- GET /exposures (§9) ------------------------------------------------------------------

    def exposures(self, headers, query):
        caller = self.authenticate(headers)
        is_team = caller.startswith("team:")
        if not is_team and caller != "ops":
            raise ApiError(403, "forbidden")
        team_id = caller[len("team:"):] if is_team else None

        deployment_id = query.get("deployment_id")
        limit = self._query_limit(query)
        after = self._query_after(query)

        with self.store.reading() as cur:
            if deployment_id is not None:
                dep = Store.get_deployment(cur, deployment_id)
                if dep is None:
                    raise ApiError(404, "not_found")
                if team_id is not None and dep["team_id"] != team_id:
                    raise ApiError(404, "not_found")
                rows = Store.open_exposures(cur, deployment_id)
            elif team_id is not None:
                owners = {d["deployment_id"]: d["team_id"] for d in Store.all_deployments(cur)}
                rows = [e for e in Store.open_exposures(cur)
                        if owners.get(e["deployment_id"]) == team_id]
            else:
                rows = Store.open_exposures(cur)

            if after is not None:
                rows = [e for e in rows
                        if (e["deployment_id"], e["advisory_id"]) > after]

            has_more = len(rows) > limit
            page = rows[:limit]

            highest = Store.highest_day(cur)
            exploited = {r["advisory_id"]: r["exploited_day"] for r in Store.rows(
                cur, "SELECT advisory_id, exploited_day FROM advisories")}
            out = []
            for e in page:
                out.append({"deployment_id": e["deployment_id"],
                            "advisory_id": e["advisory_id"],
                            "package": e["package"], "version": e["version"],
                            "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                            "exploited": exploited.get(e["advisory_id"]) is not None,
                            "overdue": highest > e["fix_by"]})
        return 200, {"exposures": out, "has_more": has_more}

    @staticmethod
    def _query_limit(query) -> int:
        raw = query.get("limit")
        if raw is None:
            return 100
        try:
            limit = int(raw)
        except (TypeError, ValueError):
            bad()
        if not (1 <= limit <= 500):
            bad()
        return limit

    @staticmethod
    def _query_after(query):
        raw = query.get("after")
        if raw is None:
            return None
        parts = raw.split("/")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            bad()
        return (parts[0], parts[1])

    # ---- POST /plans (§10, §14) ------------------------------------------------------------------

    def plans(self, headers, raw_body):
        caller = self.authenticate(headers)
        self.require_role(caller, "ops")
        body = self.parse_object(raw_body)
        check_object(body, {"day", "slots"}, ("day", "slots"))
        need_day(body["day"])
        need_int(body["slots"], lo=0, hi=1000)
        return self.idempotent_post(headers, "/plans", body,
                                    _Bound(self._process_plan, caller))

    def _process_plan(self, cur, body):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        slots = body["slots"]
        if Store.plan_for_day(cur, day) is not None:
            return 409, error_body("already_planned")
        upgrades = self._compute_plan(cur, day, slots)
        Store.add_plan(cur, day, slots, upgrades)
        return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    def _compute_plan(self, cur, day, slots) -> list:
        """The §14 starting policy: rank closable open exposures by weight, take greedily."""
        deps = {d["deployment_id"]: d for d in Store.all_deployments(cur)}
        advs = {}
        for r in Store.rows(cur, "SELECT advisory_id, ranges, severity, exploited_day "
                                 "FROM advisories"):
            advs[r["advisory_id"]] = {"ranges": json.loads(r["ranges"]),
                                      "severity": r["severity"],
                                      "exploited_day": r["exploited_day"]}
        releases = {}

        def rels(package):
            if package not in releases:
                releases[package] = [v for v, _ in Store.releases_for(cur, package)]
            return releases[package]

        candidates = []
        for e in Store.open_exposures(cur):
            dep = deps.get(e["deployment_id"])
            if dep is None:
                continue
            if (day % 7) not in json.loads(dep["windows"]):
                continue
            adv = advs.get(e["advisory_id"])
            if adv is None:
                continue
            running = e["version"]
            closers = [v for v in rels(e["package"])
                       if domain.version_lt(running, v) and not domain.inside(v, adv["ranges"])]
            if not closers:
                continue
            target = min(closers, key=domain.version_key)
            weight = domain.weight(dep["criticality"], adv["severity"], adv["exploited_day"],
                                   day, e["fix_by"])
            candidates.append((weight, e["deployment_id"], e["advisory_id"],
                               e["package"], target))

        candidates.sort(key=lambda c: (-c[0], c[1], c[2]))
        upgrades, done = [], set()
        for _weight, dep_id, _adv_id, package, target in candidates:
            if len(upgrades) >= slots:
                break
            pair = (dep_id, package)
            if pair in done:
                continue
            upgrades.append({"deployment_id": dep_id, "package": package, "version": target})
            done.add(pair)
        return upgrades

    # ---- GET /summary (§11) ----------------------------------------------------------------------

    def summary(self, headers):
        caller = self.authenticate(headers)
        self.require_role(caller, "ops")
        with self.store.reading() as cur:
            highest = Store.highest_day(cur)
            crit = {d["deployment_id"]: d["criticality"] for d in Store.all_deployments(cur)}
            advs = {r["advisory_id"]: r for r in Store.rows(
                cur, "SELECT advisory_id, severity, exploited_day FROM advisories")}
            open_exposures = Store.open_exposures(cur)
            risk = overdue = exploited_open = 0
            for e in open_exposures:
                adv = advs.get(e["advisory_id"])
                if adv is None:
                    continue
                if adv["exploited_day"] is not None:
                    exploited_open += 1
                if highest > e["fix_by"]:
                    overdue += 1
                risk += domain.weight(crit.get(e["deployment_id"], 0), adv["severity"],
                                      adv["exploited_day"], highest, e["fix_by"])
            return 200, {"day": highest, "open_exposures": len(open_exposures),
                         "overdue": overdue, "exploited_open": exploited_open, "risk": risk}

    # ---- reset / import validation ----------------------------------------------------------------

    def validate_reset(self, body):
        check_object(body, {"teams", "deployments", "feed_token", "scanner_token",
                            "ops_token"}, ("teams", "deployments", "feed_token",
                                           "scanner_token", "ops_token"))
        teams = body["teams"]
        if not isinstance(teams, list):
            bad()
        team_ids, tokens = set(), set()
        for t in teams:
            check_object(t, {"team_id", "token"}, ("team_id", "token"))
            tid = need_id(t["team_id"])
            tok = need_token_str(t["token"])
            if tid in team_ids or tok in tokens:
                bad()
            team_ids.add(tid)
            tokens.add(tok)
        deps = body["deployments"]
        if not isinstance(deps, list):
            bad()
        dep_ids = set()
        for d in deps:
            check_object(d, {"deployment_id", "team_id", "criticality", "windows"},
                         ("deployment_id", "team_id", "criticality", "windows"))
            did = need_id(d["deployment_id"])
            if did in dep_ids:
                bad()
            dep_ids.add(did)
            if d["team_id"] not in team_ids:
                bad()
            need_int(d["criticality"], lo=1, hi=5)
            need_windows(d["windows"])
        for field in ("feed_token", "scanner_token", "ops_token"):
            tok = need_token_str(body[field])
            if tok in tokens:
                bad()
            tokens.add(tok)

    def validate_import(self, doc):
        """An import must be a document this service produced, well-formed and complete."""
        if doc.get("exposure_state") != 1:
            bad()
        required = {"exposure_state", "highest_day", "teams", "deployments", "active_tokens",
                    "issued_tokens", "releases", "advisories", "running", "last_scan",
                    "exposures", "plans", "idempotency"}
        if not required <= set(doc):
            bad()
        if not domain.is_int(doc["highest_day"]) or doc["highest_day"] < 0:
            bad()
        for field in ("teams", "deployments", "active_tokens", "issued_tokens", "releases",
                      "advisories", "running", "last_scan", "exposures", "plans",
                      "idempotency"):
            if not isinstance(doc[field], list):
                bad()
        for t in doc["teams"]:
            check_object(t, {"team_id", "token"}, ("team_id", "token"))
            need_id(t["team_id"])
            need_token_str(t["token"])
        for d in doc["deployments"]:
            check_object(d, {"deployment_id", "team_id", "criticality", "windows"},
                         ("deployment_id", "team_id", "criticality", "windows"))
            need_id(d["deployment_id"])
            need_id(d["team_id"])
            need_int(d["criticality"], lo=1, hi=5)
            if not isinstance(d["windows"], list) or not d["windows"]:
                bad()
        for r in doc["releases"]:
            check_object(r, {"package", "version", "day"}, ("package", "version", "day"))
            need_package(r["package"])
            need_version(r["version"])
            need_day(r["day"])
        for a in doc["advisories"]:
            check_object(a, {"advisory_id", "package", "ranges", "severity", "likelihood",
                             "published_day", "exploited_day"},
                         ("advisory_id", "package", "ranges", "severity", "likelihood",
                          "published_day", "exploited_day"))
            need_id(a["advisory_id"])
            need_package(a["package"])
            need_ranges(a["ranges"])
            need_int(a["severity"], lo=0, hi=100)
            need_int(a["likelihood"], lo=0, hi=1000)
            need_day(a["published_day"])
            if a["exploited_day"] is not None:
                need_day(a["exploited_day"])
        for e in doc["exposures"]:
            check_object(e, {"deployment_id", "advisory_id", "package", "version",
                             "opened_day", "fix_by"},
                         ("deployment_id", "advisory_id", "package", "version",
                          "opened_day", "fix_by"))
            need_id(e["deployment_id"])
            need_id(e["advisory_id"])
            need_package(e["package"])
            need_version(e["version"])
            need_day(e["opened_day"])
            need_int(e["fix_by"])
        for p in doc["plans"]:
            check_object(p, {"day", "slots", "upgrades"}, ("day", "slots", "upgrades"))
            need_day(p["day"])
            need_int(p["slots"], lo=0, hi=1000)
            if not isinstance(p["upgrades"], list):
                bad()
            for u in p["upgrades"]:
                check_object(u, {"deployment_id", "package", "version"},
                             ("deployment_id", "package", "version"))
                need_id(u["deployment_id"])
                need_package(u["package"])
                need_version(u["version"])
        for i in doc["idempotency"]:
            check_object(i, {"caller", "key", "path", "body_hash", "status", "body"},
                         ("caller", "key", "path", "body_hash", "status", "body"))
            if not isinstance(i["caller"], str) or not isinstance(i["key"], str) \
                    or not isinstance(i["path"], str) or not isinstance(i["body"], str):
                bad()
            if not domain.is_int(i["status"]):
                bad()


class _Bound:
    """A `process(cur, body)` callable bound to a handler method, its caller and extras.

    `fn` is an already-bound `Service._process_*` method, so `self` is supplied; the
    extra positional args (path ids) are appended after `body`.
    """

    def __init__(self, fn, caller, *extra):
        self.fn = lambda cur, body: fn(cur, body, *extra)
        self.caller = caller
