"""Request handling for the Exposure stage-4 service.

Implements the stage-1 contract (stage-1.md), the stage-2 changes
(stage-2.md), the stage-3 changes (stage-3.md) and the stage-4 changes
(stage-4.md): the feed amends and withdraws advisories and may flag an exploit
with a `since` day; exposures live and die by moment — a deployment runs what
its last scan up to that moment reported, an advisory covers with the ranges and
severity of its last amendment up to that moment — so a late scan (a scan dated
up to 14 days below the highest accepted day) rewrites the days it covers; a
scan's fix-by follows the advisory's severity on the day read; `GET /exposures`
and `GET /summary` read what was known with `as_of` and `known` (a day from
`as_of` up to the highest accepted day: the fleet as the service knew it at the
end of that day, before any later request); a team accepts the risk of an
exposure until a day (`POST /acceptances`), and an accepted exposure is not
overdue, weighs nothing and is left off the plan's list; `POST /_test/import`
also takes a stage-3 export.

Every request is checked in the spec's order — token, what the caller may do,
the ids in the path, the body, idempotency keys, stale_time, then the state the
request needs — and the first failure is the response. Mutations, their event-log
rows and their idempotency records commit atomically, so an acknowledged
response stays true across a restart and a `known` read can cut the world at
the first request accepted after a day.
"""
from __future__ import annotations

import hashlib
import json
from collections import deque

import dashboard
import domain
import versions
from store import Store

# A scan's day may lag the highest accepted day by up to this many days
# (stage 4, Late scans); every other request keeps §3's rule.
SCAN_LATE = 14


class Html:
    """A response body served as `text/html` rather than JSON: the dashboard page."""

    def __init__(self, text: str):
        self.text = text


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


def eco_of(body) -> str:
    """The ecosystem a record names: `ecosystem` if present, else plain (§ stage-2)."""
    eco = body.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
    if not versions.is_ecosystem(eco):
        bad()
    return eco


def need_version(ecosystem: str, value):
    if not versions.valid(ecosystem, value):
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


def need_ranges(ecosystem: str, value):
    """1-10 ranges whose bounds are versions of `ecosystem` (stage-2: the ecosystem's
    order, introduced strictly older than fixed when both are present)."""
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        bad()
    out = []
    for r in value:
        check_object(r, {"introduced", "fixed"}, ("introduced", "fixed"))
        intro, fixed = r["introduced"], r["fixed"]
        if intro is not None:
            need_version(ecosystem, intro)
        if fixed is not None:
            need_version(ecosystem, fixed)
        if intro is not None and fixed is not None \
                and not versions.older(ecosystem, intro, fixed):
            bad()
        out.append({"introduced": intro, "fixed": fixed})
    return out


def need_one_range(ecosystem: str, value):
    """One §3-shaped range (a requirement's `range`): bounds are versions of
    `ecosystem`, introduced strictly older than fixed when both are present."""
    check_object(value, {"introduced", "fixed"}, ("introduced", "fixed"))
    intro, fixed = value["introduced"], value["fixed"]
    if intro is not None:
        need_version(ecosystem, intro)
    if fixed is not None:
        need_version(ecosystem, fixed)
    if intro is not None and fixed is not None \
            and not versions.older(ecosystem, intro, fixed):
        bad()
    return {"introduced": intro, "fixed": fixed}


def need_requires(ecosystem: str, package: str, value):
    """A release's `requires` (stage 3): a list of up to 10 requirements, each
    naming another package of `ecosystem` — not the release's own, at most once —
    and a range of its versions. The named package need not have a release yet."""
    if not isinstance(value, list) or len(value) > 10:
        bad()
    seen = set()
    out = []
    for r in value:
        check_object(r, {"package", "range"}, ("package", "range"))
        named = need_package(r["package"])
        if named == package or named in seen:
            bad()
        seen.add(named)
        out.append({"package": named, "range": need_one_range(ecosystem, r["range"])})
    return out


def requirement_holds(ecosystem: str, running_version, wanted: dict) -> bool:
    """Whether a requirement holds on a deployment (stage 3): it runs the required
    package at a version inside the requirement's range."""
    return running_version is not None \
        and versions.inside(ecosystem, running_version, [wanted])


def tops(running: dict, needs) -> dict:
    """For each package key of `running` ({key: version}), the top-level packages
    that reach it, as sorted names (stage 3). `needs(key, version)` lists what the
    release of that version requires, as (key, range); only requirements between
    packages the deployment runs are followed."""
    edges = {key: [d for d, _ in needs(key, v) if d in running]
             for key, v in running.items()}
    required = {d for found in edges.values() for d in found}
    via: dict = {key: set() for key in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                via[key].add(top.split("/")[1])
                stack.extend(edges[key])
    return {key: sorted(names) for key, names in via.items()}


class DependencyGraph:
    """What the releases of the packages a deployment runs require (stage 3).

    Loaded from the store once per request: per (ecosystem, package) the released
    versions with their `requires`, so `needs(ecosystem, package, version)` answers
    what the release of that version — the same version however it is written —
    requires, as [(key, range)] with key "<ecosystem>/<package>". A release's
    `requires` never changes once published, so the current graph answers every
    day's `via`."""

    def __init__(self, cur):
        self._by_package = {}
        self._needs_cache = {}
        for r in Store.rows(cur, "SELECT ecosystem, package, version, requires "
                                 "FROM releases ORDER BY ecosystem, package"):
            entry = self._by_package.setdefault((r["ecosystem"], r["package"]), {})
            try:
                entry[versions.order(r["ecosystem"], r["version"])] = json.loads(r["requires"])
            except ValueError:
                continue  # a version this build cannot order requires nothing

    def requires_of(self, ecosystem: str, package: str, version: str) -> list:
        entry = self._by_package.get((ecosystem, package))
        if not entry:
            return []
        try:
            at = versions.order(ecosystem, version)
        except ValueError:
            return []
        return entry.get(at, [])

    def needs(self, key: str, version: str):
        """[(key, range)] the release of `key` at `version` requires (cached)."""
        ecosystem, package = key.split("/", 1)
        try:
            at = versions.order(ecosystem, version)
        except ValueError:
            return []
        cache_key = (ecosystem, package, at)
        cached = self._needs_cache.get(cache_key)
        if cached is None:
            cached = [(f"{ecosystem}/{r['package']}", r["range"])
                      for r in self.requires_of(ecosystem, package, version)]
            self._needs_cache[cache_key] = cached
        return cached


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
        if key == ("GET", ("dashboard",)):
            return self.dashboard()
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
        if key == ("POST", ("yanks",)):
            return self.yanks(headers, raw_body)
        if key == ("POST", ("freezes",)):
            return self.freezes(headers, raw_body)
        if key == ("POST", ("acceptances",)):
            return self.acceptances(headers, raw_body)
        if len(seg) == 3 and seg[0] == "advisories" and seg[2] == "exploited":
            return self.exploited(headers, raw_body, seg[1])
        if len(seg) == 3 and seg[0] == "advisories" and seg[2] == "amendments":
            return self.amendments(headers, raw_body, seg[1])
        if len(seg) == 3 and seg[0] == "advisories" and seg[2] == "withdrawal":
            return self.withdrawal(headers, raw_body, seg[1])
        if len(seg) == 2 and seg[0] == "advisories":
            return self.get_advisory(headers, seg[1])
        if len(seg) == 3 and seg[0] == "deployments" and seg[2] == "scans":
            return self.scan(headers, raw_body, seg[1])
        if len(seg) == 3 and seg[0] == "deployments" and seg[2] == "changes":
            return self.change(headers, raw_body, seg[1])
        if len(seg) == 2 and seg[0] == "deployments":
            return self.get_deployment(headers, seg[1], query)
        if key == ("GET", ("exposures",)):
            return self.exposures(headers, query)
        if key == ("POST", ("plans",)):
            return self.plans(headers, raw_body)
        if key == ("GET", ("summary",)):
            return self.summary(headers, query)
        raise ApiError(404, "not_found")

    # ---- no-auth endpoints -------------------------------------------------------------

    def health(self):
        return 200, {"status": "ok"}

    def dashboard(self):
        """The operations dashboard (stage-2): served by the service itself, no token,
        and the page loads nothing from any other host — its only requests are
        same-origin calls back to this service's /summary and /exposures."""
        return 200, Html(dashboard.PAGE)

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
        """Run `process` once, caching its response under (caller, key).

        `process(cur, body)` returns (status, body_dict) for every outcome, including
        refusals, so a repeat replays the first response and never re-applies an effect.
        An accepted process appends its event to the log itself, in the same
        transaction, after its pure checks have passed."""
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
        day = body["day"]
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
        Store.add_event(cur, day, "token", {})
        old = Store.row(cur, "SELECT token FROM tokens WHERE caller=?", (caller,))
        Store.rotate_token(cur, caller, old["token"] if old else None, new_token)
        return 200, {"token": view}

    # ---- POST /releases (§6) ---------------------------------------------------------------

    def releases(self, headers, raw_body):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        body = self.parse_object(raw_body)
        check_object(body, {"ecosystem", "package", "version", "day", "requires"},
                     ("package", "version", "day"))
        eco = eco_of(body)
        need_package(body["package"])
        need_version(eco, body["version"])
        need_day(body["day"])
        if "requires" in body:
            need_requires(eco, body["package"], body["requires"])
        return self.idempotent_post(headers, "/releases", body,
                                    _Bound(self._process_release, caller))

    def _release_same(self, cur, ecosystem, package, version) -> bool:
        """Whether a released version of the package is the same version as `version`."""
        for v, _ in Store.releases_for(cur, ecosystem, package):
            if versions.same(ecosystem, v, version):
                return True
        return False

    def _process_release(self, cur, body):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        eco = body.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
        package, version = body["package"], body["version"]
        if self._release_same(cur, eco, package, version):
            return 409, error_body("already_released")
        requires = need_requires(eco, package, body.get("requires", []))
        Store.add_event(cur, day, "release", {})
        Store.add_release(cur, eco, package, version, day, requires)
        return 201, {"release": {"ecosystem": eco, "package": package,
                                 "version": version, "day": day, "requires": requires}}

    # ---- POST /advisories, /exploited, /amendments, /withdrawal (§7, stage 4) ----------------

    def advisories(self, headers, raw_body):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        body = self.parse_object(raw_body)
        check_object(body, {"advisory_id", "ecosystem", "package", "ranges", "severity",
                            "likelihood", "day"},
                     ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        eco = eco_of(body)
        need_id(body["advisory_id"])
        need_package(body["package"])
        need_ranges(eco, body["ranges"])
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
        eco = body.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
        adv = {"advisory_id": advisory_id, "ecosystem": eco, "package": body["package"],
               "ranges": body["ranges"], "severity": body["severity"],
               "likelihood": body["likelihood"], "published_day": day,
               "exploited_day": None, "amended_day": None, "withdrawn_day": None}
        seq = Store.add_event(cur, day, "advisory",
                              {"advisory_id": advisory_id, "ranges": body["ranges"],
                               "severity": body["severity"]})
        Store.add_advisory(cur, adv)
        self._open_for_advisory(cur, adv, day, seq)
        return 201, {"advisory": self._advisory_view(adv)}

    def exploited(self, headers, raw_body, advisory_id):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        # path id exists (§4 order: ids before body)
        with self.store.reading() as cur:
            if Store.get_advisory(cur, advisory_id) is None:
                raise ApiError(404, "not_found")
        body = self.parse_object(raw_body)
        check_object(body, {"day", "since"}, ("day",))
        need_day(body["day"])
        if "since" in body:
            need_int(body["since"], lo=0, hi=body["day"])
        return self.idempotent_post(headers, f"/advisories/{advisory_id}/exploited", body,
                                    _Bound(self._process_exploited, caller, advisory_id))

    def _process_exploited(self, cur, body, advisory_id):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        adv = Store.get_advisory(cur, advisory_id)
        if adv is None:
            return 404, error_body("not_found")
        if adv["withdrawn_day"] is not None:
            return 409, error_body("withdrawn")
        since = body.get("since")
        if since is not None and since < adv["published_day"]:
            return 409, error_body("before_publication")
        if adv["exploited_day"] is not None:
            return 409, error_body("already_exploited")
        exploited_day = since if since is not None else day
        Store.add_event(cur, day, "exploit",
                        {"advisory_id": advisory_id, "exploited_day": exploited_day})
        Store.set_advisory_exploited(cur, advisory_id, exploited_day)
        adv = Store.get_advisory(cur, advisory_id)
        return 200, {"advisory": self._advisory_view(adv)}

    def amendments(self, headers, raw_body, advisory_id):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        with self.store.reading() as cur:
            adv = Store.get_advisory(cur, advisory_id)
            if adv is None:
                raise ApiError(404, "not_found")
            ecosystem = adv["ecosystem"]
        body = self.parse_object(raw_body)
        check_object(body, {"day", "ranges", "severity"}, ("day",))
        if "ranges" not in body and "severity" not in body:
            bad()
        need_day(body["day"])
        if "ranges" in body:
            need_ranges(ecosystem, body["ranges"])
        if "severity" in body:
            need_int(body["severity"], lo=0, hi=100)
        return self.idempotent_post(headers, f"/advisories/{advisory_id}/amendments", body,
                                    _Bound(self._process_amendment, caller, advisory_id))

    def _process_amendment(self, cur, body, advisory_id):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        adv = Store.get_advisory(cur, advisory_id)
        if adv is None:
            return 404, error_body("not_found")
        if adv["withdrawn_day"] is not None:
            return 409, error_body("withdrawn")
        ranges = body.get("ranges")
        severity = body.get("severity", adv["severity"])
        payload = {"advisory_id": advisory_id}
        if "ranges" in body:
            payload["ranges"] = body["ranges"]
        if "severity" in body:
            payload["severity"] = body["severity"]
        seq = Store.add_event(cur, day, "amend", payload)
        Store.apply_amendment(cur, advisory_id, ranges, severity, day)
        self._reapply_advisory(cur, adv["ecosystem"], adv["package"], advisory_id,
                               ranges if ranges is not None else adv["ranges"], day, seq)
        adv = Store.get_advisory(cur, advisory_id)
        return 200, {"advisory": self._advisory_view(adv)}

    def withdrawal(self, headers, raw_body, advisory_id):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        with self.store.reading() as cur:
            if Store.get_advisory(cur, advisory_id) is None:
                raise ApiError(404, "not_found")
        body = self.parse_object(raw_body)
        check_object(body, {"day"}, ("day",))
        need_day(body["day"])
        return self.idempotent_post(headers, f"/advisories/{advisory_id}/withdrawal", body,
                                    _Bound(self._process_withdrawal, caller, advisory_id))

    def _process_withdrawal(self, cur, body, advisory_id):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        adv = Store.get_advisory(cur, advisory_id)
        if adv is None:
            return 404, error_body("not_found")
        if adv["withdrawn_day"] is not None:
            return 409, error_body("withdrawn")
        seq = Store.add_event(cur, day, "withdraw", {"advisory_id": advisory_id})
        Store.set_advisory_withdrawn(cur, advisory_id, day)
        # A withdrawn advisory exposes nothing: every open exposure of it closes.
        for e in Store.open_exposures_by_advisory(cur, advisory_id):
            dep = e["deployment_id"]
            Store.delete_exposure(cur, dep, advisory_id)
            Store.add_exposure_row(cur, Store.current_rev(cur, dep), seq, day, dep,
                                   advisory_id, "close", None)
        adv = Store.get_advisory(cur, advisory_id)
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
        return {"advisory_id": adv["advisory_id"], "ecosystem": adv["ecosystem"],
                "package": adv["package"], "ranges": adv["ranges"],
                "severity": adv["severity"], "likelihood": adv["likelihood"],
                "published_day": adv["published_day"], "exploited_day": adv["exploited_day"],
                "amended_day": adv["amended_day"], "withdrawn_day": adv["withdrawn_day"]}

    # ---- POST /acceptances (stage 4, accepted risk) -----------------------------------------

    def acceptances(self, headers, raw_body):
        caller = self.authenticate(headers)
        is_team = caller.startswith("team:")
        if not is_team and caller != "ops":
            raise ApiError(403, "forbidden")
        body = self.parse_object(raw_body)
        check_object(body, {"deployment_id", "advisory_id", "until", "day"},
                     ("deployment_id", "advisory_id", "until", "day"))
        need_id(body["deployment_id"])
        need_id(body["advisory_id"])
        need_day(body["day"])
        need_day(body["until"])
        if body["until"] < body["day"]:
            bad()
        return self.idempotent_post(headers, "/acceptances", body,
                                    _Bound(self._process_acceptance, caller, caller))

    def _process_acceptance(self, cur, body, caller):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        dep = Store.get_deployment(cur, body["deployment_id"])
        if dep is None:
            return 404, error_body("not_found")
        if caller.startswith("team:") and dep["team_id"] != caller[len("team:"):]:
            return 404, error_body("not_found")  # another team's is 404, not 403
        # An advisory to which the deployment has no open exposure — an unknown one
        # included — is not_exposed.
        if Store.open_exposure(cur, body["deployment_id"], body["advisory_id"]) is None:
            return 409, error_body("not_exposed")
        seq = Store.add_event(cur, day, "accept", {})
        Store.add_acceptance(cur, body["deployment_id"], body["advisory_id"], day,
                             body["until"], seq)
        return 201, {"acceptance": {"deployment_id": body["deployment_id"],
                                    "advisory_id": body["advisory_id"], "from": day,
                                    "until": body["until"]}}

    # ---- POST /yanks (stage-2) ----------------------------------------------------------------

    def yanks(self, headers, raw_body):
        caller = self.authenticate(headers)
        self.require_role(caller, "feed")
        body = self.parse_object(raw_body)
        check_object(body, {"ecosystem", "package", "version", "day"},
                     ("package", "version", "day"))
        eco = eco_of(body)
        need_package(body["package"])
        need_version(eco, body["version"])
        need_day(body["day"])
        return self.idempotent_post(headers, "/yanks", body, _Bound(self._process_yank, caller))

    def _process_yank(self, cur, body):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        eco = body.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
        package, version = body["package"], body["version"]
        released = None
        for v, _ in Store.releases_for(cur, eco, package):
            if versions.same(eco, v, version):
                released = v
                break
        if released is None:
            return 409, error_body("unknown_release")
        if any(versions.same(eco, released, y) for y in Store.yanks_for(cur, eco, package)):
            return 409, error_body("already_yanked")
        Store.add_event(cur, day, "yank", {})
        Store.add_yank(cur, eco, package, released, day)
        return 200, {"yank": {"ecosystem": eco, "package": package,
                              "version": released, "day": day}}

    # ---- POST /freezes (stage-2) ----------------------------------------------------------------

    def freezes(self, headers, raw_body):
        caller = self.authenticate(headers)
        is_team = caller.startswith("team:")
        if not is_team and caller != "ops":
            raise ApiError(403, "forbidden")
        body = self.parse_object(raw_body)
        check_object(body, {"deployment_id", "from", "until", "day"},
                     ("deployment_id", "from", "until", "day"))
        need_id(body["deployment_id"])
        need_day(body["from"])
        need_day(body["until"])
        need_day(body["day"])
        if body["from"] < body["day"]:
            bad()
        if body["until"] < body["from"]:
            bad()
        return self.idempotent_post(headers, "/freezes", body,
                                    _Bound(self._process_freeze, caller, caller))

    def _process_freeze(self, cur, body, caller):
        day = body["day"]
        if day < Store.highest_day(cur):
            return 409, error_body("stale_time")
        dep = Store.get_deployment(cur, body["deployment_id"])
        if dep is None:
            return 404, error_body("not_found")
        if caller.startswith("team:") and dep["team_id"] != caller[len("team:"):]:
            return 404, error_body("not_found")  # another team's is 404, not 403
        Store.add_event(cur, day, "freeze", {})
        Store.add_freeze(cur, body["deployment_id"], body["from"], body["until"], day)
        return 201, {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"],
                                "until": body["until"], "day": day}}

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
            check_object(entry, {"ecosystem", "package", "version"}, ("package", "version"))
            eco = eco_of(entry)
            need_package(entry["package"])
            need_version(eco, entry["version"])
            key = (eco, entry["package"])  # a package is its ecosystem and its name
            if key in seen:
                bad()
            seen.add(key)
        return self.idempotent_post(headers, f"/deployments/{deployment_id}/scans", body,
                                    _Bound(self._process_scan, caller, deployment_id))

    def _process_scan(self, cur, body, deployment_id):
        day = body["day"]
        highest = Store.highest_day(cur)
        # §3, as stage 4 amends it for scans: a scan's day may be up to SCAN_LATE
        # lower than the highest accepted day (never below an import's floor).
        if day < max(highest - SCAN_LATE, Store.scan_floor(cur)):
            return 409, error_body("stale_time")
        for entry in body["packages"]:
            eco = entry.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
            if not self._release_same(cur, eco, entry["package"], entry["version"]):
                return 409, error_body("unknown_release")
        running = [(e.get("ecosystem", versions.DEFAULT_ECOSYSTEM), e["package"], e["version"])
                   for e in body["packages"]]
        seq = Store.add_event(cur, day, "scan", {"deployment_id": deployment_id})
        if day >= highest:
            # A scan at the frontier: it is the deployment's latest, and nothing
            # before it changes.
            Store.set_running(cur, deployment_id, running, day, seq)
            self._recompute_exposures(cur, deployment_id, day, seq)
        else:
            # A late scan: it changes what the deployment ran from its day on,
            # until the next scan — the days it covers are rewritten.
            old_last = Store.last_scan_day(cur, deployment_id)
            cur.execute("INSERT INTO scan_hist(deployment_id,day,seq,packages) "
                        "VALUES(?,?,?,?)",
                        (deployment_id, day, seq,
                         json.dumps([{"ecosystem": e, "package": p, "version": v}
                                     for e, p, v in running], separators=(",", ":"))))
            self._rebuild(cur, deployment_id, day, seq,
                          old_last is None or day >= old_last)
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
        seq = Store.add_event(cur, day, "change", {"deployment_id": deployment_id})
        if "criticality" in body:
            cur.execute("UPDATE deployments SET criticality=? WHERE deployment_id=?",
                        (body["criticality"], deployment_id))
        if "windows" in body:
            cur.execute("UPDATE deployments SET windows=? WHERE deployment_id=?",
                        (json.dumps(body["windows"]), deployment_id))
        dep = Store.get_deployment(cur, deployment_id)
        Store.add_setting_hist(cur, deployment_id, day, dep["criticality"],
                               json.loads(dep["windows"]), seq)
        return 200, self._deployment_view(cur, deployment_id)

    def get_deployment(self, headers, deployment_id, query):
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
            as_of = self._query_as_of(cur, query)
            if as_of is None:
                return 200, self._deployment_view(cur, deployment_id)
            return 200, self._deployment_view_at(cur, deployment_id, as_of)

    def _deployment_view(self, cur, deployment_id) -> dict:
        dep = Store.get_deployment(cur, deployment_id)
        running = Store.running_packages(cur, deployment_id)  # [(eco, pkg, ver)] in order
        return {"deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": json.loads(dep["windows"]),
            "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in running],
            "last_scan_day": Store.last_scan_day(cur, deployment_id),
        }}

    def _deployment_view_at(self, cur, deployment_id, as_of: int) -> dict:
        """The deployment as it stood at the end of `as_of` (stage 3): the
        criticality and windows it had then, what its latest scan up to that day
        reported, and that scan's day as `last_scan_day` (null when there was none).
        """
        dep = Store.get_deployment(cur, deployment_id)
        setting = Store.setting_at(cur, deployment_id, as_of)
        if setting is None:
            criticality, windows = dep["criticality"], json.loads(dep["windows"])
        else:
            criticality, windows = setting["criticality"], setting["windows"]
        scanned = Store.running_at(cur, deployment_id, as_of)
        if scanned is None:
            last_scan_day, packages = None, []
        else:
            last_scan_day, packages = scanned
        return {"deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": criticality,
            "windows": windows,
            "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in packages],
            "last_scan_day": last_scan_day,
        }}

    # ---- exposures lifecycle ---------------------------------------------------------------

    def _recompute_exposures(self, cur, deployment_id, day, seq):
        """Open/close this deployment's exposures to match what it runs (§1 rules 1-2,
        §9). Every change joins the history, so `as_of` can fold the exposures
        that were open at the end of any day."""
        running = Store.running_packages(cur, deployment_id)
        current = {e["advisory_id"]: e for e in Store.open_exposures(cur, deployment_id)}
        holding = {}
        for eco, package, version in running:
            for adv in Store.advisories_for_package(cur, eco, package):
                if versions.inside(eco, version, adv["ranges"]):
                    holding[adv["advisory_id"]] = (eco, package, version)
        rev = Store.current_rev(cur, deployment_id)
        for advisory_id in current:
            if advisory_id not in holding:
                Store.delete_exposure(cur, deployment_id, advisory_id)
                Store.add_exposure_row(cur, rev, seq, day, deployment_id, advisory_id,
                                       "close", None)
        for advisory_id, (eco, package, version) in holding.items():
            if advisory_id in current:
                cur.execute("UPDATE exposures SET ecosystem=?, package=?, version=? "
                            "WHERE deployment_id=? AND advisory_id=?",
                            (eco, package, version, deployment_id, advisory_id))
            else:
                Store.upsert_exposure(cur, deployment_id, advisory_id, eco, package, version,
                                      day)
                Store.add_exposure_row(cur, rev, seq, day, deployment_id, advisory_id,
                                       "open", day)

    def _open_for_advisory(self, cur, adv, day, seq):
        """A publication opens exposures for deployments already running its package (§9)."""
        for row in Store.deployments_running(cur, adv["ecosystem"], adv["package"]):
            version = row["version"]
            if versions.inside(adv["ecosystem"], version, adv["ranges"]):
                dep = row["deployment_id"]
                if Store.open_exposure(cur, dep, adv["advisory_id"]) is None:
                    Store.upsert_exposure(cur, dep, adv["advisory_id"], adv["ecosystem"],
                                          adv["package"], version, day)
                    Store.add_exposure_row(cur, Store.current_rev(cur, dep), seq, day, dep,
                                           adv["advisory_id"], "open", day)

    def _reapply_advisory(self, cur, ecosystem, package, advisory_id, ranges, day, seq):
        """An amendment changed what an advisory covers: re-evaluate every
        deployment running its package — what it no longer covers closes, what it
        now covers opens (at the amendment's day)."""
        for row in Store.deployments_running(cur, ecosystem, package):
            dep = row["deployment_id"]
            version = row["version"]
            current = Store.open_exposure(cur, dep, advisory_id)
            covered = versions.inside(ecosystem, version, ranges)
            rev = Store.current_rev(cur, dep)
            if covered and current is None:
                Store.upsert_exposure(cur, dep, advisory_id, ecosystem, package, version, day)
                Store.add_exposure_row(cur, rev, seq, day, dep, advisory_id, "open", day)
            elif not covered and current is not None:
                Store.delete_exposure(cur, dep, advisory_id)
                Store.add_exposure_row(cur, rev, seq, day, dep, advisory_id, "close", None)

    def _rebuild(self, cur, deployment_id, day, seq, became_latest):
        """A late scan rewrites the days it covers: the deployment's whole exposure
        timeline is re-simulated from its first scan — every scan of it and every
        publication, amendment and withdrawal of an advisory on a package it has
        ever run, in moment order (day, then acceptance seq) — and stored as a new
        revision of its history. Reads of the past pick the revision they are
        allowed to see; reads of what was known pick the one known before the
        cutoff."""
        rev = Store.current_rev(cur, deployment_id) + 1
        Store.add_exposure_rev(cur, deployment_id, rev, seq)
        ran, scans = set(), []
        for r in Store.rows(cur, "SELECT day, seq, packages FROM scan_hist "
                                 "WHERE deployment_id=? ORDER BY day, seq, rowid",
                            (deployment_id,)):
            packages = [{"ecosystem": p.get("ecosystem", "plain"), "package": p["package"],
                         "version": p["version"]} for p in json.loads(r["packages"])]
            scans.append((r["day"], r["seq"], packages))
            for p in packages:
                ran.add(f"{p['ecosystem']}/{p['package']}")
        by_package, adv_key = {}, {}
        for r in Store.rows(cur, "SELECT advisory_id, ecosystem, package FROM advisories"):
            key = f"{r['ecosystem']}/{r['package']}"
            adv_key[r["advisory_id"]] = key
            if key in ran:
                by_package.setdefault(key, []).append(r["advisory_id"])
        relevant = {a for key in ran for a in by_package.get(key, ())}
        # moments: the deployment's scans and the advisory changes of the advisories
        # on the packages it has ever run, in the order the world feels them
        moments = [(d, s, packages, None, None, None) for d, s, packages in scans]
        for r in Store.rows(cur, "SELECT rowid, day, kind, payload FROM events "
                                 "WHERE kind IN ('advisory','amend','withdraw') "
                                 "ORDER BY day, rowid"):
            payload = json.loads(r["payload"])
            if payload.get("advisory_id") in relevant:
                moments.append((r["day"], r["rowid"], None, payload["advisory_id"],
                                r["kind"], payload))
        moments.sort(key=lambda m: (m[0], m[1]))
        running = {}          # package key -> version, at the moment being replayed
        coverage = {}         # advisory id -> (ranges, severity), or None
        episodes = {}         # advisory id -> opened_day, while held
        rows = []
        started = False
        for mday, mseq, packages, adv_id, kind, payload in moments:
            if kind == "advisory":
                coverage[adv_id] = (payload["ranges"], payload["severity"])
            elif kind == "amend":
                state = coverage.get(adv_id)
                coverage[adv_id] = (payload.get("ranges", state[0] if state else None),
                                    payload.get("severity", state[1] if state else None))
            elif kind == "withdraw":
                coverage[adv_id] = None
            if packages is not None:
                running = {f"{p['ecosystem']}/{p['package']}": p["version"] for p in packages}
                started = True
                check = {a for key in running for a in by_package.get(key, ())}
                check |= set(episodes)
            else:
                if not started:
                    continue   # nothing runs before the first scan
                check = {adv_id}
            for changed in sorted(check):
                key = adv_key[changed]
                v = running.get(key)
                then = coverage.get(changed)  # absent: not published yet; None: withdrawn
                held = changed in episodes
                if v is None or then is None or not versions.inside(
                        key.split("/")[0], v, then[0]):
                    if held:
                        del episodes[changed]
                        rows.append((mday, mseq, changed, "close", None))
                elif not held:
                    episodes[changed] = mday
                    rows.append((mday, mseq, changed, "open", mday))
        for row_day, row_seq, adv_id, op, opened in rows:
            Store.add_exposure_row(cur, rev, row_seq, row_day, deployment_id, adv_id, op,
                                   opened)
        if became_latest:
            # The late scan is the deployment's latest: it now runs what the scan
            # reported, and its open exposures are the timeline's end state.
            cur.execute("DELETE FROM running WHERE deployment_id=?", (deployment_id,))
            cur.executemany(
                "INSERT INTO running(deployment_id,ecosystem,package,version) "
                "VALUES(?,?,?,?)",
                [(deployment_id, key.split("/")[0], key.split("/")[1], v)
                 for key, v in running.items()])
            cur.execute("INSERT INTO last_scan(deployment_id,day) VALUES(?,?) "
                        "ON CONFLICT(deployment_id) DO UPDATE SET "
                        "day=MAX(day, excluded.day)", (deployment_id, day))
            cur.execute("DELETE FROM exposures WHERE deployment_id=?", (deployment_id,))
            for adv_id, opened in episodes.items():
                eco, pkg = adv_key[adv_id].split("/", 1)
                Store.upsert_exposure(cur, deployment_id, adv_id, eco, pkg,
                                      running.get(adv_key[adv_id]), opened)

    # ---- reading what was known (stage 4) ------------------------------------------------------

    @staticmethod
    def _advisory_fold(cur, day, before=None):
        """Per advisory, the (ranges, severity) it had at the end of `day` in the
        world filtered by `before`: its last amendment up to that day (accepted
        before `before`), or those it was published with."""
        sql = ("SELECT rowid, day, kind, payload FROM events "
               "WHERE kind IN ('advisory','amend') AND day<=?")
        args = [day]
        if before is not None:
            sql += " AND rowid<?"
            args.append(before)
        sql += " ORDER BY day, rowid"
        states = {}
        for r in Store.rows(cur, sql, args):
            payload = json.loads(r["payload"])
            adv_id = payload["advisory_id"]
            if r["kind"] == "advisory":
                states[adv_id] = (payload["ranges"], payload["severity"])
            else:
                state = states.get(adv_id)
                states[adv_id] = (payload.get("ranges", state[0] if state else None),
                                  payload.get("severity", state[1] if state else None))
        return states

    @staticmethod
    def _known_exploited(cur, before):
        """Per advisory, the exploited_day its latest exploit flag in the world
        accepted before `before` gives it (stage 4: a late flag can say `since`)."""
        sql = "SELECT rowid, payload FROM events WHERE kind='exploit'"
        args = ()
        if before is not None:
            sql += " AND rowid<?"
            args = (before,)
        sql += " ORDER BY rowid"
        out = {}
        for r in Store.rows(cur, sql, args):
            payload = json.loads(r["payload"])
            out[payload["advisory_id"]] = payload["exploited_day"]
        return out

    def _fleet(self, cur, day, as_of, cutoff, known_mode):
        """Every open exposure at the end of `day`, projected to the fields the
        spec names (plus what the summary needs), in §9 order. `as_of` None reads
        the fleet now, from the maintained open-exposure table; otherwise the
        history is folded. `cutoff` (a `known` read) restricts the fold to what
        the service accepted before it."""
        advs = {r["advisory_id"]: r for r in Store.rows(
            cur, "SELECT advisory_id, ecosystem, package, severity, exploited_day "
                 "FROM advisories")}
        rows = (Store.open_exposures(cur) if as_of is None
                else Store.exposures_fold(cur, as_of, cutoff))
        if not rows:
            return []
        fold = self._advisory_fold(cur, day, cutoff) if as_of is not None else None
        known_exploited = self._known_exploited(cur, cutoff) if known_mode else None
        accepted_until = {}
        for a in Store.all_acceptances(cur, cutoff):
            if a["from_day"] <= day <= a["until_day"]:
                pair = (a["deployment_id"], a["advisory_id"])
                if a["until_day"] > accepted_until.get(pair, -1):
                    accepted_until[pair] = a["until_day"]
        graph = DependencyGraph(cur)
        running_cache, tops_cache, crit_cache = {}, {}, {}

        def running_of(dep_id):
            if dep_id not in running_cache:
                if as_of is None:
                    running_cache[dep_id] = dict(
                        (f"{eco}/{pkg}", ver)
                        for eco, pkg, ver in Store.running_packages(cur, dep_id))
                else:
                    scanned = Store.running_at(cur, dep_id, as_of, cutoff)
                    running_cache[dep_id] = dict(
                        (f"{eco}/{pkg}", ver) for eco, pkg, ver in
                        (scanned[1] if scanned else []))
            return running_cache[dep_id]

        def tops_of(dep_id):
            if dep_id not in tops_cache:
                tops_cache[dep_id] = tops(running_of(dep_id), graph.needs)
            return tops_cache[dep_id]

        def crit_of(dep_id):
            if dep_id not in crit_cache:
                setting = (None if as_of is None
                           else Store.setting_at(cur, dep_id, as_of, cutoff))
                if setting is not None:
                    crit_cache[dep_id] = setting["criticality"]
                else:
                    dep = Store.get_deployment(cur, dep_id)
                    crit_cache[dep_id] = dep["criticality"] if dep else 0
            return crit_cache[dep_id]

        out = []
        for e in rows:
            adv = advs.get(e["advisory_id"])
            if adv is None:
                continue
            key = f"{adv['ecosystem']}/{adv['package']}"
            running = running_of(e["deployment_id"])
            if as_of is None:
                severity = adv["severity"]
                exploited_day = adv["exploited_day"]
            else:
                state = fold.get(e["advisory_id"])
                severity = state[1] if state else adv["severity"]
                exploited_day = (known_exploited.get(e["advisory_id"]) if known_mode
                                 else adv["exploited_day"])
            # Rule 5 as stage 4 restates it: the fix-by day is the opened day plus
            # the days §9 gives for the advisory's severity on the day read.
            fix_by = domain.fix_by(e["opened_day"], severity)
            accepted = accepted_until.get((e["deployment_id"], e["advisory_id"]))
            out.append({"deployment_id": e["deployment_id"],
                        "advisory_id": e["advisory_id"],
                        "ecosystem": adv["ecosystem"], "package": adv["package"],
                        "version": running.get(key, e.get("version")),
                        "opened_day": e["opened_day"], "fix_by": fix_by,
                        "via": tops_of(e["deployment_id"]).get(key, []),
                        "exploited": exploited_day is not None and exploited_day <= day,
                        "overdue": day > fix_by and accepted is None,
                        "accepted_until": accepted,
                        "criticality": crit_of(e["deployment_id"]),
                        "severity": severity, "exploited_day": exploited_day})
        return out

    # ---- GET /exposures (§9) ------------------------------------------------------------------

    def exposures(self, headers, query):
        caller = self.authenticate(headers)
        is_team = caller.startswith("team:")
        if not is_team and caller != "ops":
            raise ApiError(403, "forbidden")
        team_id = caller[len("team:"):] if is_team else None

        ecosystem = self._query_ecosystem(query)
        limit = self._query_limit(query)
        after = self._query_after(query)
        deployment_id = query.get("deployment_id")

        with self.store.reading() as cur:
            as_of = self._query_as_of(cur, query)   # checked after limit and after
            known = self._query_known(cur, query, as_of)   # checked after as_of
            cutoff = Store.cutoff_seq(cur, known) if known is not None else None
            if deployment_id is not None:
                dep = Store.get_deployment(cur, deployment_id)
                if dep is None:
                    raise ApiError(404, "not_found")
                if team_id is not None and dep["team_id"] != team_id:
                    raise ApiError(404, "not_found")
            day = Store.highest_day(cur) if as_of is None else as_of
            rows = self._fleet(cur, day, as_of, cutoff, known is not None)
            if team_id is not None:
                owners = {d["deployment_id"]: d["team_id"]
                          for d in Store.all_deployments(cur)}
                rows = [e for e in rows if owners.get(e["deployment_id"]) == team_id]
            if deployment_id is not None:
                rows = [e for e in rows if e["deployment_id"] == deployment_id]
            if ecosystem is not None:
                rows = [e for e in rows if e["ecosystem"] == ecosystem]
            if after is not None:
                rows = [e for e in rows
                        if (e["deployment_id"], e["advisory_id"]) > after]

            has_more = len(rows) > limit
            page = rows[:limit]
            out = [{name: e[name] for name in ("deployment_id", "advisory_id", "ecosystem",
                                               "package", "version", "opened_day", "fix_by",
                                               "via", "exploited", "overdue",
                                               "accepted_until")} for e in page]
        return 200, {"exposures": out, "has_more": has_more}

    @staticmethod
    def _query_ecosystem(query):
        raw = query.get("ecosystem")
        if raw is None:
            return None
        if not versions.is_ecosystem(raw):
            bad()
        return raw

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

    @staticmethod
    def _query_as_of(cur, query):
        """The `as_of` query parameter (stage 3): a day, an integer from 0 to the
        highest accepted day, and at least the floor a stage-1/2 import raised.
        Anything else is 422 validation_failed."""
        raw = query.get("as_of")
        if raw is None:
            return None
        try:
            day = int(raw)
        except (TypeError, ValueError):
            bad()
        if day < 0 or day > Store.highest_day(cur) or day < Store.as_of_floor(cur):
            bad()
        return day

    @staticmethod
    def _query_known(cur, query, as_of):
        """The `known` query parameter (stage 4): a day from `as_of` up to the
        highest accepted day, and at least the floor an older import raised.
        `known` without `as_of` is 422, and so is anything else."""
        raw = query.get("known")
        if raw is None:
            return None
        if as_of is None:
            bad()
        try:
            day = int(raw)
        except (TypeError, ValueError):
            bad()
        if day < as_of or day > Store.highest_day(cur) or day < Store.known_floor(cur):
            bad()
        return day

    # ---- POST /plans (§10, §14 as amended by stages 2-4) ----------------------------------------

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
        Store.add_event(cur, day, "plan", {})
        upgrades = self._compute_plan(cur, day, slots)
        Store.add_plan(cur, day, slots, upgrades)
        return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    def _compute_plan(self, cur, day, slots) -> list:
        """The §14 starting policy as amended by stages 2, 3 and 4.

        Rank closable open exposures by weight (windows, no freeze, not accepted
        on the plan's day, a released non-yanked version newer than the one run
        that lies outside every range of the advisory's current ranges), then
        walk the list: an upgrade is added only when rule 3 allows it to be added
        to the plan — within `slots` slots, one per deployment and package, and,
        once the deployment's upgrades are carried out together, every
        requirement of an upgraded package holding and every requirement on an
        upgraded package holding — at the oldest version that closes the exposure
        and that rule 3 allows; an exposure that no such version closes is passed
        over. When a walk adds an upgrade, walk the list again. When a walk adds
        nothing, take the first exposure on the list that a set of upgrades of its
        deployment, which rule 3 allows to be added to the plan together, would
        close; add such a set with the fewest upgrades and walk again. Stop when
        there is none."""
        deps = {d["deployment_id"]: d for d in Store.all_deployments(cur)}
        frozen = Store.frozen_deployments_on(cur, day)
        accepted = {(a["deployment_id"], a["advisory_id"])
                    for a in Store.all_acceptances(cur)
                    if a["from_day"] <= day <= a["until_day"]}
        advs = {}
        for r in Store.rows(cur, "SELECT advisory_id, ecosystem, package, ranges, severity, "
                                 "exploited_day FROM advisories "
                                 "WHERE withdrawn_day IS NULL"):
            advs[r["advisory_id"]] = {"ecosystem": r["ecosystem"], "package": r["package"],
                                      "ranges": json.loads(r["ranges"]),
                                      "severity": r["severity"],
                                      "exploited_day": r["exploited_day"]}
        graph = DependencyGraph(cur)
        cache = {}

        def package_data(ecosystem, package):
            key = (ecosystem, package)
            if key not in cache:
                rels = [v for v, _ in Store.releases_for(cur, ecosystem, package)]
                gone = {versions.order(ecosystem, y)
                        for y in Store.yanks_for(cur, ecosystem, package)}
                cache[key] = (rels, gone)
            return cache[key]

        runnings = {}

        def running_of(dep_id):
            """What the deployment runs now, as {key: version}; the plan changes
            nothing it runs (§1 rule 1), so this stays fixed while planning."""
            if dep_id not in runnings:
                runnings[dep_id] = {f"{e}/{p}": v
                                    for e, p, v in Store.running_packages(cur, dep_id)}
            return runnings[dep_id]

        def key_of(upgrade):
            return f"{upgrade['ecosystem']}/{upgrade['package']}"

        def broken_problems(dep_id, upgrades_list):
            """Rule 3's stage-3 sentence, as the world checks it: after the
            deployment's upgrades are carried out together, every requirement of an
            upgraded package holds and every requirement on an upgraded package
            holds. A requirement whose package the deployment does not run does not
            hold. Returns the broken (requiring package, required package, range)."""
            running = dict(running_of(dep_id))
            moved = set()
            for u in upgrades_list:
                if u["deployment_id"] == dep_id:
                    running[key_of(u)] = u["version"]
                    moved.add(key_of(u))
            problems = []
            for key, v in running.items():
                for dep_key, wanted in graph.needs(key, v):
                    if (key in moved or dep_key in moved) \
                            and not requirement_holds(dep_key.split("/")[0],
                                                      running.get(dep_key), wanted):
                        problems.append((key, dep_key, wanted))
            return problems

        def broken(dep_id, upgrades_list):
            return bool(broken_problems(dep_id, upgrades_list))

        # Rule 3 depends only on the upgrades of the candidate's own deployment, so
        # a verdict for (deployment, its plan upgrades, candidate) stands across
        # walk passes in which that deployment's upgrades did not change.
        broken_cache = {}

        def broken_cached(dep_id, upgrades_list, candidate):
            state = frozenset((key_of(u), u["version"]) for u in upgrades_list
                              if u["deployment_id"] == dep_id)
            ck = (dep_id, state, key_of(candidate), candidate["version"])
            verdict = broken_cache.get(ck)
            if verdict is None:
                verdict = broken(dep_id, upgrades_list + [candidate])
                broken_cache[ck] = verdict
            return verdict

        def newer(dep_id, pkg_key, upgraded_keys):
            """Released non-yanked versions of `pkg_key` newer than the one the
            deployment runs, that the plan may still move it to."""
            running = running_of(dep_id)
            if pkg_key not in running or pkg_key in upgraded_keys:
                return []
            ecosystem, package = pkg_key.split("/", 1)
            rels, gone = package_data(ecosystem, package)
            try:
                at = versions.order(ecosystem, running[pkg_key])
            except ValueError:
                return []
            out = []
            for v in rels:
                try:
                    vo = versions.order(ecosystem, v)
                except ValueError:
                    continue
                if vo > at and vo not in gone:
                    out.append((vo, v))
            out.sort(key=lambda item: item[0])
            return [v for _vo, v in out]

        candidates = []
        for e in Store.open_exposures(cur):
            if (e["deployment_id"], e["advisory_id"]) in accepted:
                continue   # stage 4: an exposure accepted on the plan's day is left off
            dep = deps.get(e["deployment_id"])
            if dep is None or e["deployment_id"] in frozen:
                continue
            if (day % 7) not in json.loads(dep["windows"]):
                continue
            adv = advs.get(e["advisory_id"])
            if adv is None:
                continue
            ecosystem = adv["ecosystem"]
            rels, gone = package_data(ecosystem, adv["package"])
            try:
                running_order = versions.order(ecosystem, e["version"])
            except ValueError:
                continue
            closers = []
            for v in rels:
                try:
                    vo = versions.order(ecosystem, v)
                except ValueError:
                    continue
                if vo > running_order and vo not in gone \
                        and not versions.inside(ecosystem, v, adv["ranges"]):
                    closers.append((vo, v))
            if not closers:
                continue
            closers.sort(key=lambda item: item[0])
            fix_by = domain.fix_by(e["opened_day"], adv["severity"])
            weight = domain.weight(dep["criticality"], adv["severity"], adv["exploited_day"],
                                   day, fix_by)
            candidates.append((weight, e["deployment_id"], e["advisory_id"], ecosystem,
                               adv["package"], closers))
        candidates.sort(key=lambda c: (-c[0], c[1], c[2]))

        upgrades, done, groups = [], set(), set()
        cost = 0

        def cost_of(upgrades_list):
            """The slots `upgrades_list` take (stage 2, "Plans")."""
            grouped = {(u["ecosystem"], u["package"], versions.order(u["ecosystem"],
                                                                      u["version"]))
                       for u in upgrades_list if u["ecosystem"] != "plain"}
            return len(grouped) + sum(u["ecosystem"] == "plain" for u in upgrades_list)

        def legal_single(dep_id, ecosystem, package, vo, v):
            """Whether rule 3 allows this one upgrade to join the plan."""
            if ecosystem == "plain":
                new_cost = cost + 1
            else:
                group = (ecosystem, package, vo)
                new_cost = cost if group in groups else cost + 1
            if new_cost > slots:
                return False
            candidate = {"deployment_id": dep_id, "ecosystem": ecosystem,
                         "package": package, "version": v}
            return not broken_cached(dep_id, upgrades, candidate)

        def closing_set(dep_id, key, closers):
            """Rule 4 as stage 3 replaces it: the fewest-upgrade set of upgrades of
            `dep_id` that rule 3 allows to be added to the plan together and that
            would close the exposure — moving its package `key` to one of
            `closers`, mending each requirement left broken by moving the required
            package into its range or the requiring one to a newer release, each
            package at most once — or None. Breadth-first over set size, so the
            first set found has fewest upgrades.

            At each state the search branches on the first broken requirement:
            any solution must mend it, and it is mended only by moving the required
            package to a newer release inside the range or the requiring one to any
            newer release — so every solution stays reachable, and the world's own
            (narrower) search never finds a set this one misses. The slots a state
            takes ride along each edge (an upgrade of a package the plan already
            upgrades elsewhere to the same version shares its slot)."""
            upgraded = {key_of(u) for u in upgrades if u["deployment_id"] == dep_id}
            seen, frontier = set(), deque()
            budget = 20000

            def start(pkg_key, v):
                eco, pkg = pkg_key.split("/", 1)
                step = 1 if (eco == "plain"
                             or (eco, pkg, versions.order(eco, v)) not in groups) else 0
                state = {pkg_key: v}
                if cost + step <= slots:
                    frontier.append((state, cost + step))
                    seen.add(frozenset(state.items()))

            for _vo, v in closers:
                start(key, v)
            while frontier and budget:
                chosen, node_cost = frontier.popleft()
                extra = []
                for k, v in chosen.items():
                    eco, pkg = k.split("/", 1)
                    extra.append({"deployment_id": dep_id, "ecosystem": eco,
                                  "package": pkg, "version": v})
                problems = broken_problems(dep_id, upgrades + extra)
                budget -= 1
                if not problems:
                    return extra
                holder_key, dep_key, wanted = problems[0]
                options = set()
                for v in newer(dep_id, dep_key, upgraded):
                    if dep_key not in chosen \
                            and requirement_holds(dep_key.split("/")[0], v, wanted):
                        options.add((dep_key, v))
                for v in newer(dep_id, holder_key, upgraded):
                    if holder_key not in chosen:
                        options.add((holder_key, v))
                for pick in sorted(options):
                    k, v = pick
                    eco, pkg = k.split("/", 1)
                    step = 1 if (eco == "plain"
                                 or (eco, pkg, versions.order(eco, v)) not in groups) else 0
                    if node_cost + step > slots:
                        continue
                    state = {**chosen, k: v}
                    token = frozenset(state.items())
                    if token in seen:
                        continue
                    seen.add(token)
                    budget -= 1
                    frontier.append((state, node_cost + step))
            return None

        def walk():
            """One pass of the walk: the first candidate that a single upgrade rule
            3 allows gets one, at the oldest version that closes it. Whether the
            pass added an upgrade."""
            nonlocal cost
            for _weight, dep_id, _adv_id, ecosystem, package, closers in candidates:
                pair = (dep_id, ecosystem, package)
                if pair in done:
                    continue
                for vo, v in closers:
                    if legal_single(dep_id, ecosystem, package, vo, v):
                        upgrades.append({"deployment_id": dep_id, "ecosystem": ecosystem,
                                         "package": package, "version": v})
                        done.add(pair)
                        if ecosystem != "plain":
                            groups.add((ecosystem, package, vo))
                        cost = cost_of(upgrades)
                        return True
            return False

        while True:
            if walk():
                continue
            if cost >= slots:
                # Rule 4 only binds a plan that takes fewer than `slots` slots;
                # one that takes them all is never short of an upgrade it must
                # have made, however a set of them might close an exposure.
                break
            found = None
            for _weight, dep_id, _adv_id, ecosystem, package, closers in candidates:
                pair = (dep_id, ecosystem, package)
                if pair in done:
                    continue
                key = f"{ecosystem}/{package}"
                found = closing_set(dep_id, key, closers)
                if found is not None:
                    break
            if found is None:
                break
            for u in found:
                upgrades.append(u)
                done.add((u["deployment_id"], u["ecosystem"], u["package"]))
            groups = {(u["ecosystem"], u["package"], versions.order(u["ecosystem"],
                                                                    u["version"]))
                      for u in upgrades if u["ecosystem"] != "plain"}
            cost = cost_of(upgrades)
        return upgrades

    # ---- GET /summary (§11) ----------------------------------------------------------------------

    def summary(self, headers, query):
        caller = self.authenticate(headers)
        self.require_role(caller, "ops")
        with self.store.reading() as cur:
            as_of = self._query_as_of(cur, query)
            known = self._query_known(cur, query, as_of)
            cutoff = Store.cutoff_seq(cur, known) if known is not None else None
            day = Store.highest_day(cur) if as_of is None else as_of
            fleet = self._fleet(cur, day, as_of, cutoff, known is not None)
            risk = overdue = exploited_open = 0
            for e in fleet:
                if e["overdue"]:
                    overdue += 1
                if e["exploited"]:
                    exploited_open += 1
                if e["accepted_until"] is None:
                    risk += domain.weight(e["criticality"], e["severity"],
                                          e["exploited_day"], day, e["fix_by"])
            return 200, {"day": day, "open_exposures": len(fleet), "overdue": overdue,
                         "exploited_open": exploited_open, "risk": risk}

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
        """An import must be a document this service produced (or a stage-1,
        stage-2 or stage-3 export), well-formed and complete. A stage-1 export
        names every package in `plain`; a stage-2 export's releases require
        nothing; a stage-3 export's advisories were never amended or withdrawn
        and there are no acceptances — none of them carries an event log, so the
        floors rise to the highest day the document records."""
        state = doc.get("exposure_state")
        if state not in (1, 2, 3, 4):
            bad()
        required = {"exposure_state", "highest_day", "teams", "deployments", "active_tokens",
                    "issued_tokens", "releases", "advisories", "running", "last_scan",
                    "exposures", "plans", "idempotency"}
        history_fields = ("scan_hist", "setting_hist", "exposure_hist")
        stage4_fields = ("events", "acceptances", "exposure_rev")
        if state == 3:
            required |= set(history_fields)
        elif state == 4:
            required |= set(history_fields) | set(stage4_fields)
        elif any(field in doc for field in history_fields + stage4_fields):
            bad()   # a stage-1/2 export carries none of these; anything else is not one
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
        release_keys = {"ecosystem", "package", "version", "day"}
        if state in (3, 4):
            release_keys |= {"requires"}
        for r in doc["releases"]:
            check_object(r, release_keys, ("package", "version", "day"))
            eco = r.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
            if not versions.is_ecosystem(eco):
                bad()
            need_package(r["package"])
            need_version(eco, r["version"])
            need_day(r["day"])
            if "requires" in r:
                need_requires(eco, r["package"], r["requires"])
        advisory_keys = {"advisory_id", "ecosystem", "package", "ranges", "severity",
                         "likelihood", "published_day", "exploited_day"}
        if state == 4:
            advisory_keys |= {"amended_day", "withdrawn_day"}
        for a in doc["advisories"]:
            check_object(a, advisory_keys,
                         ("advisory_id", "package", "ranges", "severity", "likelihood",
                          "published_day", "exploited_day"))
            need_id(a["advisory_id"])
            eco = a.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
            if not versions.is_ecosystem(eco):
                bad()
            need_package(a["package"])
            need_ranges(eco, a["ranges"])
            need_int(a["severity"], lo=0, hi=100)
            need_int(a["likelihood"], lo=0, hi=1000)
            need_day(a["published_day"])
            if a["exploited_day"] is not None:
                need_day(a["exploited_day"])
            if state == 4:
                for field in ("amended_day", "withdrawn_day"):
                    if a[field] is not None:
                        need_day(a[field])
        exposure_keys = {"deployment_id", "advisory_id", "ecosystem", "package", "version",
                         "opened_day"}
        if state != 4:
            exposure_keys.add("fix_by")
        for e in doc["exposures"]:
            check_object(e, exposure_keys,
                         ("deployment_id", "advisory_id", "package", "version",
                          "opened_day"))
            need_id(e["deployment_id"])
            need_id(e["advisory_id"])
            eco = e.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
            if not versions.is_ecosystem(eco):
                bad()
            need_package(e["package"])
            need_version(eco, e["version"])
            need_day(e["opened_day"])
            if state != 4:
                need_int(e["fix_by"])
        for p in doc["plans"]:
            check_object(p, {"day", "slots", "upgrades"}, ("day", "slots", "upgrades"))
            need_day(p["day"])
            need_int(p["slots"], lo=0, hi=1000)
            if not isinstance(p["upgrades"], list):
                bad()
            for u in p["upgrades"]:
                check_object(u, {"deployment_id", "ecosystem", "package", "version"},
                             ("deployment_id", "package", "version"))
                need_id(u["deployment_id"])
                eco = u.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
                if not versions.is_ecosystem(eco):
                    bad()
                need_package(u["package"])
                need_version(eco, u["version"])
        for i in doc["idempotency"]:
            check_object(i, {"caller", "key", "path", "body_hash", "status", "body"},
                         ("caller", "key", "path", "body_hash", "status", "body"))
            if not isinstance(i["caller"], str) or not isinstance(i["key"], str) \
                    or not isinstance(i["path"], str) or not isinstance(i["body"], str):
                bad()
            if not domain.is_int(i["status"]):
                bad()
        for field in ("yanks", "freezes"):
            if field in doc and not isinstance(doc[field], list):
                bad()
        for y in doc.get("yanks", ()):
            check_object(y, {"ecosystem", "package", "version", "day"},
                         ("package", "version", "day"))
            eco = y.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
            if not versions.is_ecosystem(eco):
                bad()
            need_package(y["package"])
            need_version(eco, y["version"])
            need_day(y["day"])
        for f in doc.get("freezes", ()):
            check_object(f, {"deployment_id", "from", "until", "day"},
                         ("deployment_id", "from", "until", "day"))
            need_id(f["deployment_id"])
            need_day(f["from"])
            need_day(f["until"])
            need_day(f["day"])
        if state in (3, 4):
            self._validate_history(doc, state)
        if state == 4:
            self._validate_stage4(doc)

    def _validate_history(self, doc, state):
        """The per-day history of a stage-3 or stage-4 export: every scan, setting
        change and exposure change the document carries, well-formed."""
        for row in doc["scan_hist"]:
            keys = {"deployment_id", "day", "packages"}
            required = ("deployment_id", "day", "packages")
            if state == 4:
                keys.add("seq")
            check_object(row, keys, required)
            need_id(row["deployment_id"])
            need_day(row["day"])
            if state == 4:
                need_int(row["seq"], lo=0)
            if not isinstance(row["packages"], list):
                bad()
            for p in row["packages"]:
                check_object(p, {"ecosystem", "package", "version"}, ("package", "version"))
                eco = p.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
                if not versions.is_ecosystem(eco):
                    bad()
                need_package(p["package"])
                need_version(eco, p["version"])
        for row in doc["setting_hist"]:
            keys = {"deployment_id", "day", "criticality", "windows"}
            if state == 4:
                keys.add("seq")
            check_object(row, keys, ("deployment_id", "day", "criticality", "windows"))
            need_id(row["deployment_id"])
            need_day(row["day"])
            if state == 4:
                need_int(row["seq"], lo=0)
            need_int(row["criticality"], lo=1, hi=5)
            if not isinstance(row["windows"], list) or not row["windows"]:
                bad()
            seen = set()
            for w in row["windows"]:
                need_int(w, lo=0, hi=6)
                if w in seen:
                    bad()
                seen.add(w)
        if state == 4:
            for row in doc["exposure_hist"]:
                check_object(row, {"rev", "seq", "day", "deployment_id", "advisory_id",
                                   "op", "opened_day"},
                             ("rev", "seq", "day", "deployment_id", "advisory_id", "op"))
                need_int(row["rev"], lo=0)
                need_int(row["seq"], lo=0)
                need_day(row["day"])
                need_id(row["deployment_id"])
                need_id(row["advisory_id"])
                if row["op"] not in ("open", "close"):
                    bad()
                if row["op"] == "open":
                    need_day(row["opened_day"])
                elif row["opened_day"] is not None:
                    bad()
        else:
            for row in doc["exposure_hist"]:
                check_object(row, {"day", "deployment_id", "advisory_id", "op", "ecosystem",
                                   "package", "version", "opened_day", "fix_by"},
                             ("day", "deployment_id", "advisory_id", "op"))
                need_day(row["day"])
                need_id(row["deployment_id"])
                need_id(row["advisory_id"])
                if row["op"] not in ("open", "update", "close"):
                    bad()
                if row["op"] != "close":
                    check_object(row, {"day", "deployment_id", "advisory_id", "op", "ecosystem",
                                       "package", "version", "opened_day", "fix_by"},
                                 ("ecosystem", "package", "version", "opened_day", "fix_by"))
                    eco = row.get("ecosystem", versions.DEFAULT_ECOSYSTEM)
                    if not versions.is_ecosystem(eco):
                        bad()
                    need_package(row["package"])
                    need_version(eco, row["version"])
                    need_day(row["opened_day"])
                    need_int(row["fix_by"])

    def _validate_stage4(self, doc):
        """The stage-4 parts of a stage-4 export: the event log, the acceptances
        and the exposure revisions, well-formed."""
        kinds = {"release", "advisory", "amend", "withdraw", "exploit", "scan", "change",
                 "yank", "freeze", "token", "plan", "accept"}
        seen = set()
        for e in doc["events"]:
            check_object(e, {"seq", "day", "kind", "payload"}, ("seq", "day", "kind", "payload"))
            seq = e["seq"]
            if not domain.is_int(seq) or seq < 1 or seq in seen:
                bad()
            seen.add(seq)
            need_day(e["day"])
            if e["kind"] not in kinds:
                bad()
            if not isinstance(e["payload"], dict):
                bad()
        for a in doc["acceptances"]:
            check_object(a, {"deployment_id", "advisory_id", "from", "until", "day", "seq"},
                         ("deployment_id", "advisory_id", "from", "until", "day", "seq"))
            need_id(a["deployment_id"])
            need_id(a["advisory_id"])
            need_day(a["from"])
            need_day(a["until"])
            need_day(a["day"])
            if a["until"] < a["from"]:
                bad()
            if not domain.is_int(a["seq"]) or a["seq"] < 1:
                bad()
        seen_rev = set()
        for r in doc["exposure_rev"]:
            check_object(r, {"deployment_id", "rev", "seq"},
                         ("deployment_id", "rev", "seq"))
            need_id(r["deployment_id"])
            if not domain.is_int(r["rev"]) or r["rev"] < 1:
                bad()
            if not domain.is_int(r["seq"]) or r["seq"] < 1:
                bad()
            pair = (r["deployment_id"], r["rev"])
            if pair in seen_rev:
                bad()
            seen_rev.add(pair)


class _Bound:
    """A `process(cur, body)` callable bound to a handler method, its caller and extras.

    `fn` is an already-bound `Service._process_*` method, so `self` is supplied; the
    extra positional args (path ids) are appended after `body`.
    """

    def __init__(self, fn, caller, *extra):
        self.fn = lambda cur, body: fn(cur, body, *extra)
        self.caller = caller
