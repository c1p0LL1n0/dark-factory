"""The operations dashboard for the Exposure stage-2 service (spec stage-2.md).

`GET /dashboard` serves this page. It needs no token and is served by the service
itself; the page loads nothing from any other host — every script and style is
inline and the only requests it makes are same-origin calls to this service's own
`/summary` and `/exposures`.

The page exposes the `data-testid` attributes the spec table names. Before the
`dashboard-open` step succeeds, no `summary-*` or `exposure-*` element is visible:
the whole fleet section is hidden until the token in `dashboard-token` is accepted.
"""
from __future__ import annotations

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a2e; }
  h1 { font-size: 1.4rem; }
  .controls { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin-bottom: 1rem; }
  input[type=text] { padding: .4rem .5rem; min-width: 16rem; }
  button, select { padding: .4rem .8rem; }
  #dashboard-error { color: #b00020; border: 1px solid #b00020; border-radius: 4px;
                     padding: .6rem .8rem; margin: .8rem 0; display: none; }
  #summary { display: flex; gap: 1.5rem; flex-wrap: wrap; margin: 1rem 0; }
  #summary .cell { border: 1px solid #d0d0e0; border-radius: 6px; padding: .6rem .9rem; }
  #summary .cell .label { display: block; font-size: .75rem; color: #666; }
  #summary .cell .value { font-size: 1.3rem; font-weight: 600; }
  .exposure-row { display: flex; gap: 1rem; border-bottom: 1px solid #eee; padding: .35rem 0; }
  .exposure-row span { min-width: 7rem; }
  #fleet { display: none; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div class="controls">
  <label for="dashboard-token">Ops token</label>
  <input type="text" id="dashboard-token" data-testid="dashboard-token" autocomplete="off">
  <button type="button" id="dashboard-open" data-testid="dashboard-open">Open</button>
  <button type="button" id="dashboard-refresh" data-testid="dashboard-refresh">Refresh</button>
</div>
<div id="dashboard-error" data-testid="dashboard-error" role="alert"></div>
<div id="fleet">
  <div id="summary">
    <div class="cell"><span class="label">Day</span>
      <span class="value" id="summary-day" data-testid="summary-day"></span></div>
    <div class="cell"><span class="label">Open exposures</span>
      <span class="value" id="summary-open-exposures" data-testid="summary-open-exposures"></span></div>
    <div class="cell"><span class="label">Overdue</span>
      <span class="value" id="summary-overdue" data-testid="summary-overdue"></span></div>
    <div class="cell"><span class="label">Exploited open</span>
      <span class="value" id="summary-exploited-open" data-testid="summary-exploited-open"></span></div>
    <div class="cell"><span class="label">Risk</span>
      <span class="value" id="summary-risk" data-testid="summary-risk"></span></div>
  </div>
  <div class="controls">
    <label for="exposures-ecosystem">Ecosystem</label>
    <select id="exposures-ecosystem" data-testid="exposures-ecosystem">
      <option value="">every ecosystem</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </div>
  <div id="exposures" data-testid="exposures"></div>
</div>
<script>
(function () {
  "use strict";
  var tokenInput = document.getElementById("dashboard-token");
  var openBtn = document.getElementById("dashboard-open");
  var refreshBtn = document.getElementById("dashboard-refresh");
  var errorEl = document.getElementById("dashboard-error");
  var fleetEl = document.getElementById("fleet");
  var ecoSelect = document.getElementById("exposures-ecosystem");
  var exposuresEl = document.getElementById("exposures");

  function authHeaders() {
    return { "Authorization": "Bearer " + tokenInput.value };
  }

  function showError(message) {
    errorEl.textContent = message;
    errorEl.style.display = "block";
    fleetEl.style.display = "none";
  }

  function clearError() {
    errorEl.textContent = "";
    errorEl.style.display = "none";
  }

  function integer(value) {
    return String(Math.trunc(Number(value)));
  }

  function renderSummary(summary) {
    document.getElementById("summary-day").textContent = integer(summary.day);
    document.getElementById("summary-open-exposures").textContent =
      integer(summary.open_exposures);
    document.getElementById("summary-overdue").textContent = integer(summary.overdue);
    document.getElementById("summary-exploited-open").textContent =
      integer(summary.exploited_open);
    document.getElementById("summary-risk").textContent = integer(summary.risk);
  }

  function stateOf(exposure) {
    if (exposure.exploited) { return "exploited"; }
    if (exposure.overdue) { return "overdue"; }
    return "open";
  }

  function renderExposures(exposures) {
    while (exposuresEl.firstChild) { exposuresEl.removeChild(exposuresEl.firstChild); }
    exposures.forEach(function (exposure) {
      var rowId = "exposure-" + exposure.deployment_id + "/" + exposure.advisory_id;
      var row = document.createElement("div");
      row.className = "exposure-row";
      row.setAttribute("data-testid", rowId);
      var cells = [
        [rowId + "-package", exposure.ecosystem + " " + exposure.package],
        [rowId + "-version", exposure.version],
        [rowId + "-due", integer(exposure.fix_by)],
        [rowId + "-state", stateOf(exposure)]
      ];
      cells.forEach(function (cell) {
        var span = document.createElement("span");
        span.setAttribute("data-testid", cell[0]);
        span.textContent = cell[1];
        row.appendChild(span);
      });
      exposuresEl.appendChild(row);
    });
  }

  function loadExposures() {
    var ecosystem = ecoSelect.value;
    var url = "/exposures?limit=50" +
      (ecosystem ? "&ecosystem=" + encodeURIComponent(ecosystem) : "");
    return fetch(url, { headers: authHeaders() }).then(function (response) {
      if (!response.ok) { throw new Error("GET /exposures answered " + response.status); }
      return response.json();
    }).then(function (body) {
      renderExposures(body.exposures || []);
    });
  }

  function loadFleet() {
    return fetch("/summary", { headers: authHeaders() }).then(function (response) {
      if (!response.ok) {
        return response.json().catch(function () { return null; }).then(function (body) {
          var message = body && body.error && body.error.message
            ? body.error.message : "the token is not the ops token";
          throw new Error(message);
        });
      }
      return response.json();
    }).then(function (summary) {
      clearError();
      renderSummary(summary);
      fleetEl.style.display = "block";
      return loadExposures();
    }).catch(function (error) {
      showError(error && error.message ? error.message : "could not read the fleet");
    });
  }

  openBtn.addEventListener("click", loadFleet);
  refreshBtn.addEventListener("click", loadFleet);
  ecoSelect.addEventListener("change", function () {
    if (fleetEl.style.display !== "none") {
      loadExposures().catch(function (error) {
        showError(error && error.message ? error.message : "could not read the fleet");
      });
    }
  });
})();
</script>
</body>
</html>
"""