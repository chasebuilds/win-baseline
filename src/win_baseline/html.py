"""Self-contained HTML gap report in a frosted-glass style.

No external requests: no web fonts, no CDN scripts, no images. Light and dark
themes follow prefers-color-scheme, with a toggle. Data is embedded as JSON.
"""

from __future__ import annotations

import html
import json

from win_baseline.evaluate import Report
from win_baseline.report import report_dict

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --rack: #2f2924; --led: #4fd1a1;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .22); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .55); --card-hi: rgba(255, 255, 255, .8); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1a8a65; --good-bg: rgba(31, 154, 114, .14); --bad: #b83f27; --bad-bg: rgba(226, 88, 58, .14); --warn: #9a5f0d; --warn-bg: rgba(200, 130, 20, .15);
  --flat: rgba(42, 32, 25, .08);
  --solid: #2a2019; --solid-fg: #fbf5ee;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SF Mono", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --led: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .7); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .34); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .58); --card-hi: rgba(70, 54, 42, .78); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --flat: rgba(246, 236, 226, .1); --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --led: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .7); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .34); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .58); --card-hi: rgba(70, 54, 42, .78); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --flat: rgba(246, 236, 226, .1); --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .window { right: 9%; top: 11%; width: 24%; height: 34%; border-radius: 4px; background: linear-gradient(160deg, var(--glow), var(--wall-2)); opacity: .9 }
.room .rack { left: 17%; bottom: 30%; width: 90px; height: 240px; border-radius: 8px;
  background: repeating-linear-gradient(180deg, var(--rack) 0 26px, rgba(255,255,255,.08) 26px 28px), var(--rack);
  box-shadow: 0 20px 40px -20px rgba(0,0,0,.5) }
.room .rack::after { content: ""; position: absolute; right: 12px; top: 10px; width: 6px; height: 220px;
  background: repeating-linear-gradient(180deg, var(--led) 0 4px, transparent 4px 28px); opacity: .85 }
.room .lamp { left: 30%; top: 14%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; padding: 18px 16px 110px }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2); border: 0; font: inherit; cursor: pointer }
.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }
.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2) }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .5 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap; text-transform: uppercase; letter-spacing: .03em }
.pill.pass { background: var(--good-bg); color: var(--good) }
.pill.fail { background: var(--bad-bg); color: var(--bad) }
.pill.missing { background: var(--warn-bg); color: var(--warn) }
.pill.unknown, .pill.flat { background: var(--flat); color: var(--ink-2) }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 14px }
.grid2.wide { grid-template-columns: repeat(auto-fit, minmax(min(100%, 540px), 1fr)) }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 72ch }
.fc { display: grid; grid-template-columns: minmax(140px, 230px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 6px; align-items: center }
.fc .name { font-size: 13px; min-width: 0 }
.fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.ftrack { position: relative; height: 22px; border-radius: 6px; background: var(--flat) }
.ftrack .fill { position: absolute; left: 0; top: 5px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c) }
.fc .val { font-size: 12px; text-align: right; white-space: nowrap }
table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
.scroll { overflow-x: auto }
.scroll table { min-width: 560px }
code, pre { font-family: var(--f-num); font-size: 12px }
pre { margin: 6px 0 0; padding: 10px 12px; border-radius: 12px; background: var(--flat); overflow-x: auto; white-space: pre }
details summary { cursor: pointer; color: var(--ink-2); font-size: 12px }
.filters { display: flex; flex-wrap: wrap; gap: 6px }
.filters button { font: inherit; font-size: 12px; border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink-2); padding: 5px 12px; border-radius: var(--r-pill); cursor: pointer }
.filters button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }
.draft-banner { padding: 12px 16px; border-radius: 14px; background: var(--warn-bg); color: var(--warn); font-weight: 600 }
.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: 16px; display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible, summary:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }
a { color: inherit }
@media (prefers-reduced-motion: reduce) { .view { animation: none } .card { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .room .rack { display: none } }
@media (max-width: 520px) { .who span { display: none } .fc { grid-template-columns: minmax(0, 1fr) auto } .fc .name { grid-column: 1 / -1 } .tile .big { font-size: 24px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="window"></i><i class="rack"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>WB</b><span>win-baseline</span></div>
    <div class="mid" id="mid"></div>
    <button class="chip" id="theme" type="button" aria-label="Switch light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="controls">Controls</button>
  <button type="button" data-view="sources">Sources</button>
  <button type="button" data-view="drafts">Drafts</button>
</nav>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById("data").textContent);
const stage = document.getElementById("stage");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const C = D.summary.counts;
const scoreColor = s => s == null ? "var(--ink-3)" : s >= 85 ? "var(--good)" : s >= 60 ? "var(--warn)" : "var(--me)";
document.getElementById("mid").textContent = `${D.snapshot.name} against ${D.baseline.name}`;
let filter = "issues";

function overview() {
  const s = D.summary.score;
  return `<div class="head"><div><h1>Hardening gap report</h1>
    <p class="sub">Snapshot <b>${esc(D.snapshot.name)}</b> compared with <b>${esc(D.baseline.name)}</b>. ${esc(D.baseline.description)}</p></div>
    <span class="tag">${D.summary.controls} controls</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Weighted score</span><span class="big num">${s == null ? "n/a" : s}<small>/100</small></span><span class="note">pass share, high severity counts 3x</span></div>
    <div class="card lift tile"><span class="lbl">Failing</span><span class="big num">${C.fail}</span><span class="pill fail">fail</span></div>
    <div class="card lift tile"><span class="lbl">Missing</span><span class="big num">${C.missing}</span><span class="pill missing">not set</span></div>
    <div class="card lift tile"><span class="lbl">Passing</span><span class="big num">${C.pass}<small>/${D.summary.controls}</small></span><span class="pill pass">pass</span></div>
  </div>
  <section class="card panel-card"><h2>Score by area</h2>
    <div class="fc">${D.areas.map(a => `<div class="name">${esc(a.area)}<small>${a.counts.pass} pass, ${a.counts.fail} fail, ${a.counts.missing} missing, ${a.counts.unknown} unknown</small></div>
      <div class="ftrack" role="img" aria-label="${esc(a.area)} score ${a.score == null ? "n/a" : a.score}"><i class="fill" style="width:${a.score || 0}%;--c:${scoreColor(a.score)}"></i></div>
      <div class="val num">${a.score == null ? "n/a" : a.score}</div>`).join("")}</div>
  </section>
  <section class="card panel-card solid-read"><h2>How to read this</h2>
    <p><b>Missing</b> means a source of the right kind was given but the setting is not in it, so Windows uses its default. <b>Unknown</b> means no source of that kind was given. Scores leave unknown controls out.</p>
    <p>Remediation snippets on the Drafts view are drafts for a person to review. This tool never applies changes.</p></section>`;
}

function row(r) {
  const prov = r.provenance.length > 1 ? `<details><summary>${r.provenance.length} sources${r.conflict ? ", conflict" : ""}</summary><pre>${r.provenance.map(h => esc(`${h.action.padEnd(7)} ${h.source} (${h.layer}): ${JSON.stringify(h.value)}`)).join("\n")}</pre></details>` : "";
  const ref = r.reference ? `<a href="${esc(r.reference)}" rel="noreferrer">reference</a>` : "";
  return `<tr><td><span class="pill ${r.status}">${r.status}</span></td>
    <td><b>${esc(r.id)}</b> ${esc(r.title)}<div class="note">${esc(r.explanation)}</div>${prov}
      <details><summary>why and setting</summary><p class="note">${esc(r.rationale)}</p><code>${esc(r.setting)}</code> ${ref}</details></td>
    <td class="num">${esc(r.current)}</td><td class="num">${esc(r.expected)}</td><td>${esc(r.severity)}</td></tr>`;
}
function controls() {
  const keep = r => filter === "all" || (filter === "issues" ? r.status !== "pass" : r.status === filter);
  const btn = (k, label) => `<button type="button" data-filter="${k}" aria-pressed="${filter === k}">${label}</button>`;
  return `<div class="head"><div><h1>Controls by area</h1><p class="sub">Current value is the effective value after precedence.</p></div>
    <div class="filters">${btn("issues", "Issues")}${btn("all", "All")}${btn("fail", "Fail")}${btn("missing", "Missing")}${btn("unknown", "Unknown")}${btn("pass", "Pass")}</div></div>
  ${D.areas.map(a => { const rows = D.results.filter(r => r.area === a.area && keep(r)); if (!rows.length) return "";
    return `<section class="card panel-card solid-read"><h2>${esc(a.area)} <span class="pill flat">score ${a.score == null ? "n/a" : a.score}</span></h2>
      <div class="scroll"><table><thead><tr><th>Status</th><th>Control</th><th>Current</th><th>Expected</th><th>Severity</th></tr></thead>
      <tbody>${rows.map(row).join("")}</tbody></table></div></section>`; }).join("") || `<p class="sub">Nothing matches this filter.</p>`}`;
}
function sources() {
  const conflicts = D.results.filter(r => r.conflict);
  return `<div class="head"><div><h1>Sources and precedence</h1><p class="sub">Layers apply in the order local, site, domain, OU. A later layer overwrites an earlier one; within a layer, later files win.</p></div></div>
  <section class="card panel-card solid-read"><h2>Inputs, lowest precedence first</h2><div class="scroll"><table><thead><tr><th>Layer</th><th>File</th><th>Kind</th><th>Encoding</th><th>Entries</th></tr></thead>
    <tbody>${D.snapshot.sources.map(s => `<tr><td>${esc(s.layer)}</td><td><code>${esc(s.label)}</code>${s.warnings.map(w => `<div class="note">warning: ${esc(w)}</div>`).join("")}</td><td>${esc(s.kind)}</td><td>${esc(s.encoding)}</td><td class="num">${s.operations}</td></tr>`).join("")}</tbody></table></div></section>
  <section class="card panel-card solid-read"><h2>Settings set by more than one source (${conflicts.length})</h2>
    ${conflicts.length ? `<div class="scroll"><table><thead><tr><th>Control</th><th>Winner</th><th>History</th></tr></thead><tbody>${conflicts.map(r => `<tr><td><b>${esc(r.id)}</b> ${esc(r.title)}</td><td>${esc(r.effective_source || "deleted")} <span class="note">${esc(r.effective_layer)}</span></td><td><pre>${r.provenance.map(h => esc(`${h.action} ${h.source} (${h.layer}): ${JSON.stringify(h.value)}`)).join("\n")}</pre></td></tr>`).join("")}</tbody></table></div>` : `<p class="note">No overlapping settings.</p>`}</section>`;
}
function drafts() {
  const todo = D.results.filter(r => r.remediation_draft);
  return `<div class="head"><div><h1>Remediation drafts</h1><p class="sub">Starting points only. Review, test on a lab machine, then use your own change process.</p></div></div>
  <div class="draft-banner">DRAFTS. win-baseline does not apply these and has not tested them on any machine.</div>
  ${todo.length ? `<div class="grid2 wide">${todo.map(r => `<section class="card panel-card solid-read"><h2>${esc(r.id)} <span class="pill ${r.status}">${r.status}</span></h2><p class="note">${esc(r.title)}</p><pre>${esc(r.remediation_draft)}</pre></section>`).join("")}</div>` : `<p class="sub">Nothing to draft: every assessed control passed.</p>`}`;
}

const VIEWS = {overview, controls, sources, drafts};
let current = "overview";
function show(name, keepHash) {
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  stage.querySelectorAll("[data-filter]").forEach(b => b.addEventListener("click", () => { filter = b.dataset.filter; show("controls", true) }));
  if (!keepHash) { try { history.replaceState(null, "", "#" + current) } catch (_) {} }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
document.getElementById("theme").addEventListener("click", () => {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  root.dataset.theme = dark ? "light" : "dark";
});
const forced = new URLSearchParams(location.search).get("theme");
if (forced === "dark" || forced === "light") document.documentElement.dataset.theme = forced;
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""


def to_html(report: Report) -> str:
    data = json.dumps(report_dict(report), ensure_ascii=False).replace("<", "\\u003c")
    title = html.escape(f"win-baseline report: {report.snapshot.name}")
    return TEMPLATE.replace("__TITLE__", title).replace("__DATA__", data)
