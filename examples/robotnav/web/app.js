"use strict";

const $ = (id) => document.getElementById(id);
const short = (h) => (h || "").replace("blake3:", "").slice(0, 12);

let RUN = null;          // { status, events }
let idx = 0;             // playback cursor
let timer = null;
let counts = { sealed: 0, avoid: 0, clear: 0 };

async function load() {
  const r = await fetch("/api/run");
  if (!r.ok) {
    $("decision").textContent = "no run — run run.sh first";
    return;
  }
  RUN = await r.json();
  const s = RUN.status;
  $("model").textContent = "model " + short(s.model_digest);
  $("signer").textContent = "signer " + short(s.signer_pubkey || "");
  $("frameno").textContent = `frame 0/${s.frames}`;
  reset();
}

function reset() {
  idx = 0;
  counts = { sealed: 0, avoid: 0, clear: 0 };
  $("chain").innerHTML = "";
  updateCounters();
}

function updateCounters() {
  $("c-sealed").textContent = counts.sealed + " sealed";
  $("c-avoid").textContent = counts.avoid + " avoid";
  $("c-clear").textContent = counts.clear + " clear";
}

function step() {
  if (!RUN || idx >= RUN.events.length) {
    if ($("loop").checked) { reset(); } else { return stop(); }
  }
  const e = RUN.events[idx];
  // perception panel
  $("frame").src = `/run/frames/${e.frame_id}.jpg`;
  const dec = $("decision");
  dec.textContent = e.decision === "AVOID" ? "⚠ AVOID" : "✓ CLEAR";
  dec.className = "decision " + e.decision;
  $("frameno").textContent = `frame ${idx + 1}/${RUN.status.frames}`;
  $("latency").textContent = e.latency_ms + " ms";

  // evidence panel
  const li = document.createElement("li");
  li.className = "new";
  const dets = (e.detections || []).map((d) => `${d.cls} ${d.score}`).join(", ") || "—";
  li.innerHTML =
    `<span class="seq">#${e.seq}</span>` +
    `<span class="body">` +
      `<div><span class="tag ${e.decision}">${e.decision}</span> ` +
      `<span class="mono muted">${dets}</span></div>` +
      `<div class="dline">in ${short(e.input_hash)} · out ${short(e.output_hash)}</div>` +
    `</span>` +
    `<span class="sealcheck" title="chained + signed">✓</span>`;
  const chain = $("chain");
  chain.prepend(li);
  counts.sealed++;
  e.decision === "AVOID" ? counts.avoid++ : counts.clear++;
  updateCounters();

  idx++;
}

function play() {
  if (timer) return;
  $("play").textContent = "⏸ Pause";
  const tick = () => { step(); timer = setTimeout(tick, +$("speed").value); };
  timer = setTimeout(tick, 10);
}
function stop() {
  clearTimeout(timer); timer = null;
  $("play").textContent = "▶ Play";
}
$("play").onclick = () => (timer ? stop() : (RUN && idx >= RUN.events.length && reset(), play()));

// ---- auditor ----
async function audit(tamper) {
  const verdict = $("verdict");
  const checks = $("checks");
  verdict.className = "verdict";
  verdict.style.display = "block";
  verdict.textContent = "verifying…";
  checks.innerHTML = "";
  const r = await fetch(`/api/audit?tamper=${tamper ? 1 : 0}`);
  const rep = await r.json();
  const ok = rep.ok === true;
  verdict.className = "verdict " + (ok ? "ok" : "bad");
  verdict.textContent = ok
    ? "✓ BUNDLE VERIFIED — signed build, full chain, cross-anchor. No secret used."
    : (tamper
        ? "✗ TAMPERED BUNDLE REJECTED — one flipped byte breaks the proof."
        : "✗ verification failed");
  (rep.checks || []).forEach((c) => {
    const li = document.createElement("li");
    li.innerHTML =
      `<span class="mark ${c.ok ? "ok" : "bad"}">${c.ok ? "✓" : "✗"}</span>` +
      `<span>${c.name}</span>` +
      `<span class="detail">${detailOf(c)}</span>`;
    checks.appendChild(li);
  });
}
function detailOf(c) {
  const d = c.detail;
  if (d == null) return "";
  if (typeof d === "string") return d.slice(0, 60);
  if (d.entries != null) return `${d.entries} entries`;
  if (d.ai_inference_entries != null) return `${d.ai_inference_entries} anchored`;
  if (d.keys != null) return `${d.keys} keys`;
  if (d.permit_digest) return short(d.permit_digest);
  return "";
}
$("verify").onclick = () => audit(false);
$("tamper").onclick = () => audit(true);

load();
