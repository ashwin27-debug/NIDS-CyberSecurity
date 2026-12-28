const $ = (id) => document.getElementById(id);
const escapeHTML = (v) =>
  String(v).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));

const STORAGE_EVENTS = "nids-web-events-v2";
const STORAGE_RULES = "nids-web-rules-v2";

const defaultRules = [
  { id: "SSH-BRUTE-007", name: "SSH / Port 22 Attempts", severity: "high", enabled: true, pattern: /(ssh|port[=\s:]22\b|brute|failed login|repeated connection)/i, desc: "Flags repeated SSH, login, or port 22 connection bursts." },
  { id: "OUT-ANOM-014", name: "Unusual Outbound Traffic", severity: "critical", enabled: true, pattern: /(outbound|exfil|c2|beacon|8443|4444|suspicious external)/i, desc: "Flags unexpected outbound connections or uncommon external ports." },
  { id: "DNS-VOL-011", name: "DNS Query Spike", severity: "medium", enabled: true, pattern: /(dns|port[=\s:]53\b|txt query|nxdomain|domain)/i, desc: "Flags unusual DNS volume, TXT lookups, or rare domains." },
  { id: "UDP-SCAN-009", name: "UDP / Port Scan Pattern", severity: "medium", enabled: true, pattern: /(udp|scan|probe|snmp|161\b|nmap)/i, desc: "Flags repeated UDP probes or port scanning activity." },
  { id: "ICMP-SWP-005", name: "ICMP Sweep / Flood", severity: "medium", enabled: true, pattern: /(icmp|ping|sweep|echo)/i, desc: "Flags ICMP host discovery sweeps or echo bursts." },
  { id: "DHCP-NEW-002", name: "New Device / LAN Discovery", severity: "low", enabled: true, pattern: /(dhcp|arp|new device|broadcast|255\b)/i, desc: "Flags newly observed LAN endpoints or broadcast discovery." }
];

const initialEvents = [
  { id: 1, name: "Unexpected outbound traffic", source: "192.168.1.31", destination: "203.0.113.42", protocol: "TCP", severity: "critical", time: "10:36:07", status: "open", port: "443 → 8443", rule: "OUT-ANOM-014", desc: "Outbound TCP connection to an unrecognized external IP on a non-standard port exceeding sample baseline volume." },
  { id: 2, name: "Repeated connection attempts", source: "192.168.1.24", destination: "192.168.1.1", protocol: "TCP", severity: "high", time: "10:42:18", status: "open", port: "51822 → 22", rule: "SSH-BRUTE-007", desc: "Multiple consecutive TCP SYN attempts directed at the gateway management interface within a short window." },
  { id: 3, name: "Connection policy mismatch", source: "192.168.1.12", destination: "192.168.1.10", protocol: "TCP", severity: "high", time: "10:21:39", status: "reviewing", port: "49112 → 445", rule: "POL-SMB-003", desc: "Internal host attempted communication outside its documented segmentation policy rule." },
  { id: 4, name: "Unusual DNS request volume", source: "192.168.1.18", destination: "8.8.8.8", protocol: "DNS", severity: "medium", time: "10:39:51", status: "open", port: "53", rule: "DNS-VOL-011", desc: "Higher-than-normal burst of DNS queries observed from a single client endpoint." },
  { id: 5, name: "Unusual UDP packet pattern", source: "192.168.1.42", destination: "192.168.1.1", protocol: "UDP", severity: "medium", time: "10:28:12", status: "open", port: "161", rule: "UDP-SCAN-009", desc: "Repeated UDP probes hitting service ports across the local gateway." },
  { id: 6, name: "Repeated connection attempts", source: "192.168.1.24", destination: "192.168.1.1", protocol: "TCP", severity: "high", time: "10:08:26", status: "open", port: "50291 → 22", rule: "SSH-BRUTE-007", desc: "Earlier burst of repeated connection attempts matching the same source host." },
  { id: 7, name: "New device observed", source: "192.168.1.56", destination: "192.168.1.255", protocol: "UDP", severity: "low", time: "10:31:44", status: "resolved", port: "67/68", rule: "DHCP-NEW-002", desc: "Broadcast DHCP discovery from a newly seen MAC address on the LAN segment." },
  { id: 8, name: "DNS query to uncommon domain", source: "192.168.1.27", destination: "1.1.1.1", protocol: "DNS", severity: "low", time: "10:15:02", status: "open", port: "53", rule: "DNS-NEW-004", desc: "Lookup requested for a domain not previously seen in the sample baseline history." }
];

const simPool = [
  { name: "ICMP sweep detected", source: "192.168.1.73", destination: "192.168.1.255", protocol: "ICMP", severity: "medium", port: "Echo", rule: "ICMP-SWP-005", desc: "Sequential ICMP echo requests observed across local addresses during simulation." },
  { name: "High-rate SYN burst", source: "192.168.1.44", destination: "192.168.1.10", protocol: "TCP", severity: "critical", port: "443", rule: "OUT-ANOM-014", desc: "Elevated SYN packet rate targeting an internal endpoint during simulation." },
  { name: "DNS TXT query spike", source: "192.168.1.19", destination: "8.8.4.4", protocol: "DNS", severity: "high", port: "53", rule: "DNS-VOL-011", desc: "Repeated oversized DNS TXT lookups flagged for review in simulation." },
  { name: "Routine DHCP broadcast", source: "192.168.1.5", destination: "192.168.1.255", protocol: "UDP", severity: "low", port: "67/68", rule: "DHCP-NEW-002", desc: "Periodic LAN lease request observed during simulation." }
];

const sampleLogText = [
  "2026-12-28 10:15:22 SRC=192.168.1.44 DST=203.0.113.9 PROTO=TCP PORT=22 SSH repeated failed login attempt",
  "2026-12-28 10:16:04 SRC=192.168.1.18 DST=8.8.8.8 PROTO=DNS PORT=53 Elevated DNS TXT query volume detected",
  "2026-12-28 10:17:19 SRC=192.168.1.60 DST=198.51.100.7 PROTO=TCP PORT=8443 Suspicious external outbound beacon",
  "2026-12-28 10:18:02 SRC=192.168.1.73 DST=192.168.1.255 PROTO=ICMP ICMP ping sweep across subnet",
  "2026-12-28 10:18:45 SRC=192.168.1.92 DST=192.168.1.255 PROTO=UDP PORT=67 DHCP new device broadcast"
].join("\n");

const ranges = {
  "24h": {
    total: 1284,
    label: "events in last 24 hours (sample)",
    axis: ["00:00", "04:00", "08:00", "12:00", "16:00", "20:00", "Now"],
    times: ["00:00", "01:00", "02:00", "03:00", "04:00", "05:00", "06:00", "07:00", "08:00", "09:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00", "16:00", "17:00", "18:00", "19:00", "20:00", "21:00", "22:00", "23:00"],
    values: [22, 28, 24, 40, 34, 48, 39, 54, 45, 38, 62, 52, 68, 57, 73, 61, 82, 69, 77, 64, 88, 72, 84, 76],
    base:   [18, 21, 19, 23, 22, 26, 24, 28, 25, 27, 30, 28, 32, 29, 31, 30, 34, 31, 33, 32, 35, 33, 36, 34]
  },
  "7d": {
    total: 8940,
    label: "events in last 7 days (sample)",
    axis: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
    times: ["Mon AM", "Mon PM", "Tue AM", "Tue PM", "Wed AM", "Wed PM", "Thu AM", "Thu PM", "Fri AM", "Fri PM", "Sat AM", "Sat PM", "Sun AM", "Sun PM"],
    values: [38, 52, 46, 63, 55, 71, 49, 68, 84, 74, 58, 62, 47, 54],
    base:   [32, 36, 34, 39, 37, 42, 36, 40, 44, 41, 35, 37, 32, 34]
  },
  "30d": {
    total: 36412,
    label: "events in last 30 days (sample)",
    axis: ["W1", "W1+", "W2", "W2+", "W3", "W4", "Today"],
    times: ["D1", "D3", "D5", "D7", "D9", "D11", "D13", "D15", "D17", "D19", "D21", "D23", "D25", "D27", "D30"],
    values: [41, 48, 44, 59, 63, 54, 72, 66, 78, 70, 82, 74, 69, 86, 79],
    base:   [34, 36, 35, 40, 41, 39, 44, 42, 46, 43, 47, 45, 43, 48, 46]
  }
};

const triageGuidance = {
  critical: [
    "Verify whether the source and destination hosts are authorized to communicate.",
    "Check firewall/proxy logs and packet captures for session context.",
    "Isolate the endpoint on your lab network only if unauthorized behavior is confirmed."
  ],
  high: [
    "Review repeated attempts in authentication or gateway logs from the source IP.",
    "Confirm port usage against your documented network segmentation policy.",
    "Monitor for follow-up alerts from the same host over the next hour."
  ],
  medium: [
    "Compare query or packet frequency against the normal endpoint baseline.",
    "Inspect process or service ownership on the generating device.",
    "Adjust JS rule toggles if traffic is expected in your test dataset."
  ],
  low: [
    "Record the new host or domain in your lab inventory baseline.",
    "No immediate escalation needed unless paired with higher-severity events."
  ]
};

const sevOrder = { critical: 4, high: 3, medium: 2, low: 1 };
let events = loadEvents();
let rules = loadRules();
let nextId = events.reduce((m, e) => Math.max(m, e.id || 0), 0) + 1;
let activeRange = "24h";
let sortKey = "severity";
let sortDir = -1;
let simTimer = null;
let chartPoints = [];
let toastTimer = null;

function loadEvents() {
  try {
    const raw = localStorage.getItem(STORAGE_EVENTS);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length) return parsed;
    }
  } catch {}
  return initialEvents.map((e) => ({ ...e }));
}
function saveEvents() {
  try { localStorage.setItem(STORAGE_EVENTS, JSON.stringify(events)); } catch {}
}
function loadRules() {
  let savedMap = {};
  try { savedMap = JSON.parse(localStorage.getItem(STORAGE_RULES) || "{}"); } catch {}
  return defaultRules.map((r) => ({ ...r, enabled: savedMap[r.id] !== undefined ? Boolean(savedMap[r.id]) : r.enabled }));
}
function saveRules() {
  const map = {};
  rules.forEach((r) => { map[r.id] = r.enabled; });
  try { localStorage.setItem(STORAGE_RULES, JSON.stringify(map)); } catch {}
}

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function getEventIcon(protocol) {
  if (protocol === "DNS") return '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>';
  if (protocol === "UDP") return '<svg viewBox="0 0 24 24"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>';
  if (protocol === "ICMP") return '<svg viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>';
  return '<svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>';
}

function updateKPIs() {
  const openList = events.filter((e) => e.status !== "resolved");
  const highCount = events.filter((e) => e.severity === "high" || e.severity === "critical").length;
  const activeRules = rules.filter((r) => r.enabled).length;
  $("totalEvents").textContent = (ranges[activeRange].total + Math.max(0, events.length - initialEvents.length)).toLocaleString();
  $("highEvents").textContent = String(highCount).padStart(2, "0");
  $("openAlerts").textContent = String(openList.length).padStart(2, "0");
  $("activeRulesKpi").innerHTML = `${String(activeRules).padStart(2, "0")}<span class="metric-unit"> / ${String(rules.length).padStart(2, "0")}</span>`;
  $("navEventCount").textContent = String(events.length).padStart(2, "0");
  $("navAlertCount").textContent = String(openList.length).padStart(2, "0");
  $("navRuleCount").textContent = String(activeRules);
}

/* Dynamic Protocol Donut computed from actual events */
function renderProtocolMix() {
  const counts = { TCP: 0, UDP: 0, DNS: 0, Other: 0 };
  events.forEach((e) => {
    const p = (e.protocol || "").toUpperCase();
    if (p === "TCP" || p === "UDP" || p === "DNS") counts[p]++;
    else counts.Other++;
  });
  const total = Math.max(1, events.length);
  const pct = (n) => Math.round((n / total) * 100);
  const pTcp = pct(counts.TCP), pUdp = pct(counts.UDP), pDns = pct(counts.DNS);
  const pOth = Math.max(0, 100 - pTcp - pUdp - pDns);

  $("donutTotal").textContent = String(events.length);
  $("donutChart").style.background =
    `conic-gradient(#22d3ee 0 ${pTcp}%, #818cf8 ${pTcp}% ${pTcp + pUdp}%, #5eead4 ${pTcp + pUdp}% ${pTcp + pUdp + pDns}%, #64748b ${pTcp + pUdp + pDns}% 100%)`;

  const items = [
    { name: "TCP", color: "#22d3ee", val: pTcp },
    { name: "UDP", color: "#818cf8", val: pUdp },
    { name: "DNS", color: "#5eead4", val: pDns },
    { name: "Other", color: "#64748b", val: pOth }
  ];
  $("protocolList").innerHTML = items.map((it) => `
    <div>
      <span class="protocol-name"><i class="protocol-dot" style="background:${it.color}"></i>${it.name}</span>
      <strong>${it.val}%</strong>
      <span class="protocol-bar"><i style="width:${it.val}%;background:${it.color}"></i></span>
    </div>`).join("");
}

function renderEvents(newIds = []) {
  const newSet = new Set(Array.isArray(newIds) ? newIds : [newIds]);
  const query = $("eventSearch").value.trim().toLowerCase();
  const severity = $("severityFilter").value;
  let filtered = events.filter((e) => {
    const hay = [e.name, e.source, e.destination, e.protocol, e.status, e.rule].join(" ").toLowerCase();
    return hay.includes(query) && (severity === "all" || e.severity === severity);
  });

  filtered.sort((a, b) => {
    if (sortKey === "severity") return (sevOrder[a.severity] - sevOrder[b.severity]) * sortDir;
    return String(a[sortKey]).localeCompare(String(b[sortKey])) * sortDir;
  });

  $("eventsBody").innerHTML = filtered.length
    ? filtered.map((e) => `
      <tr data-id="${e.id}" class="${newSet.has(e.id) ? "new-row" : ""}" tabindex="0">
        <td><span class="event-name"><span class="event-dot">${getEventIcon(e.protocol)}</span>${escapeHTML(e.name)}</span></td>
        <td><span class="ip">${escapeHTML(e.source)}</span></td>
        <td><span class="ip">${escapeHTML(e.destination)}</span></td>
        <td><span class="protocol-label">${escapeHTML(e.protocol)}</span></td>
        <td><span class="severity severity-${escapeHTML(e.severity)}">${escapeHTML(e.severity)}</span></td>
        <td><span class="triage-badge triage-${escapeHTML(e.status)}">${escapeHTML(e.status)}</span></td>
        <td class="time-cell">${escapeHTML(e.time)}</td>
      </tr>`).join("")
    : '<tr><td colspan="7" class="empty-row">No events match your current filters.</td></tr>';

  $("eventCount").textContent = `Showing ${filtered.length} of ${events.length} events`;

  $("eventsBody").querySelectorAll("tr[data-id]").forEach((row) => {
    const id = Number(row.dataset.id);
    row.addEventListener("click", () => openDrawer(id));
    row.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); openDrawer(id); }
    });
  });

  updateKPIs();
  renderProtocolMix();
}

function renderAlerts() {
  const top = [...events]
    .filter((e) => e.status !== "resolved")
    .sort((a, b) => sevOrder[b.severity] - sevOrder[a.severity])
    .slice(0, 4);

  $("alertList").innerHTML = top.length
    ? top.map((a) => `
      <div class="alert-item" data-id="${a.id}" tabindex="0" role="button">
        <span class="alert-marker ${escapeHTML(a.severity)}"></span>
        <div class="alert-copy">
          <strong>${escapeHTML(a.name)}</strong>
          <small>${escapeHTML(a.source)} → ${escapeHTML(a.destination)}</small>
        </div>
        <span class="alert-time">${escapeHTML(String(a.time).slice(0, 5))}</span>
      </div>`).join("")
    : '<p class="empty-row" style="margin:0;padding:18px 0">All alerts are resolved.</p>';

  $("alertList").querySelectorAll(".alert-item").forEach((item) => {
    const id = Number(item.dataset.id);
    item.addEventListener("click", () => openDrawer(id));
    item.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); openDrawer(id); }
    });
  });
}

/* Traffic Chart with Hover Crosshair */
function drawTrafficChart(hoverIdx = -1) {
  const canvas = $("trafficChart");
  if (!canvas) return;
  const ds = ranges[activeRange];
  $("chartTotal").textContent = (ds.total + Math.max(0, events.length - initialEvents.length)).toLocaleString();
  $("chartWindowLabel").textContent = ds.label;
  $("chartAxis").innerHTML = ds.axis.map((t) => `<span>${escapeHTML(t)}</span>`).join("");

  const rect = canvas.getBoundingClientRect();
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.max(1, Math.floor(rect.width * ratio));
  canvas.height = Math.max(1, Math.floor(rect.height * ratio));
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);

  const w = rect.width, h = rect.height;
  const pad = { left: 8, right: 8, top: 14, bottom: 8 };
  const cw = w - pad.left - pad.right, ch = h - pad.top - pad.bottom;

  for (let i = 0; i < 4; i++) {
    const y = pad.top + (ch / 3) * i;
    ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y);
    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)"; ctx.lineWidth = 1;
    ctx.setLineDash([4, 6]); ctx.stroke(); ctx.setLineDash([]);
  }

  const maxV = Math.max(...ds.values, 100);
  const pt = (arr, i) => ({ x: pad.left + (i / (arr.length - 1)) * cw, y: pad.top + ch - (arr[i] / maxV) * ch });
  chartPoints = ds.values.map((v, i) => ({ ...pt(ds.values, i), v, base: ds.base[i], label: ds.times[i] }));

  const grad = ctx.createLinearGradient(0, pad.top, 0, h);
  grad.addColorStop(0, "rgba(34, 211, 238, 0.30)");
  grad.addColorStop(1, "rgba(34, 211, 238, 0)");
  ctx.beginPath();
  ds.values.forEach((v, i) => { const p = pt(ds.values, i); i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y); });
  ctx.lineTo(w - pad.right, h - pad.bottom); ctx.lineTo(pad.left, h - pad.bottom); ctx.closePath();
  ctx.fillStyle = grad; ctx.fill();

  const line = (arr, color, lw) => {
    ctx.beginPath();
    arr.forEach((v, i) => { const p = pt(arr, i); i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y); });
    ctx.strokeStyle = color; ctx.lineWidth = lw; ctx.lineJoin = "round"; ctx.lineCap = "round"; ctx.stroke();
  };
  line(ds.base, "#818cf8", 1.7);
  line(ds.values, "#22d3ee", 2.4);

  const fIdx = hoverIdx >= 0 ? hoverIdx : ds.values.length - 1;
  const fp = pt(ds.values, fIdx);
  if (hoverIdx >= 0) {
    ctx.beginPath(); ctx.moveTo(fp.x, pad.top); ctx.lineTo(fp.x, h - pad.bottom);
    ctx.strokeStyle = "rgba(34, 211, 238, 0.4)"; ctx.lineWidth = 1; ctx.stroke();
  }
  ctx.beginPath(); ctx.arc(fp.x, fp.y, 4.5, 0, Math.PI * 2);
  ctx.fillStyle = "#5eead4"; ctx.fill(); ctx.strokeStyle = "#082032"; ctx.lineWidth = 3; ctx.stroke();
}

const trafficCanvas = $("trafficChart");
const tooltip = $("chartTooltip");
trafficCanvas.addEventListener("mousemove", (e) => {
  if (!chartPoints.length) return;
  const r = trafficCanvas.getBoundingClientRect();
  const mx = e.clientX - r.left;
  let best = 0, minD = Infinity;
  chartPoints.forEach((p, i) => { const d = Math.abs(p.x - mx); if (d < minD) { minD = d; best = i; } });
  drawTrafficChart(best);
  const p = chartPoints[best];
  tooltip.innerHTML = `<small>${escapeHTML(p.label)}</small>Events: ${p.v} · Base: ${p.base}`;
  tooltip.style.left = Math.min(Math.max(p.x, 70), r.width - 70) + "px";
  tooltip.style.top = Math.max(p.y, 40) + "px";
  tooltip.classList.add("show");
});
trafficCanvas.addEventListener("mouseleave", () => { tooltip.classList.remove("show"); drawTrafficChart(-1); });

/* Incident Drawer */
const drawer = $("incidentDrawer");
const drawerBackdrop = $("drawerBackdrop");
function openDrawer(id) {
  const ev = events.find((e) => e.id === id);
  if (!ev) return;
  $("drawerTitle").textContent = ev.name;
  const tips = triageGuidance[ev.severity] || triageGuidance.low;
  $("drawerBody").innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <span class="severity severity-${escapeHTML(ev.severity)}">${escapeHTML(ev.severity)}</span>
      <span class="triage-badge triage-${escapeHTML(ev.status)}">${escapeHTML(ev.status)}</span>
      <span class="protocol-label">${escapeHTML(ev.rule || "WEB-RULE")}</span>
    </div>
    <p style="margin:0;color:#b8c8dc;font-size:13px;line-height:1.6">${escapeHTML(ev.desc || "Detected via browser-based log analysis.")}</p>
    <div class="kv-grid">
      <div class="kv-box"><small>SOURCE IP</small><strong>${escapeHTML(ev.source)} <button type="button" class="mini-copy" data-copy="${escapeHTML(ev.source)}">Copy</button></strong></div>
      <div class="kv-box"><small>DESTINATION IP</small><strong>${escapeHTML(ev.destination)} <button type="button" class="mini-copy" data-copy="${escapeHTML(ev.destination)}">Copy</button></strong></div>
      <div class="kv-box"><small>PROTOCOL / PORT</small><strong>${escapeHTML(ev.protocol)} · ${escapeHTML(ev.port || "—")}</strong></div>
      <div class="kv-box"><small>DETECTED AT</small><strong>${escapeHTML(ev.time)}</strong></div>
    </div>
    <div class="triage-steps">
      <h4>Recommended Defensive Triage</h4>
      <ul>${tips.map((t) => `<li>${escapeHTML(t)}</li>`).join("")}</ul>
    </div>
    <div class="drawer-actions">
      <button type="button" class="button button-ghost" data-set-status="reviewing">Mark Reviewing</button>
      <button type="button" class="button button-primary" data-set-status="resolved">Resolve Alert</button>
      <button type="button" class="button button-ghost" data-set-status="open">Reopen</button>
    </div>`;

  $("drawerBody").querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(btn.dataset.copy); showToast(`Copied ${btn.dataset.copy}`); }
      catch { showToast(`Copy failed: ${btn.dataset.copy}`); }
    });
  });
  $("drawerBody").querySelectorAll("[data-set-status]").forEach((btn) => {
    btn.addEventListener("click", () => {
      ev.status = btn.dataset.setStatus;
      saveEvents();
      renderEvents();
      renderAlerts();
      openDrawer(ev.id);
      showToast(`Alert marked as ${ev.status}`);
    });
  });

  drawer.classList.add("open"); drawerBackdrop.classList.add("open");
  drawer.setAttribute("aria-hidden", "false"); drawerBackdrop.setAttribute("aria-hidden", "false");
  document.body.classList.add("no-scroll"); $("drawerClose").focus();
}
function closeDrawer() {
  drawer.classList.remove("open"); drawerBackdrop.classList.remove("open");
  drawer.setAttribute("aria-hidden", "true"); drawerBackdrop.setAttribute("aria-hidden", "true");
  document.body.classList.remove("no-scroll");
}
$("drawerClose").addEventListener("click", closeDrawer);
drawerBackdrop.addEventListener("click", closeDrawer);

/* Web Detection Engine Modal */
const analyzerModal = $("analyzerModal");
function switchModalTab(name) {
  document.querySelectorAll(".modal-tab").forEach((t) => {
    const act = t.dataset.mtab === name;
    t.classList.toggle("active", act);
    t.setAttribute("aria-selected", String(act));
  });
  document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === `pane-${name}`));
}
function openAnalyzer(tab = "logs") {
  renderRulesList();
  switchModalTab(tab);
  $("analyzeResult").textContent = "";
  $("analyzeResult").classList.remove("error");
  analyzerModal.classList.add("open");
  analyzerModal.setAttribute("aria-hidden", "false");
  document.body.classList.add("no-scroll");
}
function closeAnalyzer() {
  analyzerModal.classList.remove("open");
  analyzerModal.setAttribute("aria-hidden", "true");
  document.body.classList.remove("no-scroll");
}
$("openAnalyzerBtn").addEventListener("click", () => openAnalyzer("logs"));
$("openAnalyzerBtn2").addEventListener("click", () => openAnalyzer("logs"));
$("analyzerHeaderBtn").addEventListener("click", () => openAnalyzer("logs"));
$("openRulesBtn").addEventListener("click", () => openAnalyzer("rules"));
$("openRulesBtn2").addEventListener("click", () => openAnalyzer("rules"));
$("analyzerClose").addEventListener("click", closeAnalyzer);
analyzerModal.addEventListener("click", (e) => { if (e.target === analyzerModal) closeAnalyzer(); });
document.querySelectorAll(".modal-tab").forEach((t) => t.addEventListener("click", () => switchModalTab(t.dataset.mtab)));

/* JS Detection Rules UI */
function renderRulesList() {
  $("rulesList").innerHTML = rules.map((r) => `
    <div class="rule-item">
      <div class="rule-info">
        <strong><span class="rule-id">${escapeHTML(r.id)}</span>${escapeHTML(r.name)}</strong>
        <small>${escapeHTML(r.desc)} (Severity: ${escapeHTML(r.severity.toUpperCase())})</small>
      </div>
      <label class="switch" aria-label="Toggle ${escapeHTML(r.name)}">
        <input type="checkbox" data-rule="${escapeHTML(r.id)}" ${r.enabled ? "checked" : ""}>
        <span class="slider"></span>
      </label>
    </div>`).join("");

  $("rulesList").querySelectorAll("input[data-rule]").forEach((chk) => {
    chk.addEventListener("change", () => {
      const rule = rules.find((r) => r.id === chk.dataset.rule);
      if (rule) {
        rule.enabled = chk.checked;
        saveRules();
        updateKPIs();
        showToast(`${rule.id} ${rule.enabled ? "enabled" : "disabled"}`);
      }
    });
  });
}

/* Client-Side Log Parser (CSV / JSON / Raw Text) */
function matchRule(text) {
  for (const r of rules) {
    if (r.enabled && r.pattern.test(text)) return r;
  }
  return null;
}

function parseRawLogs(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const results = [];
  const nowTime = () => new Date().toTimeString().slice(0, 8);

  // JSON array support
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const data = JSON.parse(trimmed);
      const arr = Array.isArray(data) ? data : [data];
      arr.forEach((item) => {
        const text = JSON.stringify(item);
        const rule = matchRule(text);
        results.push({
          id: nextId++,
          name: String(item.event || item.name || item.event_type || (rule ? rule.name : "Imported JSON event")).slice(0, 70),
          source: String(item.source || item.source_ip || item.src || "0.0.0.0"),
          destination: String(item.destination || item.destination_ip || item.dst || "0.0.0.0"),
          protocol: String(item.protocol || item.proto || "TCP").toUpperCase(),
          severity: ["critical", "high", "medium", "low"].includes(String(item.severity || "").toLowerCase())
            ? String(item.severity).toLowerCase()
            : (rule ? rule.severity : "low"),
          port: String(item.port || "—"),
          rule: rule ? rule.id : "JSON-IMP",
          time: String(item.time || nowTime()),
          status: "open",
          desc: String(item.description || item.desc || text.slice(0, 220))
        });
      });
      return results;
    } catch {}
  }

  // CSV or raw text lines
  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  lines.forEach((line, idx) => {
    if (idx === 0 && /source.*ip|destination.*ip|protocol/i.test(line) && line.includes(",")) return; // skip CSV header
    const ips = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    const protoMatch = line.match(/\b(TCP|UDP|DNS|ICMP|HTTP|HTTPS)\b/i);
    const portMatch = line.match(/PORT[=:\s]+(\d+)/i);
    const timeMatch = line.match(/\b\d{2}:\d{2}:\d{2}\b/);
    const rule = matchRule(line);

    const cols = line.includes(",") ? line.split(",").map((c) => c.replace(/^"|"$/g, "").trim()) : [];
    const isStructuredCsv = cols.length >= 4 && !line.includes("SRC=");

    const name = isStructuredCsv ? cols[0] : (rule ? rule.name : "Parsed network event");
    const src = isStructuredCsv ? (cols[1] || ips[0] || "Unknown") : (ips[0] || "Unknown");
    const dst = isStructuredCsv ? (cols[2] || ips[1] || "Unknown") : (ips[1] || "Unknown");
    const proto = isStructuredCsv ? (cols[3] || "TCP").toUpperCase() : (protoMatch ? protoMatch[1].toUpperCase() : "TCP");
    const sevRaw = isStructuredCsv && cols[4] ? cols[4].toLowerCase() : "";
    const severity = ["critical", "high", "medium", "low"].includes(sevRaw) ? sevRaw : (rule ? rule.severity : "low");

    results.push({
      id: nextId++,
      name: name.slice(0, 70),
      source: src,
      destination: dst,
      protocol: proto === "HTTP" || proto === "HTTPS" ? "TCP" : proto,
      severity,
      port: portMatch ? portMatch[1] : "—",
      rule: rule ? rule.id : "LOG-IMP",
      time: timeMatch ? timeMatch[0] : nowTime(),
      status: "open",
      desc: line.slice(0, 240)
    });
  });

  return results;
}

function importLogText(text) {
  const resEl = $("analyzeResult");
  const parsed = parseRawLogs(text);
  if (!parsed.length) {
    resEl.classList.add("error");
    resEl.textContent = "Please paste log text, upload a file, or click 'Load sample logs' first.";
    return;
  }
  events = [...parsed.reverse(), ...events].slice(0, 100);
  saveEvents();
  const matched = parsed.filter((p) => p.rule !== "LOG-IMP" && p.rule !== "JSON-IMP").length;
  resEl.classList.remove("error");
  resEl.innerHTML = `<span>Imported <strong>${parsed.length}</strong> event(s) — <strong>${matched}</strong> matched active JS rules.</span><button type="button" class="view-table-btn" id="jumpToTableBtn">View in table →</button>`;
  const jumpBtn = $("jumpToTableBtn");
  if (jumpBtn) jumpBtn.addEventListener("click", () => { closeAnalyzer(); $("events").scrollIntoView({ behavior: "smooth" }); });
  ranges["24h"].values = [...ranges["24h"].values.slice(1), Math.min(99, 40 + parsed.length * 8)];
  renderEvents(parsed.map((p) => p.id));
  renderAlerts();
  drawTrafficChart(-1);
  showToast(`Analyzed & imported ${parsed.length} event(s)`);
}

$("runAnalyzeBtn").addEventListener("click", () => importLogText($("logPaste").value));
$("loadSampleLogsBtn").addEventListener("click", () => {
  $("logPaste").value = sampleLogText;
  $("analyzeResult").classList.remove("error");
  $("analyzeResult").textContent = "Sample logs loaded — click 'Analyze & Import' to run JS detection rules.";
});
$("clearLogsBtn").addEventListener("click", () => {
  $("logPaste").value = "";
  $("analyzeResult").classList.remove("error");
  $("analyzeResult").textContent = "";
});

const dropZone = $("dropZone");
const fileInput = $("logFileInput");
$("browseFileBtn").addEventListener("click", (e) => { e.stopPropagation(); fileInput.click(); });
dropZone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => {
  const file = fileInput.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    $("logPaste").value = String(reader.result || "");
    importLogText(String(reader.result || ""));
  };
  reader.readAsText(file);
  fileInput.value = "";
});
["dragenter", "dragover"].forEach((ev) => dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.add("drag"); }));
["dragleave", "drop"].forEach((ev) => dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.remove("drag"); }));
dropZone.addEventListener("drop", (e) => {
  const file = e.dataTransfer.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    $("logPaste").value = String(reader.result || "");
    importLogText(String(reader.result || ""));
  };
  reader.readAsText(file);
});

/* Manual Event Form */
$("manualEventForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const ev = {
    id: nextId++,
    name: $("mName").value.trim(),
    source: $("mSrc").value.trim(),
    destination: $("mDst").value.trim(),
    protocol: $("mProto").value,
    port: $("mPort").value.trim() || "—",
    severity: $("mSev").value,
    rule: "MANUAL-001",
    time: new Date().toTimeString().slice(0, 8),
    status: "open",
    desc: $("mDesc").value.trim() || "Manually added via Web Detection Engine."
  };
  events.unshift(ev);
  saveEvents();
  renderEvents(ev.id);
  renderAlerts();
  drawTrafficChart(-1);
  e.target.reset();
  $("mSrc").value = "192.168.1.50";
  $("mDst").value = "192.168.1.1";
  $("mPort").value = "443";
  closeAnalyzer();
  showToast(`Added "${ev.name}"`);
});

/* Live Demo Simulation */
function setSimulation(active) {
  const btn = $("simToggle");
  btn.classList.toggle("active", active);
  btn.setAttribute("aria-pressed", String(active));
  $("simLabel").textContent = active ? "Pause feed" : "Simulate feed";
  $("envText").textContent = active ? "SIMULATING" : "WEB MODE";
  $("sidebarEngineState").textContent = active ? "Live simulation on" : "Ready · 100% Web";
  $("footerMode").textContent = active ? "Client-Side Engine v2.0 · Simulated Stream Active" : "Client-Side Engine v2.0 · Local Browser Storage";

  if (active) {
    showToast("Simulated event feed started");
    simTimer = setInterval(() => {
      const tpl = simPool[Math.floor(Math.random() * simPool.length)];
      const now = new Date().toTimeString().slice(0, 8);
      const ne = { ...tpl, id: nextId++, time: now, status: "open" };
      events.unshift(ne);
      if (events.length > 40) events.pop();
      saveEvents();
      ranges["24h"].values = [...ranges["24h"].values.slice(1), Math.min(98, 42 + Math.floor(Math.random() * 50))];
      $("lastUpdated").textContent = "Updated " + now;
      renderEvents(ne.id);
      renderAlerts();
      drawTrafficChart(-1);
    }, 3800);
  } else {
    clearInterval(simTimer);
    simTimer = null;
    showToast("Simulated event feed paused");
  }
}
$("simToggle").addEventListener("click", () => setSimulation(!simTimer));

/* Reset Sample Data */
$("resetDemoBtn").addEventListener("click", () => {
  events = initialEvents.map((e) => ({ ...e }));
  nextId = events.length + 1;
  saveEvents();
  renderEvents();
  renderAlerts();
  drawTrafficChart(-1);
  showToast("Reset to default sample dataset");
});

/* Exports */
function exportCSV() {
  const headers = ["Event", "Source IP", "Destination IP", "Protocol", "Port", "Severity", "Status", "Rule", "Detected"];
  const rows = events.map((e) => [e.name, e.source, e.destination, e.protocol, e.port || "", e.severity, e.status, e.rule || "", e.time]);
  const csv = [headers, ...rows].map((row) => row.map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(",")).join("\r\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = "nids-events.csv"; a.click(); URL.revokeObjectURL(url);
  showToast("Exported nids-events.csv");
}
$("exportBtn").addEventListener("click", exportCSV);
$("exportJsonBtn").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(events, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = "nids-events.json"; a.click(); URL.revokeObjectURL(url);
  showToast("Exported nids-events.json");
});

/* Filters, Sort, Range Tabs & Nav */
function syncSeverityUI(val) {
  $("severityFilter").value = val;
  document.querySelectorAll(".sev-chip").forEach((c) => c.classList.toggle("active", c.dataset.sev === val));
  renderEvents();
}
$("eventSearch").addEventListener("input", () => renderEvents());
$("severityFilter").addEventListener("change", (e) => syncSeverityUI(e.target.value));
document.querySelectorAll(".sev-chip").forEach((c) => c.addEventListener("click", () => syncSeverityUI(c.dataset.sev)));
document.querySelectorAll(".sort-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const k = btn.dataset.sort;
    if (sortKey === k) sortDir *= -1;
    else { sortKey = k; sortDir = k === "severity" ? -1 : 1; }
    renderEvents();
  });
});
document.querySelectorAll(".range-tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    activeRange = tab.dataset.range;
    document.querySelectorAll(".range-tab").forEach((t) => {
      const act = t === tab; t.classList.toggle("active", act); t.setAttribute("aria-selected", String(act));
    });
    drawTrafficChart(-1);
  });
});
$("refreshBtn").addEventListener("click", () => {
  const b = $("refreshBtn"); b.classList.remove("spin"); void b.offsetWidth; b.classList.add("spin");
  $("lastUpdated").textContent = "Updated " + new Date().toLocaleTimeString();
  drawTrafficChart(-1); showToast("Dashboard refreshed");
});
$("dismissNotice").addEventListener("click", () => $("demoNotice").remove());

function closeSidebar() { $("sidebar").classList.remove("open"); $("sidebarOverlay").classList.remove("open"); }
$("mobileMenu").addEventListener("click", () => { $("sidebar").classList.toggle("open"); $("sidebarOverlay").classList.toggle("open"); });
$("sidebarOverlay").addEventListener("click", closeSidebar);
document.querySelectorAll("a.nav-link").forEach((link) => {
  link.addEventListener("click", () => {
    closeSidebar();
    document.querySelectorAll("a.nav-link").forEach((i) => i.classList.remove("active"));
    link.classList.add("active");
    $("crumbCurrent").textContent = link.textContent.trim().replace(/\d+$/, "").trim();
  });
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (drawer.classList.contains("open")) closeDrawer();
    if (analyzerModal.classList.contains("open")) closeAnalyzer();
    closeSidebar();
  }
});

window.addEventListener("resize", () => drawTrafficChart(-1));

renderRulesList();
renderEvents();
renderAlerts();
drawTrafficChart(-1);
