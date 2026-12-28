const $ = (id) => document.getElementById(id);
const escapeHTML = (value) =>
  String(value).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));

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
  { name: "ICMP sweep detected", source: "192.168.1.73", destination: "192.168.1.0/24", protocol: "ICMP", severity: "medium", port: "Echo", rule: "ICMP-SWP-005", desc: "Sequential ICMP echo requests observed across multiple local addresses." },
  { name: "High-rate SYN burst", source: "192.168.1.44", destination: "192.168.1.10", protocol: "TCP", severity: "critical", port: "443", rule: "SYN-FLOOD-019", desc: "Elevated SYN packet rate targeting an internal web endpoint during demo simulation." },
  { name: "DNS TXT query spike", source: "192.168.1.19", destination: "8.8.4.4", protocol: "DNS", severity: "high", port: "53", rule: "DNS-TXT-012", desc: "Repeated oversized DNS TXT lookups flagged for review in sample mode." },
  { name: "Routine ARP refresh", source: "192.168.1.5", destination: "192.168.1.255", protocol: "UDP", severity: "low", port: "Broadcast", rule: "LAN-ARP-001", desc: "Normal periodic LAN discovery packet included in the simulated stream." }
];

const ranges = {
  "24h": {
    total: "1,284",
    label: "events in last 24 hours (sample)",
    axis: ["00:00", "04:00", "08:00", "12:00", "16:00", "20:00", "Now"],
    times: ["00:00", "01:00", "02:00", "03:00", "04:00", "05:00", "06:00", "07:00", "08:00", "09:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00", "16:00", "17:00", "18:00", "19:00", "20:00", "21:00", "22:00", "23:00"],
    values: [22, 28, 24, 40, 34, 48, 39, 54, 45, 38, 62, 52, 68, 57, 73, 61, 82, 69, 77, 64, 88, 72, 84, 76],
    base:   [18, 21, 19, 23, 22, 26, 24, 28, 25, 27, 30, 28, 32, 29, 31, 30, 34, 31, 33, 32, 35, 33, 36, 34]
  },
  "7d": {
    total: "8,940",
    label: "events in last 7 days (sample)",
    axis: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
    times: ["Mon AM", "Mon PM", "Tue AM", "Tue PM", "Wed AM", "Wed PM", "Thu AM", "Thu PM", "Fri AM", "Fri PM", "Sat AM", "Sat PM", "Sun AM", "Sun PM"],
    values: [38, 52, 46, 63, 55, 71, 49, 68, 84, 74, 58, 62, 47, 54],
    base:   [32, 36, 34, 39, 37, 42, 36, 40, 44, 41, 35, 37, 32, 34]
  },
  "30d": {
    total: "36,412",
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
    "Check firewall/proxy logs and packet captures for payload or session context.",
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
    "Tune rule thresholds if traffic is verified as legitimate."
  ],
  low: [
    "Record the new host or domain in your lab inventory baseline.",
    "No immediate escalation needed unless paired with higher-severity events."
  ]
};

const sevOrder = { critical: 4, high: 3, medium: 2, low: 1 };
let events = initialEvents.map((e) => ({ ...e }));
let nextId = events.length + 1;
let activeRange = "24h";
let sortKey = "severity";
let sortDir = -1;
let simTimer = null;
let chartPoints = [];
let toastTimer = null;
let lastTotalEvents = 1284;

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2500);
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
  $("totalEvents").textContent = lastTotalEvents.toLocaleString();
  $("highEvents").textContent = String(14 + highCount).padStart(2, "0");
  $("openAlerts").textContent = String(openList.length).padStart(2, "0");
  $("navEventCount").textContent = String(events.length).padStart(2, "0");
  $("navAlertCount").textContent = String(openList.length).padStart(2, "0");
}

function renderEvents(newId = null) {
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
      <tr data-id="${e.id}" class="${e.id === newId ? "new-row" : ""}" tabindex="0">
        <td><span class="event-name"><span class="event-dot">${getEventIcon(e.protocol)}</span>${escapeHTML(e.name)}</span></td>
        <td><span class="ip">${escapeHTML(e.source)}</span></td>
        <td><span class="ip">${escapeHTML(e.destination)}</span></td>
        <td><span class="protocol-label">${escapeHTML(e.protocol)}</span></td>
        <td><span class="severity severity-${escapeHTML(e.severity)}">${escapeHTML(e.severity)}</span></td>
        <td><span class="triage-badge triage-${escapeHTML(e.status)}">${escapeHTML(e.status)}</span></td>
        <td class="time-cell">${escapeHTML(e.time)}</td>
      </tr>`).join("")
    : '<tr><td colspan="7" class="empty-row">No events match your current filters.</td></tr>';

  $("eventCount").textContent = `Showing ${filtered.length} of ${events.length} sample events`;

  $("eventsBody").querySelectorAll("tr[data-id]").forEach((row) => {
    const id = Number(row.dataset.id);
    row.addEventListener("click", () => openDrawer(id));
    row.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        openDrawer(id);
      }
    });
  });

  updateKPIs();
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
        <span class="alert-time">${escapeHTML(a.time.slice(0, 5))}</span>
      </div>`).join("")
    : '<p class="empty-row" style="margin:0;padding:18px 0">All sample alerts are resolved.</p>';

  $("alertList").querySelectorAll(".alert-item").forEach((item) => {
    const id = Number(item.dataset.id);
    item.addEventListener("click", () => openDrawer(id));
    item.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        openDrawer(id);
      }
    });
  });
}

/* Traffic Canvas Chart with Hover Tooltip */
function drawTrafficChart(hoverIdx = -1) {
  const canvas = $("trafficChart");
  if (!canvas) return;
  const ds = ranges[activeRange];
  $("chartTotal").textContent = ds.total;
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
  const cw = w - pad.left - pad.right;
  const ch = h - pad.top - pad.bottom;

  // Grid lines
  for (let i = 0; i < 4; i++) {
    const y = pad.top + (ch / 3) * i;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(w - pad.right, y);
    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 6]);
    ctx.stroke();
    ctx.setLineDash([]);
  }

  const maxV = Math.max(...ds.values, 100);
  const pt = (arr, i) => ({
    x: pad.left + (i / (arr.length - 1)) * cw,
    y: pad.top + ch - (arr[i] / maxV) * ch
  });
  chartPoints = ds.values.map((v, i) => ({
    ...pt(ds.values, i),
    v,
    base: ds.base[i],
    label: ds.times[i]
  }));

  // Area gradient
  const grad = ctx.createLinearGradient(0, pad.top, 0, h);
  grad.addColorStop(0, "rgba(34, 211, 238, 0.30)");
  grad.addColorStop(1, "rgba(34, 211, 238, 0)");
  ctx.beginPath();
  ds.values.forEach((v, i) => {
    const p = pt(ds.values, i);
    i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y);
  });
  ctx.lineTo(w - pad.right, h - pad.bottom);
  ctx.lineTo(pad.left, h - pad.bottom);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();

  const drawLine = (arr, color, lw) => {
    ctx.beginPath();
    arr.forEach((v, i) => {
      const p = pt(arr, i);
      i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = lw;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.stroke();
  };

  drawLine(ds.base, "#818cf8", 1.7);
  drawLine(ds.values, "#22d3ee", 2.4);

  // Active hover crosshair
  const focusIdx = hoverIdx >= 0 ? hoverIdx : ds.values.length - 1;
  const fp = pt(ds.values, focusIdx);
  if (hoverIdx >= 0) {
    ctx.beginPath();
    ctx.moveTo(fp.x, pad.top);
    ctx.lineTo(fp.x, h - pad.bottom);
    ctx.strokeStyle = "rgba(34, 211, 238, 0.4)";
    ctx.lineWidth = 1;
    ctx.stroke();
  }
  ctx.beginPath();
  ctx.arc(fp.x, fp.y, 4.5, 0, Math.PI * 2);
  ctx.fillStyle = "#5eead4";
  ctx.fill();
  ctx.strokeStyle = "#082032";
  ctx.lineWidth = 3;
  ctx.stroke();
}

const trafficCanvas = $("trafficChart");
const tooltip = $("chartTooltip");
trafficCanvas.addEventListener("mousemove", (e) => {
  if (!chartPoints.length) return;
  const r = trafficCanvas.getBoundingClientRect();
  const mx = e.clientX - r.left;
  let best = 0, minD = Infinity;
  chartPoints.forEach((p, i) => {
    const d = Math.abs(p.x - mx);
    if (d < minD) { minD = d; best = i; }
  });
  drawTrafficChart(best);
  const p = chartPoints[best];
  tooltip.innerHTML = `<small>${escapeHTML(p.label)}</small>Events: ${p.v} · Base: ${p.base}`;
  tooltip.style.left = Math.min(Math.max(p.x, 70), r.width - 70) + "px";
  tooltip.style.top = Math.max(p.y, 40) + "px";
  tooltip.classList.add("show");
});
trafficCanvas.addEventListener("mouseleave", () => {
  tooltip.classList.remove("show");
  drawTrafficChart(-1);
});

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
      <span class="protocol-label">${escapeHTML(ev.rule)}</span>
    </div>
    <p style="margin:0;color:#b8c8dc;font-size:13px;line-height:1.6">${escapeHTML(ev.desc)}</p>
    <div class="kv-grid">
      <div class="kv-box"><small>SOURCE IP</small><strong>${escapeHTML(ev.source)} <button type="button" class="mini-copy" data-copy="${escapeHTML(ev.source)}">Copy</button></strong></div>
      <div class="kv-box"><small>DESTINATION IP</small><strong>${escapeHTML(ev.destination)} <button type="button" class="mini-copy" data-copy="${escapeHTML(ev.destination)}">Copy</button></strong></div>
      <div class="kv-box"><small>PROTOCOL / PORT</small><strong>${escapeHTML(ev.protocol)} · ${escapeHTML(ev.port)}</strong></div>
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
      try {
        await navigator.clipboard.writeText(btn.dataset.copy);
        showToast(`Copied ${btn.dataset.copy}`);
      } catch {
        showToast(`Copy failed: ${btn.dataset.copy}`);
      }
    });
  });

  $("drawerBody").querySelectorAll("[data-set-status]").forEach((btn) => {
    btn.addEventListener("click", () => {
      ev.status = btn.dataset.setStatus;
      renderEvents();
      renderAlerts();
      openDrawer(ev.id);
      showToast(`Alert marked as ${ev.status}`);
    });
  });

  drawer.classList.add("open");
  drawerBackdrop.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  drawerBackdrop.setAttribute("aria-hidden", "false");
  document.body.classList.add("no-scroll");
  $("drawerClose").focus();
}

function closeDrawer() {
  drawer.classList.remove("open");
  drawerBackdrop.classList.remove("open");
  drawer.setAttribute("aria-hidden", "true");
  drawerBackdrop.setAttribute("aria-hidden", "true");
  document.body.classList.remove("no-scroll");
}
$("drawerClose").addEventListener("click", closeDrawer);
drawerBackdrop.addEventListener("click", closeDrawer);

/* Setup Modal */
const setupModal = $("setupModal");
function openSetup() {
  setupModal.classList.add("open");
  setupModal.setAttribute("aria-hidden", "false");
  document.body.classList.add("no-scroll");
}
function closeSetup() {
  setupModal.classList.remove("open");
  setupModal.setAttribute("aria-hidden", "true");
  document.body.classList.remove("no-scroll");
}
$("openSetupBtn").addEventListener("click", openSetup);
$("openSetupBtn2").addEventListener("click", openSetup);
$("setupHeaderBtn").addEventListener("click", openSetup);
$("setupClose").addEventListener("click", closeSetup);
$("setupDoneBtn").addEventListener("click", closeSetup);
setupModal.addEventListener("click", (e) => { if (e.target === setupModal) closeSetup(); });
$("copySetupBtn").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("setupCmd").textContent);
    showToast("Collector setup commands copied!");
  } catch {
    showToast("Select and copy the commands manually.");
  }
});

/* Live Demo Simulation */
function setSimulation(active) {
  const btn = $("simToggle");
  btn.classList.toggle("active", active);
  btn.setAttribute("aria-pressed", String(active));
  $("simLabel").textContent = active ? "Pause feed" : "Simulate feed";
  $("envBadge").classList.toggle("sim", active);
  $("envBadge").querySelector(".pulse-dot").className = active ? "pulse-dot cyan" : "pulse-dot amber";
  $("envText").textContent = active ? "SIMULATED FEED" : "DEMO MODE";
  $("sidebarDot").className = active ? "pulse-dot cyan" : "pulse-dot amber";
  $("sidebarSensorState").textContent = active ? "Simulation running" : "Awaiting collector";
  $("sidebarSensorText").textContent = active ? "Generating sample telemetry events every 4 seconds." : "Run the Python sensor on an authorized network to stream live telemetry.";
  $("sidebarSensorTag").textContent = active ? "SIMULATED DEMO" : "DEMO ENVIRONMENT";
  $("sidebarSensorTag").classList.toggle("sim", active);
  $("sensorStatusPill").className = active ? "status-pill sim" : "status-pill offline";
  $("sensorStatusPill").innerHTML = active ? "<i></i> Simulated" : "<i></i> Offline";
  $("sensorMetricChip").textContent = active ? "Simulated" : "Offline";
  $("sensorMetricChip").className = active ? "metric-chip cyan" : "metric-chip muted";
  $("activeSensors").innerHTML = active ? '01<span class="metric-unit"> / 01</span>' : '00<span class="metric-unit"> / 01</span>';
  $("footerMode").textContent = active ? "SOC Dashboard v2.0 · Simulated Demo Feed" : "SOC Dashboard v2.0 · Demo Mode";

  if (active) {
    showToast("Simulated demo feed started");
    simTimer = setInterval(() => {
      const tpl = simPool[Math.floor(Math.random() * simPool.length)];
      const now = new Date().toTimeString().slice(0, 8);
      const newEvent = { ...tpl, id: nextId++, time: now, status: "open" };
      events.unshift(newEvent);
      if (events.length > 16) events.pop();
      lastTotalEvents += 1;
      ranges["24h"].values = [...ranges["24h"].values.slice(1), Math.min(98, 45 + Math.floor(Math.random() * 48))];
      ranges["24h"].total = lastTotalEvents.toLocaleString();
      $("lastUpdated").textContent = "Updated " + now;
      renderEvents(newEvent.id);
      renderAlerts();
      drawTrafficChart(-1);
    }, 4000);
  } else {
    clearInterval(simTimer);
    simTimer = null;
    showToast("Simulated demo feed paused");
  }
}
$("simToggle").addEventListener("click", () => setSimulation(!simTimer));

/* CSV Export */
function exportCSV() {
  const headers = ["Event", "Source IP", "Destination IP", "Protocol", "Severity", "Status", "Rule", "Detected"];
  const rows = events.map((e) => [e.name, e.source, e.destination, e.protocol, e.severity, e.status, e.rule, e.time]);
  const csv = [headers, ...rows].map((row) => row.map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(",")).join("\r\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "nids-sample-events.csv";
  a.click();
  URL.revokeObjectURL(url);
  showToast("Exported nids-sample-events.csv");
}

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
      const act = t === tab;
      t.classList.toggle("active", act);
      t.setAttribute("aria-selected", String(act));
    });
    drawTrafficChart(-1);
  });
});

$("exportBtn").addEventListener("click", exportCSV);
$("refreshBtn").addEventListener("click", () => {
  const b = $("refreshBtn");
  b.classList.remove("spin");
  void b.offsetWidth;
  b.classList.add("spin");
  $("lastUpdated").textContent = "Updated " + new Date().toLocaleTimeString();
  drawTrafficChart(-1);
  showToast("Dashboard refreshed");
});
$("dismissNotice").addEventListener("click", () => $("demoNotice").remove());

/* Mobile Sidebar */
function closeSidebar() {
  $("sidebar").classList.remove("open");
  $("sidebarOverlay").classList.remove("open");
}
$("mobileMenu").addEventListener("click", () => {
  $("sidebar").classList.toggle("open");
  $("sidebarOverlay").classList.toggle("open");
});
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
    if (setupModal.classList.contains("open")) closeSetup();
    closeSidebar();
  }
});

window.addEventListener("resize", () => drawTrafficChart(-1));

renderEvents();
renderAlerts();
drawTrafficChart(-1);
