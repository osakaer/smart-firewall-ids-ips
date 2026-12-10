let state = {
  stats: {},
  hosts: [],
  rules: [],
  connections: [],
  alerts: [],
  quarantined_hosts: [],
  blocked_wan_ips: [],
  recent_packets: [],
  bg_running: false,
};

let selectedHostIp = null;

// Node coordinates in the 860x300 SVG schematic
const NODE_POSITIONS = {
  // LAN nodes (left)
  "192.168.10.10": { x: 16, y: 44, side: "LAN" },
  "192.168.10.11": { x: 16, y: 104, side: "LAN" },
  "192.168.10.12": { x: 16, y: 164, side: "LAN" },
  "192.168.10.20": { x: 16, y: 224, side: "LAN" },
  // WAN nodes (right)
  "8.8.8.8": { x: 660, y: 44, side: "WAN" },
  "93.184.216.34": { x: 660, y: 104, side: "WAN" },
  "198.51.100.66": { x: 660, y: 164, side: "WAN" },
  "198.51.100.99": { x: 660, y: 224, side: "WAN" },
};

const NODE_W = 184;
const NODE_H = 48;
const GW_LEFT = 335;
const GW_RIGHT = 525;

function fmtTime(ts) {
  return new Date(ts * 1000).toLocaleTimeString("en-GB", { hour12: false });
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function actionPill(action) {
  if (action === "ALLOW") return '<span class="pill pill-ok">ALLOW</span>';
  if (action === "QUARANTINED_DROP") return '<span class="pill pill-danger">QUARANTINED</span>';
  return '<span class="pill pill-danger">DROP</span>';
}

function severityPill(sev) {
  if (sev === "CRITICAL") return '<span class="pill pill-danger">CRITICAL</span>';
  if (sev === "HIGH") return '<span class="pill pill-warn">HIGH</span>';
  return `<span class="pill pill-info">${escapeHtml(sev)}</span>`;
}

/* ==========================================================================
   Theme Toggle (Light default for classroom projector, Dark optional)
   ========================================================================== */

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("gw-theme", theme);
  const moon = document.getElementById("icon-moon");
  const sun = document.getElementById("icon-sun");
  if (theme === "dark") {
    moon.hidden = true;
    moon.style.display = "none";
    sun.hidden = false;
    sun.style.display = "block";
  } else {
    moon.hidden = false;
    moon.style.display = "block";
    sun.hidden = true;
    sun.style.display = "none";
  }
}

document.getElementById("btn-theme").addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  applyTheme(current === "light" ? "dark" : "light");
});

applyTheme(localStorage.getItem("gw-theme") || "light");

/* ==========================================================================
   Render All Views
   ========================================================================== */

function renderAll() {
  const s = state.stats || {};
  const total = s.total_packets ?? 0;
  const allowed = s.allowed ?? 0;
  const dropped = s.dropped ?? 0;

  document.getElementById("kpi-total").textContent = total;
  document.getElementById("kpi-allowed").textContent = allowed;
  document.getElementById("kpi-dropped").textContent = dropped;
  document.getElementById("kpi-conns").textContent = (state.connections || []).length;
  document.getElementById("kpi-alerts").textContent = s.alerts_total ?? 0;
  document.getElementById("kpi-quarantined").textContent = (state.quarantined_hosts || []).length;

  const allowPct = total ? Math.round((allowed / total) * 100) : 0;
  const dropPct = total ? 100 - allowPct : 0;
  document.getElementById("ratio-allow").style.width = `${allowPct}%`;
  document.getElementById("ratio-drop").style.width = `${dropPct}%`;
  document.getElementById("ratio-text").textContent = `${allowPct}% / ${dropPct}%`;

  document.getElementById("badge-packets").textContent = (state.recent_packets || []).length;
  document.getElementById("badge-alerts").textContent = (state.alerts || []).length;
  document.getElementById("badge-conns").textContent = (state.connections || []).length;
  document.getElementById("badge-rules").textContent = (state.rules || []).length;

  const bgBtn = document.getElementById("btn-bg-toggle");
  const bgSpan = bgBtn.querySelector("span");
  bgSpan.textContent = state.bg_running ? "Stop Background" : "Background Traffic";
  bgBtn.className = state.bg_running ? "btn btn-primary" : "btn btn-secondary";

  renderTopologySvg();
  renderInspector();
  renderPackets();
  renderAlertsAndQuarantine();
  renderConntrack();
  renderRules();
}

/* ==========================================================================
   Interactive SVG Network Schematic & Live Packet Pulses
   ========================================================================== */

function getWirePath(hostIp) {
  const pos = NODE_POSITIONS[hostIp];
  if (!pos) return null;
  const cy = pos.y + NODE_H / 2;
  if (pos.side === "LAN") {
    const x1 = pos.x + NODE_W;
    const x2 = GW_LEFT;
    const mx = (x1 + x2) / 2;
    return `M ${x1} ${cy} C ${mx} ${cy}, ${mx} 160, ${x2} 160`;
  }
  const x1 = GW_RIGHT;
  const x2 = pos.x;
  const mx = (x1 + x2) / 2;
  return `M ${x1} 160 C ${mx} 160, ${mx} ${cy}, ${x2} ${cy}`;
}

function renderTopologySvg() {
  const wiresEl = document.getElementById("svg-wires");
  const nodesEl = document.getElementById("svg-nodes");
  const hosts = (state.hosts || []).filter((h) => NODE_POSITIONS[h.ip]);

  let wiresHtml = "";
  let nodesHtml = "";

  for (const h of hosts) {
    const pos = NODE_POSITIONS[h.ip];
    const pathD = getWirePath(h.ip);
    const wireCls =
      h.status === "QUARANTINED"
        ? "svg-wire wire-quarantined"
        : h.status === "BLOCKED"
        ? "svg-wire wire-blocked"
        : "svg-wire";
    wiresHtml += `<path d="${pathD}" class="${wireCls}" />`;

    const nodeClasses = ["svg-node"];
    if (h.status === "QUARANTINED") nodeClasses.push("is-quarantined");
    if (h.status === "BLOCKED") nodeClasses.push("is-blocked");
    if (selectedHostIp === h.ip) nodeClasses.push("is-selected");

    let statusColor = "var(--ok)";
    let badgeText = h.zone === "LAN" ? "ONLINE" : h.role.toUpperCase();
    if (h.status === "QUARANTINED") {
      statusColor = "var(--danger)";
      badgeText = "QUARANTINED";
    } else if (h.status === "BLOCKED") {
      statusColor = "var(--warn)";
      badgeText = "IPS BLOCKED";
    } else if (h.role === "malicious" || h.role === "attacker") {
      statusColor = "var(--danger)";
    }

    nodesHtml += `
      <g class="${nodeClasses.join(" ")}" transform="translate(${pos.x}, ${pos.y})" onclick="selectHost('${h.ip}')">
        <rect width="${NODE_W}" height="${NODE_H}" rx="8" class="svg-node-box" />
        <circle cx="14" cy="17" r="4" fill="${statusColor}" />
        <text x="25" y="21" class="svg-node-title">${escapeHtml(h.hostname)}</text>
        <text x="14" y="38" class="svg-node-ip">${escapeHtml(h.ip)}</text>
        <text x="${NODE_W - 10}" y="38" text-anchor="end" class="svg-node-badge" fill="${statusColor}">${escapeHtml(badgeText)}</text>
      </g>`;
  }

  wiresEl.innerHTML = wiresHtml;
  nodesEl.innerHTML = nodesHtml;
}

function selectHost(ip) {
  selectedHostIp = ip;
  renderTopologySvg();
  renderInspector();
}

function renderInspector() {
  const bar = document.getElementById("host-inspector");
  const host = (state.hosts || []).find((h) => h.ip === selectedHostIp);
  if (!host) {
    bar.innerHTML =
      '<span class="inspector-placeholder">Select any LAN or WAN node above to inspect its MAC/IP binding or toggle isolation.</span>';
    return;
  }

  let statusPill = '<span class="pill pill-ok">NORMAL</span>';
  if (host.status === "QUARANTINED") statusPill = '<span class="pill pill-danger">QUARANTINED</span>';
  else if (host.status === "BLOCKED") statusPill = '<span class="pill pill-warn">IPS BLOCKED</span>';

  let actionBtn = "";
  if (host.zone === "LAN") {
    actionBtn =
      host.status === "QUARANTINED"
        ? `<button type="button" class="btn btn-ok btn-sm" onclick="releaseHost('${host.ip}')">Release Quarantine</button>`
        : `<button type="button" class="btn btn-ghost-danger btn-sm" onclick="isolateHost('${host.ip}')">Isolate Host</button>`;
  } else if (host.status === "BLOCKED") {
    actionBtn = `<button type="button" class="btn btn-ok btn-sm" onclick="releaseHost('${host.ip}')">Unblock WAN IP</button>`;
  }

  bar.innerHTML = `
    <div class="inspector-details">
      <strong>${escapeHtml(host.hostname)}</strong>
      ${statusPill}
      <span class="inspector-kv">IP: <span class="mono">${escapeHtml(host.ip)}</span></span>
      <span class="inspector-kv">MAC: <span class="mono">${escapeHtml(host.mac)}</span></span>
      <span class="inspector-kv">Zone: <strong>${escapeHtml(host.zone)}</strong></span>
    </div>
    <div>${actionBtn}</div>`;
}

function flashPipelineStage(stage, allowed) {
  const stageMap = {
    QUARANTINE: "stage-QUARANTINE",
    IDS_IPS: "stage-IDS_IPS",
    ARP_INSPECTION: "stage-IDS_IPS",
    STATEFUL_FIREWALL: "stage-STATEFUL_FIREWALL",
  };
  const el = document.getElementById(stageMap[stage] || "stage-STATEFUL_FIREWALL");
  if (!el) return;
  const cls = allowed ? "stage-hit-ok" : "stage-hit-danger";
  el.classList.add(cls);
  setTimeout(() => el.classList.remove(cls), 420);
}

function animatePacketPulse(verdict) {
  const p = verdict.packet;
  const pulsesEl = document.getElementById("svg-pulses");
  if (!pulsesEl) return;

  const isAllowed = verdict.action === "ALLOW";
  const color = isAllowed ? "var(--ok)" : "var(--danger)";
  flashPipelineStage(verdict.stage, isAllowed);

  const srcPos = NODE_POSITIONS[p.src_ip];
  if (!srcPos) return;

  const xStart = srcPos.side === "LAN" ? srcPos.x + NODE_W : srcPos.x;
  const yStart = srcPos.y + NODE_H / 2;
  const xGw = srcPos.side === "LAN" ? GW_LEFT : GW_RIGHT;

  const dot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  dot.setAttribute("r", "4.5");
  dot.setAttribute("fill", color);
  dot.setAttribute("cx", String(xStart));
  dot.setAttribute("cy", String(yStart));
  pulsesEl.appendChild(dot);

  const start = performance.now();
  const duration = 380;
  function step(now) {
    const t = Math.min(1, (now - start) / duration);
    const ease = 1 - Math.pow(1 - t, 3);
    dot.setAttribute("cx", String(xStart + (xGw - xStart) * ease));
    dot.setAttribute("cy", String(yStart + (160 - yStart) * ease));
    if (t < 1) {
      requestAnimationFrame(step);
    } else {
      dot.remove();
    }
  }
  requestAnimationFrame(step);
}

/* ==========================================================================
   Tables Rendering (Packets, Alerts & Quarantine, Conntrack, Rules)
   ========================================================================== */

function renderPackets() {
  const tbody = document.getElementById("packets-tbody");
  const q = (document.getElementById("packet-search").value || "").trim().toLowerCase();
  const protoFilter = document.getElementById("filter-proto").value;
  const actionFilter = document.getElementById("filter-action").value;

  const rows = (state.recent_packets || []).filter((v) => {
    const p = v.packet;
    if (protoFilter !== "ALL" && p.protocol !== protoFilter) return false;
    if (actionFilter !== "ALL" && v.action !== actionFilter) return false;
    if (q) {
      const hay = `${p.src_ip}:${p.src_port} ${p.dst_ip}:${p.dst_port} ${p.protocol} ${v.stage} ${v.reason}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!rows.length) {
    tbody.innerHTML =
      '<tr><td colspan="9" class="empty-cell">No packets match this filter yet. Trigger a scenario on the right or start Background Traffic.</td></tr>';
    return;
  }

  tbody.innerHTML = rows
    .slice(0, 70)
    .map((v) => {
      const p = v.packet;
      const src = p.src_port ? `${p.src_ip}:${p.src_port}` : p.src_ip;
      const dst = p.dst_port ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip;
      const flags = p.protocol === "ARP" ? p.arp_op : (p.tcp_flags || []).join(",") || "—";
      return `
        <tr>
          <td class="mono">${fmtTime(p.timestamp)}</td>
          <td>${escapeHtml(p.direction)}</td>
          <td class="mono">${escapeHtml(p.protocol)}</td>
          <td class="mono">${escapeHtml(src)}</td>
          <td class="mono">${escapeHtml(dst)}</td>
          <td class="mono">${escapeHtml(flags)}</td>
          <td>${escapeHtml(v.stage)}</td>
          <td>${actionPill(v.action)}</td>
          <td class="wrap">${escapeHtml(v.reason)}</td>
        </tr>`;
    })
    .join("");
}

function renderAlertsAndQuarantine() {
  const qEl = document.getElementById("quarantine-list");
  const qCards = (state.quarantined_hosts || []).map(
    (q) => `
      <div class="iso-item">
        <div>
          <strong>${escapeHtml(q.hostname)} · <span class="mono">${escapeHtml(q.ip)}</span></strong>
          <div class="muted mono">MAC ${escapeHtml(q.mac)}</div>
          <div class="muted">${escapeHtml(q.reason)}</div>
        </div>
        <button type="button" class="btn btn-ok btn-sm" onclick="releaseHost('${q.ip}')">Release</button>
      </div>`
  );
  const wanCards = (state.blocked_wan_ips || []).map(
    (b) => `
      <div class="iso-item iso-wan">
        <div>
          <strong>Blocked WAN · <span class="mono">${escapeHtml(b.ip)}</span></strong>
          <div class="muted">${escapeHtml(b.reason)}</div>
        </div>
        <button type="button" class="btn btn-ok btn-sm" onclick="releaseHost('${b.ip}')">Unblock</button>
      </div>`
  );

  qEl.innerHTML =
    qCards.length || wanCards.length
      ? qCards.concat(wanCards).join("")
      : '<div class="iso-empty">All internal LAN hosts are healthy. Run ARP Spoofing, Port Scan, or Malware C2 to observe automatic isolation.</div>';

  const tbody = document.getElementById("alerts-tbody");
  const alerts = state.alerts || [];
  if (!alerts.length) {
    tbody.innerHTML =
      '<tr><td colspan="8" class="empty-cell">No IDS/IPS alerts recorded yet.</td></tr>';
    return;
  }

  tbody.innerHTML = alerts
    .map(
      (a) => `
      <tr>
        <td class="mono">${escapeHtml(a.id)}</td>
        <td class="mono">${fmtTime(a.timestamp)}</td>
        <td>${severityPill(a.severity)}</td>
        <td><strong>${escapeHtml(a.attack_type)}</strong></td>
        <td class="mono">${escapeHtml(a.src_ip)}<div class="muted">${escapeHtml(a.src_mac)}</div></td>
        <td class="mono">${escapeHtml(a.dst_ip)}</td>
        <td>${escapeHtml(a.action_taken)}</td>
        <td class="wrap">${escapeHtml(a.description)}</td>
      </tr>`
    )
    .join("");
}

function renderConntrack() {
  const tbody = document.getElementById("conntrack-tbody");
  const conns = state.connections || [];
  if (!conns.length) {
    tbody.innerHTML =
      '<tr><td colspan="6" class="empty-cell">No active tracked sessions. Run TCP 3-Way Handshake or UDP DNS Query to populate the Conntrack table.</td></tr>';
    return;
  }

  tbody.innerHTML = conns
    .map(
      (c) => `
      <tr>
        <td class="mono">${escapeHtml(c.protocol)}</td>
        <td class="mono">${escapeHtml(c.src_ip)}:${c.src_port}</td>
        <td class="mono">${c.nat_ip ? `${c.nat_ip}:${c.nat_port}` : "—"}</td>
        <td class="mono">${escapeHtml(c.dst_ip)}:${c.dst_port}</td>
        <td><span class="pill pill-info">${escapeHtml(c.state)}</span></td>
        <td class="num-col">${c.packets}</td>
      </tr>`
    )
    .join("");
}

function renderRules() {
  const tbody = document.getElementById("rules-tbody");
  tbody.innerHTML = (state.rules || [])
    .map(
      (r) => `
      <tr>
        <td class="mono">${escapeHtml(r.id)}</td>
        <td class="num-col">${r.priority}</td>
        <td>${escapeHtml(r.name)}</td>
        <td>${actionPill(r.action)}</td>
        <td>${escapeHtml(r.direction)}</td>
        <td class="mono">${escapeHtml(r.protocol)}</td>
        <td class="mono">${escapeHtml(r.src_ip)}</td>
        <td class="mono">${escapeHtml(r.dst_ip)}</td>
        <td class="mono">${escapeHtml(r.dst_port)}</td>
        <td>${r.enabled ? '<span class="pill pill-ok">ON</span>' : '<span class="pill pill-warn">OFF</span>'}</td>
        <td>
          <button type="button" class="btn btn-secondary btn-sm" onclick="toggleRule('${r.id}')">Toggle</button>
          <button type="button" class="btn btn-ghost-danger btn-sm" onclick="deleteRule('${r.id}')">Delete</button>
        </td>
      </tr>`
    )
    .join("");
}

/* ==========================================================================
   API Actions & Event Listeners
   ========================================================================== */

async function triggerSim(scenario) {
  const toast = document.getElementById("sim-toast");
  try {
    const res = await fetch(`/api/simulate/${scenario}`, { method: "POST" });
    const data = await res.json();
    if (res.ok) {
      toast.textContent =
        scenario === "toggle_bg"
          ? `Background traffic ${data.bg_running ? "started" : "stopped"}.`
          : `Executed "${scenario}" — ${data.packets_processed} packet(s) processed.`;
    } else {
      toast.textContent = `Error: ${data.error}`;
    }
  } catch {
    toast.textContent = "Unable to reach Gateway API.";
  }
}

async function releaseHost(ip) {
  await fetch(`/api/quarantine/${encodeURIComponent(ip)}/release`, { method: "POST" });
}

async function isolateHost(ip) {
  await fetch(`/api/quarantine/${encodeURIComponent(ip)}/isolate`, { method: "POST" });
}

async function toggleRule(id) {
  await fetch(`/api/rules/${encodeURIComponent(id)}/toggle`, { method: "PATCH" });
}

async function deleteRule(id) {
  await fetch(`/api/rules/${encodeURIComponent(id)}`, { method: "DELETE" });
}

document.getElementById("rule-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("rule-error");
  errEl.hidden = true;
  const fd = new FormData(e.target);
  const body = Object.fromEntries(fd.entries());
  body.priority = Number(body.priority || 50);

  if (!String(body.name || "").trim()) {
    errEl.textContent = "Please enter a descriptive rule name.";
    errEl.hidden = false;
    return;
  }

  const res = await fetch("/api/rules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (res.ok) {
    e.target.reset();
  } else {
    const data = await res.json().catch(() => ({}));
    errEl.textContent = data.error || "Could not add firewall rule.";
    errEl.hidden = false;
  }
});

document.getElementById("packet-search").addEventListener("input", renderPackets);
document.getElementById("filter-proto").addEventListener("change", renderPackets);
document.getElementById("filter-action").addEventListener("change", renderPackets);

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".tab-panel").forEach((c) => c.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

/* ==========================================================================
   WebSocket Live Stream
   ========================================================================== */

let syncPending = false;
function fetchStateLight() {
  if (syncPending) return;
  syncPending = true;
  setTimeout(async () => {
    try {
      const res = await fetch("/api/state");
      if (res.ok) {
        state = await res.json();
        renderAll();
      }
    } finally {
      syncPending = false;
    }
  }, 220);
}

function connectWS() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws`);
  const chip = document.getElementById("ws-status");
  const label = chip.querySelector(".status-label");

  ws.onopen = () => {
    label.textContent = "Live Stream";
    chip.className = "status-chip status-ok";
  };

  ws.onmessage = (evt) => {
    const msg = JSON.parse(evt.data);
    if (msg.type === "snapshot") {
      state = msg.data;
      renderAll();
    } else if (msg.type === "packet") {
      state.recent_packets.unshift(msg.data);
      if (state.recent_packets.length > 80) state.recent_packets.pop();
      animatePacketPulse(msg.data);
      fetchStateLight();
    } else if (msg.type === "alert") {
      state.alerts.unshift(msg.data);
      renderAlertsAndQuarantine();
    } else if (msg.type === "quarantine_update") {
      state.quarantined_hosts = msg.data.quarantined_hosts;
      state.blocked_wan_ips = msg.data.blocked_wan_ips;
      state.hosts = msg.data.hosts;
      renderAll();
    }
  };

  ws.onclose = () => {
    label.textContent = "Reconnecting";
    chip.className = "status-chip status-warn";
    setTimeout(connectWS, 1500);
  };
}

connectWS();
