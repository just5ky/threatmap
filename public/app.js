const KIND_COLOR = { crowdsec: "#ff3b30", waf: "#ff9f0a", capi: "#5e5ce6" };

const map = L.map("map", { worldCopyJump: true }).setView([20, 10], 2);
L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
  attribution: "&copy; OpenStreetMap contributors &copy; CARTO",
  maxZoom: 19,
}).addTo(map);
const markers = L.layerGroup().addTo(map);

function timeAgo(iso) {
  const s = Math.max(1, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function clearChildren(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function renderBarList(el, items) {
  clearChildren(el);
  const max = Math.max(1, ...items.map((i) => i.count));
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "bar-row";

    const key = document.createElement("span");
    key.className = "bar-key";
    key.textContent = item.key;

    const track = document.createElement("div");
    track.className = "bar-track";
    const fill = document.createElement("div");
    fill.className = "bar-fill";
    fill.style.width = `${(item.count / max) * 100}%`;
    track.appendChild(fill);

    const count = document.createElement("span");
    count.className = "bar-count";
    count.textContent = String(item.count);

    row.append(key, track, count);
    el.appendChild(row);
  }
}

function renderTimeseries(el, buckets) {
  clearChildren(el);
  const max = Math.max(1, ...buckets.map((b) => b.count));
  for (const b of buckets) {
    const bar = document.createElement("div");
    bar.className = "ts-bar";
    bar.style.height = `${(b.count / max) * 100}%`;
    bar.title = `${new Date(b.t).toLocaleString()}: ${b.count}`;
    el.appendChild(bar);
  }
}

function renderRecentTable(tbody, items) {
  clearChildren(tbody);
  for (const a of items.slice(0, 50)) {
    const tr = document.createElement("tr");
    for (const text of [timeAgo(a.createdAt), a.scenario, a.sourceCountry ?? "?", a.sourceIp]) {
      const td = document.createElement("td");
      td.textContent = text;
      tr.appendChild(td);
    }
    const kindTd = document.createElement("td");
    const dot = document.createElement("span");
    dot.className = "kind-dot";
    dot.style.background = KIND_COLOR[a.kind] ?? "#8e8e93";
    kindTd.append(dot, document.createTextNode(a.kind));
    tr.appendChild(kindTd);
    tbody.appendChild(tr);
  }
}

function renderMarkers(items) {
  markers.clearLayers();
  for (const a of items) {
    const popup = document.createElement("div");
    const scenario = document.createElement("b");
    scenario.textContent = a.scenario;
    const line2 = document.createElement("div");
    line2.textContent = `${a.sourceIp} \u00b7 ${a.sourceCountry ?? "?"}`;
    const line3 = document.createElement("div");
    line3.textContent = a.sourceAsName ?? "";
    const line4 = document.createElement("div");
    line4.textContent = timeAgo(a.createdAt);
    popup.append(scenario, line2, line3, line4);

    L.circleMarker([a.lat, a.lon], {
      radius: 4,
      color: KIND_COLOR[a.kind] ?? "#8e8e93",
      fillColor: KIND_COLOR[a.kind] ?? "#8e8e93",
      fillOpacity: 0.7,
      weight: 1,
    })
      .bindPopup(popup) // Leaflet's bindPopup accepts a DOM element directly — no HTML-string content path
      .addTo(markers);
  }
}

async function refresh() {
  try {
    const [summary, topScenario, topCountry, recentRes, ts] = await Promise.all([
      fetch("/api/summary").then((r) => r.json()),
      fetch("/api/top?dimension=scenario&window=24h").then((r) => r.json()),
      fetch("/api/top?dimension=country&window=24h").then((r) => r.json()),
      fetch("/api/recent?limit=200").then((r) => r.json()),
      fetch("/api/timeseries?window=24h").then((r) => r.json()),
    ]);

    document.getElementById("stat-24h").textContent = summary.alertsLast24h.toLocaleString();
    document.getElementById("stat-7d").textContent = summary.alertsLast7d.toLocaleString();
    document.getElementById("stat-bans").textContent = summary.activeBans.toLocaleString();
    document.getElementById("stat-unique").textContent = summary.uniqueAttackersLast24h.toLocaleString();

    renderBarList(document.getElementById("top-scenario"), topScenario.items);
    renderBarList(document.getElementById("top-country"), topCountry.items);
    renderTimeseries(document.getElementById("timeseries"), ts.buckets);
    renderMarkers(recentRes.items);
    renderRecentTable(document.querySelector("#recent-table tbody"), recentRes.items);
  } catch (e) {
    console.error("refresh failed", e);
  }
}

refresh();
setInterval(refresh, 20_000);
