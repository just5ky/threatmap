const KIND_COLOR = { crowdsec: "#ff3b30", waf: "#ff9f0a", capi: "#5e5ce6" };
const TILE_URLS = {
  dark: "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png",
  light: "https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png",
};

function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

const map = L.map("map", { worldCopyJump: true }).setView([20, 10], 2);
const tileLayer = L.tileLayer(TILE_URLS[currentTheme()], {
  attribution: "&copy; OpenStreetMap contributors &copy; CARTO",
  maxZoom: 19,
}).addTo(map);
const markers = L.layerGroup().addTo(map);

function setMapTheme(theme) {
  tileLayer.setUrl(TILE_URLS[theme === "light" ? "light" : "dark"]);
}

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
    for (const text of [timeAgo(a.createdAt), a.scenario]) {
      const td = document.createElement("td");
      td.textContent = text;
      tr.appendChild(td);
    }

    const countryTd = document.createElement("td");
    const countryTag = document.createElement("span");
    countryTag.className = "tag";
    countryTag.textContent = a.sourceCountry ?? "?";
    countryTd.appendChild(countryTag);
    tr.appendChild(countryTd);

    const ipTd = document.createElement("td");
    ipTd.textContent = a.sourceIp;
    tr.appendChild(ipTd);

    const kindTd = document.createElement("td");
    const kindTag = document.createElement("span");
    kindTag.className = "tag";
    const dot = document.createElement("span");
    dot.className = "kind-dot";
    dot.style.background = KIND_COLOR[a.kind] ?? "#8e8e93";
    kindTag.append(dot, document.createTextNode(a.kind));
    kindTd.appendChild(kindTag);
    tr.appendChild(kindTd);

    const threatTd = document.createElement("td");
    if (a.threatActor) {
      const threatTag = document.createElement("span");
      threatTag.className = "tag tag-threat";
      threatTag.textContent = a.threatActor;
      threatTd.appendChild(threatTag);
    } else {
      threatTd.textContent = "\u2013";
    }
    tr.appendChild(threatTd);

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
    let line5 = null;
    if (a.threatActor) {
      line5 = document.createElement("div");
      const warn = document.createElement("b");
      warn.textContent = `\u26a0 ${a.threatActor}`;
      line5.appendChild(warn);
    }
    popup.append(scenario, line2, line3, line4, ...(line5 ? [line5] : []));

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

const nav = document.getElementById("nav");
if (nav) {
  window.addEventListener("scroll", () => {
    nav.classList.toggle("scrolled", window.scrollY > 40);
  }, { passive: true });
}

function toggleTheme() {
  const next = currentTheme() === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("theme", next);
  const btn = document.getElementById("themeToggle");
  if (btn) btn.textContent = next === "dark" ? "light" : "dark";
  setMapTheme(next);
}

function toggleMobileNav() {
  const links = document.getElementById("navLinks");
  const toggle = document.getElementById("navToggle");
  if (!links || !toggle) return;
  const open = links.classList.toggle("open");
  toggle.textContent = open ? "close" : "menu";
}

const themeBtn = document.getElementById("themeToggle");
if (themeBtn) {
  themeBtn.textContent = currentTheme() === "dark" ? "light" : "dark";
  themeBtn.addEventListener("click", toggleTheme);
}

const menuBtn = document.getElementById("navToggle");
if (menuBtn) menuBtn.addEventListener("click", toggleMobileNav);

document.querySelectorAll("#navLinks a").forEach((a) => {
  a.addEventListener("click", () => {
    document.getElementById("navLinks")?.classList.remove("open");
    const t = document.getElementById("navToggle");
    if (t) t.textContent = "menu";
  });
});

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
