const MAX_POINTS = 24;
const cpuHistory = [];
const memHistory = [];

let autoRefresh = true;
let timerId = null;

const $ = (id) => document.getElementById(id);

function setBar(el, percent) {
  const clamped = Math.max(0, Math.min(100, percent || 0));
  el.style.width = `${clamped}%`;
  el.classList.remove('is-warn', 'is-crit');
  if (clamped >= 90) el.classList.add('is-crit');
  else if (clamped >= 75) el.classList.add('is-warn');
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatMem(mb) {
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
  return `${mb} MB`;
}

function renderServices(services) {
  const grid = $('servicesGrid');
  if (!Array.isArray(services) || services.length === 0) return;
  grid.innerHTML = services
    .map((svc) => {
      const badgeClass = svc.online ? 'pill-ok' : 'pill-err';
      const badgeText = svc.online ? `${svc.status} OK` : svc.status ? `HTTP ${svc.status}` : 'Sin respuesta';
      return `
        <a class="card service-card" href="${escapeHtml(svc.url)}" target="_blank" rel="noopener noreferrer">
          <div class="service-top">
            <strong>${escapeHtml(svc.name)}</strong>
            <span class="pill ${badgeClass}">${badgeText}</span>
          </div>
          <div class="service-url">${escapeHtml(svc.url.replace(/^https?:\/\//, ''))}</div>
          <div class="service-meta">
            <span>${escapeHtml(svc.host)}</span>
            <span class="mono">${svc.latency_ms} ms</span>
          </div>
        </a>
      `;
    })
    .join('');
}

function renderDocker(docker) {
  const body = $('dockerBody');
  const summary = $('dockerSummary');

  if (!docker || !docker.available) {
    summary.textContent = 'Docker: sin acceso al socket';
    body.innerHTML = '<tr><td colspan="4" class="empty-cell">No hay acceso al socket de Docker en este entorno.</td></tr>';
    return;
  }

  const list = docker.containers || [];
  const running = list.filter((c) => c.state === 'running').length;
  summary.textContent = `Docker: ${running}/${list.length} activos`;

  if (list.length === 0) {
    body.innerHTML = '<tr><td colspan="4" class="empty-cell">No hay contenedores registrados.</td></tr>';
    return;
  }

  body.innerHTML = list
    .map((c) => {
      const isUp = c.state === 'running';
      const pill = isUp ? 'pill-ok' : 'pill-err';
      const label = isUp ? 'Running' : escapeHtml(c.state);
      return `
        <tr>
          <td><strong>${escapeHtml(c.name)}</strong></td>
          <td class="mono">${escapeHtml(c.image)}</td>
          <td><span class="pill ${pill}">${label}</span></td>
          <td class="mono">${escapeHtml(c.status)}</td>
        </tr>
      `;
    })
    .join('');
}

function drawChart() {
  const canvas = $('metricsChart');
  if (!canvas) return;
  const rect = canvas.parentElement.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(280, Math.floor(rect.width));
  const height = Math.max(160, Math.floor(rect.height));

  canvas.width = width * dpr;
  canvas.height = height * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);

  const pad = { top: 14, right: 14, bottom: 24, left: 38 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  ctx.clearRect(0, 0, width, height);

  // Líneas guía horizontales
  ctx.font = '11px "JetBrains Mono", monospace';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';

  [0, 25, 50, 75, 100].forEach((val) => {
    const y = pad.top + plotH - (val / 100) * plotH;
    ctx.strokeStyle = 'rgba(255,255,255,0.06)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(pad.left + plotW, y);
    ctx.stroke();

    ctx.fillStyle = '#6e7787';
    ctx.fillText(`${val}%`, pad.left - 8, y);
  });

  function drawSeries(data, stroke, fill) {
    if (data.length < 2) return;
    const stepX = plotW / Math.max(1, MAX_POINTS - 1);
    const startX = pad.left + plotW - (data.length - 1) * stepX;

    ctx.beginPath();
    data.forEach((v, idx) => {
      const x = startX + idx * stepX;
      const y = pad.top + plotH - (Math.max(0, Math.min(100, v)) / 100) * plotH;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2.2;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    ctx.stroke();

    ctx.lineTo(startX + (data.length - 1) * stepX, pad.top + plotH);
    ctx.lineTo(startX, pad.top + plotH);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
  }

  drawSeries(memHistory, '#34d399', 'rgba(52, 211, 153, 0.10)');
  drawSeries(cpuHistory, '#6366f1', 'rgba(99, 102, 241, 0.12)');
}

function renderSecurity(network, tcp, httpTraffic, security) {
  const badge = $('securityBadge');
  const banner = $('securityBanner');
  if (!badge) return;

  const level = security?.level || 'normal';
  const label = security?.label || 'Tráfico normal';
  badge.textContent = label;
  badge.className = `pill ${
    level === 'attack' ? 'pill-err' : level === 'elevated' ? 'pill-warn' : 'pill-ok'
  }`;

  const signals = security?.signals || [];
  if (banner) {
    if (signals.length > 0) {
      banner.classList.remove('hidden', 'is-warn', 'is-crit');
      banner.classList.add(level === 'attack' ? 'is-crit' : 'is-warn');
      banner.innerHTML = signals
        .map((s) => `<div><strong>${escapeHtml(s.title)}:</strong> ${escapeHtml(s.detail)}</div>`)
        .join('');
    } else {
      banner.classList.add('hidden');
      banner.innerHTML = '';
    }
  }

  const scopeMeta = $('netScopeMeta');
  if (scopeMeta && network) {
    const ifaces = (network.interfaces || []).join(', ') || 'red local';
    scopeMeta.textContent = network.host_network
      ? `Vista del host (${ifaces}) · estados TCP y alertas tempranas de DoS/DDoS.`
      : `Vista del contenedor (${ifaces}) · usa network_mode: host para ver el tráfico completo del servidor.`;
  }

  const ext = network?.external || {};
  const lo = network?.loopback || {};
  $('netRxTx').textContent = `${Number(ext.rx_mbps || 0).toFixed(2)} / ${Number(ext.tx_mbps || 0).toFixed(2)} Mbps`;
  const dropsText = ext.rx_drops_sec > 0 ? ` · ${ext.rx_drops_sec} drops/s` : '';
  $('netPps').textContent = `${ext.rx_pps || 0} pps${dropsText}`;
  $('netLoopback').textContent = `Túnel / lo: ${Number(lo.rx_mbps || 0).toFixed(2)} Mbps (${lo.rx_pps || 0} pps)`;

  const synRecv = tcp?.syn_recv || 0;
  const synLimit = security?.thresholds?.syn_recv || 40;
  const synEl = $('tcpSynRecv');
  synEl.textContent = String(synRecv);
  synEl.classList.remove('is-warn', 'is-crit');
  if (synRecv >= synLimit) synEl.classList.add('is-crit');
  else if (synRecv >= synLimit * 0.5) synEl.classList.add('is-warn');

  $('tcpSynLimit').textContent = `umbral ${synLimit}`;
  $('tcpTotal').textContent = String(tcp?.active_total || 0);
  $('tcpStates').textContent = `EST ${tcp?.established || 0} · TW ${tcp?.time_wait || 0}`;
  $('tcpLoopback').textContent = `Local / túnel: ${tcp?.loopback_conns || 0} · CW ${tcp?.close_wait || 0}`;
  $('tcpUniqueIps').textContent = `${tcp?.unique_remote_ips || 0} IPs externas`;

  $('httpRps').textContent = `${Number(httpTraffic?.rps_10s || 0).toFixed(1)} req/s`;
  $('httpRpm').textContent = `${httpTraffic?.rpm_60s || 0} req/min`;
  $('httpUniqueIps').textContent = `${httpTraffic?.unique_ips_60s || 0} IPs en 60s`;

  const portsBox = $('topPortsList');
  const topPorts = tcp?.top_ports || [];
  if (topPorts.length === 0) {
    portsBox.innerHTML = '<span class="muted-inline">Sin actividad activa en puertos de apps</span>';
  } else {
    portsBox.innerHTML = topPorts
      .map((p) => `<span class="chip">${escapeHtml(p.port)} · ${escapeHtml(p.name)} <strong>${p.count}</strong></span>`)
      .join('');
  }

  const ipsBox = $('topIpsList');
  const topIps = tcp?.top_ips || [];
  if (topIps.length === 0) {
    ipsBox.innerHTML = '<span class="muted-inline">Tráfico vía Cloudflare Tunnel / sin IPs externas directas</span>';
  } else {
    ipsBox.innerHTML = topIps
      .map((item) => `<span class="chip">${escapeHtml(item.ip)} <strong>${item.count}</strong></span>`)
      .join('');
  }
}

async function fetchStatus(includeServices = true) {
  const dot = $('liveDot');
  try {
    const res = await fetch(`/api/status${includeServices ? '' : '?fast=1'}`, { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    dot.classList.remove('is-error');
    $('hostMeta').textContent = `${data.host.hostname} · ${data.host.os}`;
    $('cpuPercent').textContent = `${data.cpu.percent.toFixed(1)}%`;
    $('cpuLoad').textContent = `load ${data.cpu.load[0]}`;
    $('cpuCores').textContent = `${data.host.cpu_cores} núcleos`;
    setBar($('cpuBar'), data.cpu.percent);

    $('memUsed').textContent = formatMem(data.memory.used_mb);
    $('memPercentBadge').textContent = `${data.memory.percent.toFixed(1)}%`;
    $('memDetail').textContent = `${formatMem(data.memory.used_mb)} de ${formatMem(data.memory.total_mb)}`;
    setBar($('memBar'), data.memory.percent);

    $('diskUsed').textContent = `${data.disk.used_gb} GB`;
    $('diskPercentBadge').textContent = `${data.disk.percent.toFixed(1)}%`;
    $('diskDetail').textContent = `${data.disk.free_gb} GB libres de ${data.disk.total_gb} GB`;
    setBar($('diskBar'), data.disk.percent);

    $('uptimeText').textContent = data.uptime.text;

    cpuHistory.push(data.cpu.percent);
    memHistory.push(data.memory.percent);
    if (cpuHistory.length > MAX_POINTS) cpuHistory.shift();
    if (memHistory.length > MAX_POINTS) memHistory.shift();
    drawChart();

    renderSecurity(data.network, data.tcp, data.http_traffic, data.security);
    renderDocker(data.docker);
    if (includeServices && data.services?.length) {
      renderServices(data.services);
    }

    const tgBadge = $('tgBadge');
    if (tgBadge && data.alerts) {
      tgBadge.textContent = data.alerts.enabled ? 'TG: ON' : 'TG: OFF';
      tgBadge.className = `pill ${data.alerts.enabled ? 'pill-ok' : 'pill-muted'}`;
      tgBadge.title = data.alerts.enabled
        ? `Alertas por Telegram activas (umbral ${data.alerts.threshold_pct}%)`
        : 'Configura TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID en .env para activar alertas';
    }

    const allOk = !includeServices || data.services.every((s) => s.online);
    const secLevel = data.security?.level || 'normal';
    const pill = $('overallState');
    if (secLevel === 'attack') {
      pill.textContent = 'Posible ataque';
      pill.className = 'pill pill-err';
    } else if (!allOk) {
      pill.textContent = 'Alerta';
      pill.className = 'pill pill-err';
    } else if (secLevel === 'elevated') {
      pill.textContent = 'Tráfico alto';
      pill.className = 'pill pill-warn';
    } else {
      pill.textContent = 'Operativo';
      pill.className = 'pill pill-ok';
    }

    const now = new Date();
    $('lastUpdated').textContent = now.toLocaleTimeString('es-CO', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    dot.classList.add('is-error');
    const pill = $('overallState');
    pill.textContent = 'Sin conexión';
    pill.className = 'pill pill-err';
  }
}

function startLoop() {
  stopLoop();
  if (!autoRefresh) return;
  timerId = setInterval(() => fetchStatus(true), 5000);
}

function stopLoop() {
  if (timerId) {
    clearInterval(timerId);
    timerId = null;
  }
}

$('refreshBtn').addEventListener('click', () => fetchStatus(true));
$('autoToggle').addEventListener('click', (e) => {
  autoRefresh = !autoRefresh;
  e.currentTarget.setAttribute('aria-pressed', String(autoRefresh));
  e.currentTarget.textContent = autoRefresh ? 'Auto 5s' : 'Auto OFF';
  startLoop();
});
window.addEventListener('resize', drawChart);

fetchStatus(true);
startLoop();
