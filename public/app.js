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
    const pill = $('overallState');
    pill.textContent = allOk ? 'Operativo' : 'Alerta';
    pill.className = `pill ${allOk ? 'pill-ok' : 'pill-err'}`;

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
