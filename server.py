#!/usr/bin/env python3
"""
server-status — Panel ligero de monitoreo para Debian + Docker.
Sin dependencias externas (solo biblioteca estándar de Python 3).
"""

import collections
import http.client
import ipaddress
import json
import mimetypes
import os
import platform
import shutil
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "public"
PORT = int(os.environ.get("PORT", "8000"))
DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
PROC_NET_DIR = Path(os.environ.get("PROC_NET_DIR", "/proc/net"))

SERVICES = [
    {"name": "Portafolio", "url": "https://portafolio.xbernxl.site", "host": "Cloudflare Pages"},
    {"name": "Motel Map", "url": "https://motel.xbernxl.site", "host": "Servidor Debian"},
    {"name": "Ruta Segura", "url": "https://ruta.xbernxl.site", "host": "Servidor Debian"},
    {"name": "Jobs Radar", "url": "https://jobs.xbernxl.site", "host": "Servidor Debian"},
]

KNOWN_APP_PORTS = {
    8082: "Motel Map",
    8083: "DBGate",
    8084: "Ruta Segura",
    8086: "Server Status",
    8087: "Jobs Radar",
    8088: "Baloto",
}

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
ALERT_INTERVAL_SEC = max(15, int(os.environ.get("ALERT_INTERVAL_SEC", "30")))
ALERT_THRESHOLD_PCT = float(os.environ.get("ALERT_THRESHOLD_PCT", "90"))
RESOURCE_COOLDOWN_SEC = 1800  # 30 minutos entre alertas del mismo recurso

# Umbrales de detección de tráfico anómalo / DoS-DDoS
ALERT_SYN_RECV = max(5, int(os.environ.get("ALERT_SYN_RECV", "40")))
ALERT_CONNS_TOTAL = max(20, int(os.environ.get("ALERT_CONNS_TOTAL", "300")))
ALERT_CONNS_PER_IP = max(10, int(os.environ.get("ALERT_CONNS_PER_IP", "60")))
ALERT_NET_RX_MBPS = max(1.0, float(os.environ.get("ALERT_NET_RX_MBPS", "40")))
ALERT_NET_RX_PPS = max(200, int(os.environ.get("ALERT_NET_RX_PPS", "5000")))
ALERT_LATENCY_MS = max(300, int(os.environ.get("ALERT_LATENCY_MS", "2000")))
ALERT_HTTP_RPS = max(5.0, float(os.environ.get("ALERT_HTTP_RPS", "25")))
SECURITY_COOLDOWN_SEC = max(60, int(os.environ.get("SECURITY_COOLDOWN_SEC", "300")))
MASK_PUBLIC_IPS = os.environ.get("MASK_PUBLIC_IPS", "true").strip().lower() not in ("0", "false", "no")

_cpu_lock = threading.Lock()
_prev_cpu = None
_last_cpu_value = 0.0
_last_cpu_ts = 0.0

_net_lock = threading.Lock()
_prev_net = None
_last_net_payload = None
_last_net_ts = 0.0

_http_lock = threading.Lock()
_http_events = collections.deque(maxlen=5000)

_alerts_enabled = bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)
_svc_fail_counts = {}
_svc_is_down = {}
_svc_slow_counts = {}
_svc_last_slow_alert = {}
_resource_last_alert = {}
_security_streak = 0
_security_in_alert = False
_security_last_alert = 0.0
_container_prev_state = {}


def send_telegram(text, retries=2):
    if not _alerts_enabled:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = json.dumps({
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "disable_web_page_preview": True,
    }).encode("utf-8")
    for attempt in range(max(1, retries)):
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=6):
                return True
        except Exception:
            if attempt + 1 < retries:
                time.sleep(2)
    return False


_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def mask_ip(ip_str):
    if not MASK_PUBLIC_IPS or not ip_str:
        return ip_str
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.is_loopback or any(addr in net for net in _LOCAL_NETS):
            return ip_str
        if isinstance(addr, ipaddress.IPv4Address):
            parts = ip_str.split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.x"
        parts = addr.exploded.split(":")
        return f"{parts[0]}:{parts[1]}:{parts[2]}::xxxx"
    except ValueError:
        return ip_str


def _is_docker_bridge_ip(addr):
    try:
        net_172 = ipaddress.ip_network("172.16.0.0/12")
        return isinstance(addr, ipaddress.IPv4Address) and addr in net_172
    except Exception:
        return False


def _parse_proc_ip_port(hex_addr, is_ipv6=False):
    ip_hex, port_hex = hex_addr.split(":")
    port = int(port_hex, 16)
    if not is_ipv6:
        raw = struct.pack("=I", int(ip_hex, 16))
        ip_str = socket.inet_ntop(socket.AF_INET, raw)
    else:
        raw = b"".join(struct.pack("=I", int(ip_hex[i:i + 8], 16)) for i in range(0, 32, 8))
        ip_str = socket.inet_ntop(socket.AF_INET6, raw)
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.ipv4_mapped:
                ip_str = str(addr.ipv4_mapped)
        except ValueError:
            pass
    return ip_str, port


def _classify_iface(name):
    if name == "lo":
        return "loopback"
    if name.startswith("tailscale"):
        return "tailscale"
    if name.startswith(("docker", "br-", "veth", "virbr", "cni", "flannel")):
        return "virtual"
    return "external"


def _read_proc_net_dev_raw():
    path = PROC_NET_DIR / "dev"
    stats = {}
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()[2:]
    for line in lines:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        iface = name.strip()
        cols = rest.split()
        if len(cols) < 12:
            continue
        stats[iface] = {
            "rx_bytes": int(cols[0]),
            "rx_packets": int(cols[1]),
            "rx_errs": int(cols[2]),
            "rx_drop": int(cols[3]),
            "tx_bytes": int(cols[8]),
            "tx_packets": int(cols[9]),
            "tx_errs": int(cols[10]),
            "tx_drop": int(cols[11]),
        }
    return stats


def _sum_iface_group(stats, group):
    totals = {"rx_bytes": 0, "rx_packets": 0, "rx_drop": 0, "tx_bytes": 0, "tx_packets": 0, "tx_drop": 0}
    names = []
    for name, vals in stats.items():
        if _classify_iface(name) == group:
            names.append(name)
            for key in totals:
                totals[key] += vals[key]
    return names, totals


def _calc_rates(prev_totals, cur_totals, dt):
    if dt <= 0 or not prev_totals:
        return {
            "rx_mbps": 0.0,
            "tx_mbps": 0.0,
            "rx_pps": 0,
            "tx_pps": 0,
            "rx_drops_sec": 0.0,
        }
    d_rx_b = max(0, cur_totals["rx_bytes"] - prev_totals["rx_bytes"])
    d_tx_b = max(0, cur_totals["tx_bytes"] - prev_totals["tx_bytes"])
    d_rx_p = max(0, cur_totals["rx_packets"] - prev_totals["rx_packets"])
    d_tx_p = max(0, cur_totals["tx_packets"] - prev_totals["tx_packets"])
    d_rx_d = max(0, cur_totals["rx_drop"] - prev_totals["rx_drop"])
    return {
        "rx_mbps": round((d_rx_b * 8.0) / (dt * 1_000_000.0), 2),
        "tx_mbps": round((d_tx_b * 8.0) / (dt * 1_000_000.0), 2),
        "rx_pps": round(d_rx_p / dt),
        "tx_pps": round(d_tx_p / dt),
        "rx_drops_sec": round(d_rx_d / dt, 1),
    }


def read_network_traffic():
    """Calcula ancho de banda (Mbps), paquetes/s (PPS) y drops desde /proc/net/dev."""
    global _prev_net, _last_net_payload, _last_net_ts
    with _net_lock:
        now = time.monotonic()
        if _last_net_payload is not None and (now - _last_net_ts) < 0.8:
            return _last_net_payload
        try:
            cur_raw = _read_proc_net_dev_raw()
        except Exception:
            return {
                "available": False,
                "host_network": False,
                "interfaces": [],
                "external": {"rx_mbps": 0.0, "tx_mbps": 0.0, "rx_pps": 0, "tx_pps": 0, "rx_drops_sec": 0.0},
                "loopback": {"rx_mbps": 0.0, "tx_mbps": 0.0, "rx_pps": 0, "tx_pps": 0, "rx_drops_sec": 0.0},
            }

        ext_names, ext_cur = _sum_iface_group(cur_raw, "external")
        lo_names, lo_cur = _sum_iface_group(cur_raw, "loopback")
        all_names = list(cur_raw.keys())
        host_network = any(
            n.startswith(("docker", "br-", "tailscale", "enp", "ens", "eno", "wlan", "wlp"))
            for n in all_names
        )

        if _prev_net is None:
            _prev_net = (now, ext_cur, lo_cur)
            ext_rates = _calc_rates(None, ext_cur, 0)
            lo_rates = _calc_rates(None, lo_cur, 0)
        else:
            prev_ts, prev_ext, prev_lo = _prev_net
            dt = now - prev_ts
            ext_rates = _calc_rates(prev_ext, ext_cur, dt)
            lo_rates = _calc_rates(prev_lo, lo_cur, dt)
            _prev_net = (now, ext_cur, lo_cur)

        payload = {
            "available": True,
            "host_network": host_network,
            "interfaces": sorted(ext_names),
            "external": ext_rates,
            "loopback": lo_rates,
        }
        _last_net_payload = payload
        _last_net_ts = now
        return payload


def read_tcp_connections(include_raw_ips=False):
    """Analiza /proc/net/tcp y tcp6 para detectar SYN floods, saturación y top IPs."""
    states = {
        "ESTABLISHED": 0,
        "SYN_RECV": 0,
        "TIME_WAIT": 0,
        "CLOSE_WAIT": 0,
        "SYN_SENT": 0,
        "LISTEN": 0,
        "OTHER": 0,
    }
    port_counts = collections.Counter()
    ext_ip_counts = collections.Counter()
    loopback_conns = 0
    available = False

    for filename, is_v6 in (("tcp", False), ("tcp6", True)):
        path = PROC_NET_DIR / filename
        if not path.is_file():
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()[1:]
            available = True
        except Exception:
            continue

        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            st_name = TCP_STATES.get(parts[3].upper(), "OTHER")
            if st_name in states:
                states[st_name] += 1
            else:
                states["OTHER"] += 1

            if st_name == "LISTEN":
                continue

            try:
                local_ip, local_port = _parse_proc_ip_port(parts[1], is_ipv6=is_v6)
                rem_ip, _rem_port = _parse_proc_ip_port(parts[2], is_ipv6=is_v6)
            except Exception:
                continue

            if st_name in ("ESTABLISHED", "SYN_RECV", "TIME_WAIT", "CLOSE_WAIT"):
                if local_port in KNOWN_APP_PORTS:
                    port_counts[local_port] += 1

            try:
                rem_addr = ipaddress.ip_address(rem_ip)
            except ValueError:
                continue

            if rem_addr.is_unspecified:
                continue
            if rem_addr.is_loopback or local_ip in ("127.0.0.1", "::1"):
                loopback_conns += 1
            elif not _is_docker_bridge_ip(rem_addr):
                ext_ip_counts[rem_ip] += 1

    active_total = (
        states["ESTABLISHED"]
        + states["SYN_RECV"]
        + states["TIME_WAIT"]
        + states["CLOSE_WAIT"]
        + states["SYN_SENT"]
        + states["OTHER"]
    )

    top_ports = [
        {"port": port, "name": KNOWN_APP_PORTS.get(port, f"Puerto {port}"), "count": count}
        for port, count in port_counts.most_common(6)
    ]

    top_raw = ext_ip_counts.most_common(5)
    top_ips = [{"ip": mask_ip(ip), "count": cnt} for ip, cnt in top_raw]
    max_per_ip = top_raw[0][1] if top_raw else 0

    result = {
        "available": available,
        "active_total": active_total,
        "established": states["ESTABLISHED"],
        "syn_recv": states["SYN_RECV"],
        "time_wait": states["TIME_WAIT"],
        "close_wait": states["CLOSE_WAIT"],
        "listen": states["LISTEN"],
        "loopback_conns": loopback_conns,
        "unique_remote_ips": len(ext_ip_counts),
        "max_conns_per_ip": max_per_ip,
        "top_ports": top_ports,
        "top_ips": top_ips,
    }
    if include_raw_ips:
        result["_raw_top_ips"] = [{"ip": ip, "count": cnt} for ip, cnt in top_raw]
    return result


def record_http_request(client_ip):
    now = time.monotonic()
    with _http_lock:
        _http_events.append((now, client_ip))
        cutoff = now - 60.0
        while _http_events and _http_events[0][0] < cutoff:
            _http_events.popleft()


def read_http_traffic(include_raw_ips=False):
    now = time.monotonic()
    cutoff_60 = now - 60.0
    cutoff_10 = now - 10.0
    with _http_lock:
        while _http_events and _http_events[0][0] < cutoff_60:
            _http_events.popleft()
        snapshot = list(_http_events)

    count_60 = len(snapshot)
    count_10 = sum(1 for ts, _ in snapshot if ts >= cutoff_10)
    ip_counts = collections.Counter(ip for _, ip in snapshot if ip)
    top_raw = ip_counts.most_common(5)

    res = {
        "rps_10s": round(count_10 / 10.0, 2),
        "rpm_60s": count_60,
        "unique_ips_60s": len(ip_counts),
        "top_ips": [{"ip": mask_ip(ip), "count": cnt} for ip, cnt in top_raw],
    }
    if include_raw_ips:
        res["_raw_top_ips"] = [{"ip": ip, "count": cnt} for ip, cnt in top_raw]
    return res


def assess_security_status(network, tcp, http_traffic, services=None):
    """Evalúa señales de DoS/DDoS y devuelve nivel (normal/elevated/attack) + motivos."""
    signals = []

    def check_metric(code, title, value, limit, unit="", warn_ratio=0.65):
        if value >= limit:
            signals.append({
                "code": code,
                "severity": "critical",
                "title": title,
                "detail": f"{value}{unit} (umbral {limit}{unit})",
                "value": value,
                "limit": limit,
            })
        elif value >= limit * warn_ratio:
            signals.append({
                "code": code,
                "severity": "warn",
                "title": title,
                "detail": f"{value}{unit} (umbral {limit}{unit})",
                "value": value,
                "limit": limit,
            })

    if tcp.get("available"):
        check_metric("syn_flood", "Posible SYN Flood", tcp["syn_recv"], ALERT_SYN_RECV, " SYN_RECV", 0.5)
        check_metric("conn_spike", "Pico de conexiones TCP", tcp["active_total"], ALERT_CONNS_TOTAL, " conns", 0.7)
        check_metric("ip_flood", "IP con demasiadas conexiones", tcp["max_conns_per_ip"], ALERT_CONNS_PER_IP, " conns/IP", 0.7)

    if network.get("available"):
        ext = network["external"]
        check_metric("rx_bandwidth", "Ancho de banda entrante alto", ext["rx_mbps"], ALERT_NET_RX_MBPS, " Mbps", 0.7)
        check_metric("rx_pps", "Flood de paquetes entrantes", ext["rx_pps"], ALERT_NET_RX_PPS, " pps", 0.7)

    if http_traffic:
        check_metric("http_rps", "Pico de peticiones HTTP al panel", http_traffic["rps_10s"], ALERT_HTTP_RPS, " req/s", 0.7)

    if services:
        for svc in services:
            status_code = svc.get("status", 0)
            latency = svc.get("latency_ms", 0)
            if status_code in (429, 502, 503, 504):
                signals.append({
                    "code": f"http_{status_code}_{svc['name']}",
                    "severity": "critical",
                    "title": f"{svc['name']} saturado (HTTP {status_code})",
                    "detail": f"HTTP {status_code} ({latency} ms)",
                    "value": status_code,
                    "limit": 429,
                })
            elif svc.get("online") and latency >= ALERT_LATENCY_MS:
                signals.append({
                    "code": f"latency_{svc['name']}",
                    "severity": "warn",
                    "title": f"Latencia alta en {svc['name']}",
                    "detail": f"{latency} ms (umbral {ALERT_LATENCY_MS} ms)",
                    "value": latency,
                    "limit": ALERT_LATENCY_MS,
                })

    has_crit = any(s["severity"] == "critical" for s in signals)
    has_warn = any(s["severity"] == "warn" for s in signals)
    if has_crit:
        level = "attack"
        label = "Posible ataque"
    elif has_warn:
        level = "elevated"
        label = "Tráfico elevado"
    else:
        level = "normal"
        label = "Tráfico normal"

    return {
        "level": level,
        "label": label,
        "signals": signals,
        "thresholds": {
            "syn_recv": ALERT_SYN_RECV,
            "conns_total": ALERT_CONNS_TOTAL,
            "conns_per_ip": ALERT_CONNS_PER_IP,
            "rx_mbps": ALERT_NET_RX_MBPS,
            "rx_pps": ALERT_NET_RX_PPS,
            "latency_ms": ALERT_LATENCY_MS,
            "http_rps": ALERT_HTTP_RPS,
        },
    }


def _format_security_alert(host_label, security, network, tcp, http_traffic):
    lines = [f"🚨 POSIBLE ATAQUE / ANOMALÍA en {host_label}"]
    for sig in security["signals"]:
        icon = "🔴" if sig["severity"] == "critical" else "🟠"
        lines.append(f"{icon} {sig['title']}: {sig['detail']}")

    ext = network.get("external", {})
    lo = network.get("loopback", {})
    lines.append(
        f"📡 Red RX/TX: {ext.get('rx_mbps', 0):.2f} / {ext.get('tx_mbps', 0):.2f} Mbps "
        f"({ext.get('rx_pps', 0)} pps) · Túnel/lo: {lo.get('rx_mbps', 0):.2f} Mbps"
    )
    lines.append(
        f"🔌 TCP: {tcp.get('active_total', 0)} activas "
        f"(EST {tcp.get('established', 0)} | SYN_RECV {tcp.get('syn_recv', 0)} | TW {tcp.get('time_wait', 0)})"
    )

    if tcp.get("top_ports"):
        ports_txt = ", ".join(f"{p['port']} {p['name']} ({p['count']})" for p in tcp["top_ports"][:3])
        lines.append(f"🎯 Puertos activos: {ports_txt}")

    raw_tcp_ips = tcp.get("_raw_top_ips") or []
    if raw_tcp_ips:
        ips_txt = ", ".join(f"{x['ip']} ({x['count']})" for x in raw_tcp_ips[:3])
        lines.append(f"🌐 Top IPs TCP: {ips_txt}")

    raw_http_ips = http_traffic.get("_raw_top_ips") or []
    if http_traffic.get("rps_10s", 0) >= ALERT_HTTP_RPS * 0.7 and raw_http_ips:
        ips_txt = ", ".join(f"{x['ip']} ({x['count']} req/min)" for x in raw_http_ips[:3])
        lines.append(f"🧾 Top IPs HTTP (panel): {ips_txt}")

    lines.append("💡 Si entra por Cloudflare, activa 'Under Attack Mode' en tu panel de Cloudflare.")
    return "\n".join(lines)


def alert_monitor_loop():
    """Hilo en segundo plano que envía alertas sin spam por caídas, recursos y anomalías de tráfico."""
    global _security_streak, _security_in_alert, _security_last_alert
    if not _alerts_enabled:
        return
    host_label = os.environ.get("HOST_LABEL", socket.gethostname())
    # Primera lectura de red para inicializar línea base
    read_network_traffic()
    send_telegram(
        f"🟢 Monitoreo activo en {host_label}\n"
        f"Revisando servicios, recursos, contenedores y tráfico/DoS cada {ALERT_INTERVAL_SEC}s."
    )

    while True:
        time.sleep(ALERT_INTERVAL_SEC)
        now = time.time()

        # 1. Revisar servicios HTTPS (caídas y latencia sostenida)
        service_results = []
        for svc in SERVICES:
            res = check_service(svc)
            service_results.append(res)
            name = svc["name"]
            if res["online"]:
                _svc_fail_counts[name] = 0
                if _svc_is_down.get(name):
                    _svc_is_down[name] = False
                    send_telegram(
                        f"🟢 RECUPERADO: {name}\n{svc['url']}\n"
                        f"Respuesta: HTTP {res['status']} ({res['latency_ms']} ms)"
                    )
                if res["latency_ms"] >= ALERT_LATENCY_MS:
                    slow = _svc_slow_counts.get(name, 0) + 1
                    _svc_slow_counts[name] = slow
                    last_slow = _svc_last_slow_alert.get(name, 0)
                    if slow >= 2 and (now - last_slow) >= SECURITY_COOLDOWN_SEC:
                        _svc_last_slow_alert[name] = now
                        send_telegram(
                            f"🐢 LATENCIA ALTA en {name}\n{svc['url']}\n"
                            f"Tiempo de respuesta: {res['latency_ms']} ms (umbral {ALERT_LATENCY_MS} ms)"
                        )
                else:
                    _svc_slow_counts[name] = 0
            else:
                _svc_slow_counts[name] = 0
                fails = _svc_fail_counts.get(name, 0) + 1
                _svc_fail_counts[name] = fails
                if fails >= 2 and not _svc_is_down.get(name):
                    _svc_is_down[name] = True
                    code = f"HTTP {res['status']}" if res["status"] else "Sin respuesta"
                    send_telegram(f"🔴 ALERTA: {name} está CAÍDO\n{svc['url']}\nDetalle: {code}")

        # 2. Revisar CPU, RAM y disco con cooldown de 30 min
        checks = [
            ("CPU", read_cpu_percent(), max(92.0, ALERT_THRESHOLD_PCT)),
            ("RAM", read_memory()["percent"], ALERT_THRESHOLD_PCT),
            ("Disco", read_disk()["percent"], ALERT_THRESHOLD_PCT),
        ]
        for label, value, limit in checks:
            last_ts = _resource_last_alert.get(label, 0)
            if value >= limit and (now - last_ts) >= RESOURCE_COOLDOWN_SEC:
                _resource_last_alert[label] = now
                send_telegram(f"⚠️ ALERTA DE RECURSO en {host_label}\n{label}: {value:.1f}% (umbral {limit:.0f}%)")

        # 3. Revisar contenedores Docker que pasen de running a caído/restarting
        docker_info = read_docker_containers()
        if docker_info.get("available"):
            for c in docker_info.get("containers", []):
                cname = c["name"]
                state = c["state"]
                prev = _container_prev_state.get(cname)
                _container_prev_state[cname] = state
                if prev == "running" and state != "running":
                    send_telegram(
                        f"🐳 CONTENEDOR CAÍDO en {host_label}\n"
                        f"Nombre: {cname}\nEstado: {state} ({c.get('status', '')})"
                    )
                elif prev is not None and prev != "running" and state == "running":
                    send_telegram(f"🟢 CONTENEDOR RECUPERADO en {host_label}\nNombre: {cname}")

        # 4. Revisar tráfico de red y señales de DoS/DDoS
        network = read_network_traffic()
        tcp = read_tcp_connections(include_raw_ips=True)
        http_traffic = read_http_traffic(include_raw_ips=True)
        security = assess_security_status(network, tcp, http_traffic, services=service_results)

        if security["level"] == "attack":
            _security_streak += 1
            extreme = any(
                s["severity"] == "critical" and s["value"] >= s["limit"] * 2
                for s in security["signals"]
                if isinstance(s.get("value"), (int, float)) and isinstance(s.get("limit"), (int, float))
            )
            should_alert = (_security_streak >= 2 or extreme) and (
                not _security_in_alert or (now - _security_last_alert) >= SECURITY_COOLDOWN_SEC
            )
            if should_alert:
                _security_in_alert = True
                _security_last_alert = now
                send_telegram(_format_security_alert(host_label, security, network, tcp, http_traffic))
        else:
            if _security_in_alert and security["level"] == "normal":
                _security_in_alert = False
                send_telegram(
                    f"🟢 TRÁFICO NORMALIZADO en {host_label}\n"
                    f"Red RX: {network['external']['rx_mbps']:.2f} Mbps · "
                    f"TCP activas: {tcp['active_total']} (SYN_RECV: {tcp['syn_recv']})"
                )
            _security_streak = 0


def read_cpu_percent():
    """Calcula el porcentaje de uso de CPU leyendo /proc/stat (thread-safe)."""
    global _prev_cpu, _last_cpu_value, _last_cpu_ts
    with _cpu_lock:
        now = time.monotonic()
        if _prev_cpu is not None and (now - _last_cpu_ts) < 0.8:
            return _last_cpu_value
        try:
            with open("/proc/stat", "r", encoding="utf-8") as f:
                parts = f.readline().split()[1:]
            nums = [int(x) for x in parts]
            idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
            total = sum(nums)
            if _prev_cpu is None:
                _prev_cpu = (idle, total)
                time.sleep(0.15)
                with open("/proc/stat", "r", encoding="utf-8") as f:
                    parts2 = f.readline().split()[1:]
                nums2 = [int(x) for x in parts2]
                idle2 = nums2[3] + (nums2[4] if len(nums2) > 4 else 0)
                total2 = sum(nums2)
                diff_total = total2 - total
                diff_idle = idle2 - idle
                _prev_cpu = (idle2, total2)
            else:
                prev_idle, prev_total = _prev_cpu
                diff_total = total - prev_total
                diff_idle = idle - prev_idle
                _prev_cpu = (idle, total)
            if diff_total <= 0:
                val = 0.0
            else:
                val = round(max(0.0, min(100.0, (1.0 - diff_idle / diff_total) * 100.0)), 1)
            _last_cpu_value = val
            _last_cpu_ts = time.monotonic()
            return val
        except Exception:
            return 0.0


def read_load_avg():
    try:
        one, five, fifteen = os.getloadavg()
        return [round(one, 2), round(five, 2), round(fifteen, 2)]
    except Exception:
        return [0.0, 0.0, 0.0]


def read_memory():
    info = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    info[k.strip()] = int(v.strip().split()[0])  # kB
        total_kb = info.get("MemTotal", 0)
        avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
        used_kb = max(0, total_kb - avail_kb)
        pct = round((used_kb / total_kb) * 100.0, 1) if total_kb else 0.0
        return {
            "total_mb": round(total_kb / 1024),
            "used_mb": round(used_kb / 1024),
            "free_mb": round(avail_kb / 1024),
            "percent": pct,
        }
    except Exception:
        return {"total_mb": 0, "used_mb": 0, "free_mb": 0, "percent": 0.0}


def read_disk():
    try:
        usage = shutil.disk_usage("/")
        pct = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0
        gb = 1024 ** 3
        return {
            "total_gb": round(usage.total / gb, 1),
            "used_gb": round(usage.used / gb, 1),
            "free_gb": round(usage.free / gb, 1),
            "percent": pct,
        }
    except Exception:
        return {"total_gb": 0, "used_gb": 0, "free_gb": 0, "percent": 0.0}


def read_uptime():
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            seconds = int(float(f.readline().split()[0]))
        days, rem = divmod(seconds, 86400)
        hours, rem = divmod(rem, 3600)
        minutes, _ = divmod(rem, 60)
        parts = []
        if days:
            parts.append(f"{days}d")
        if hours or days:
            parts.append(f"{hours}h")
        parts.append(f"{minutes}m")
        return {"seconds": seconds, "text": " ".join(parts)}
    except Exception:
        return {"seconds": 0, "text": "—"}


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=2):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def read_docker_containers():
    if not os.path.exists(DOCKER_SOCK):
        return {"available": False, "containers": []}
    try:
        conn = UnixHTTPConnection(DOCKER_SOCK, timeout=2)
        conn.request("GET", "/containers/json?all=1")
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        if resp.status != 200:
            return {"available": False, "containers": []}
        data = json.loads(raw.decode("utf-8"))
        items = []
        for c in data:
            names = c.get("Names") or [""]
            name = names[0].lstrip("/")
            items.append({
                "name": name,
                "image": c.get("Image", ""),
                "state": c.get("State", "unknown"),
                "status": c.get("Status", ""),
            })
        items.sort(key=lambda x: (x["state"] != "running", x["name"]))
        return {"available": True, "containers": items}
    except Exception:
        return {"available": False, "containers": []}


def check_service(svc):
    start = time.monotonic()
    req = urllib.request.Request(
        svc["url"],
        method="HEAD",
        headers={"User-Agent": "xbernxl-status/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            latency = round((time.monotonic() - start) * 1000)
            return {
                "name": svc["name"],
                "url": svc["url"],
                "host": svc["host"],
                "online": 200 <= resp.status < 400,
                "status": resp.status,
                "latency_ms": latency,
            }
    except urllib.error.HTTPError as e:
        latency = round((time.monotonic() - start) * 1000)
        return {
            "name": svc["name"],
            "url": svc["url"],
            "host": svc["host"],
            "online": 200 <= e.code < 400,
            "status": e.code,
            "latency_ms": latency,
        }
    except Exception:
        latency = round((time.monotonic() - start) * 1000)
        return {
            "name": svc["name"],
            "url": svc["url"],
            "host": svc["host"],
            "online": False,
            "status": 0,
            "latency_ms": latency,
        }


def build_status_payload(include_services=True):
    services = [check_service(s) for s in SERVICES] if include_services else []
    network = read_network_traffic()
    tcp = read_tcp_connections(include_raw_ips=False)
    http_traffic = read_http_traffic(include_raw_ips=False)
    security = assess_security_status(network, tcp, http_traffic, services=services if include_services else None)

    return {
        "timestamp": int(time.time() * 1000),
        "host": {
            "hostname": os.environ.get("HOST_LABEL", socket.gethostname()),
            "os": f"{platform.system()} {platform.release()}",
            "cpu_cores": os.cpu_count() or 1,
        },
        "cpu": {
            "percent": read_cpu_percent(),
            "load": read_load_avg(),
        },
        "memory": read_memory(),
        "disk": read_disk(),
        "uptime": read_uptime(),
        "network": network,
        "tcp": tcp,
        "http_traffic": http_traffic,
        "security": security,
        "docker": read_docker_containers(),
        "alerts": {"enabled": _alerts_enabled, "threshold_pct": ALERT_THRESHOLD_PCT},
        "services": services,
    }


class StatusHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _client_ip(self):
        cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
        if cf_ip:
            return cf_ip
        xff = (self.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else ""

    def _send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        record_http_request(self._client_ip())
        path = self.path.split("?", 1)[0]
        if path in ("/api/health", "/"):
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        record_http_request(self._client_ip())
        path = self.path.split("?", 1)[0]
        if path == "/api/status":
            skip_svc = "fast=1" in self.path
            self._send_json(build_status_payload(include_services=not skip_svc))
            return

        if path == "/api/health":
            self._send_json({"ok": True})
            return

        rel = "index.html" if path == "/" else path.lstrip("/")
        target = (STATIC_DIR / rel).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not found")
            return

        ctype, _ = mimetypes.guess_type(str(target))
        content = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


if __name__ == "__main__":
    # Inicializar muestra base de red al arrancar
    read_network_traffic()
    if _alerts_enabled:
        t = threading.Thread(target=alert_monitor_loop, daemon=True)
        t.start()
        print("Alertas por Telegram: ACTIVADAS")
    else:
        print("Alertas por Telegram: DESACTIVADAS (faltan TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)")
    print(f"server-status escuchando en http://0.0.0.0:{PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), StatusHandler).serve_forever()
