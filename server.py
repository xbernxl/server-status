#!/usr/bin/env python3
"""
server-status — Panel ligero de monitoreo para Debian + Docker.
Sin dependencias externas (solo biblioteca estándar de Python 3).
"""

import http.client
import json
import mimetypes
import os
import platform
import shutil
import socket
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

SERVICES = [
    {"name": "Portafolio", "url": "https://portafolio.xbernxl.site", "host": "Cloudflare Pages"},
    {"name": "Motel Map", "url": "https://motel.xbernxl.site", "host": "Servidor Debian"},
    {"name": "Ruta Segura", "url": "https://ruta.xbernxl.site", "host": "Servidor Debian"},
    {"name": "Jobs Radar", "url": "https://jobs.xbernxl.site", "host": "Servidor Debian"},
]

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
ALERT_INTERVAL_SEC = max(15, int(os.environ.get("ALERT_INTERVAL_SEC", "30")))
ALERT_THRESHOLD_PCT = float(os.environ.get("ALERT_THRESHOLD_PCT", "90"))
RESOURCE_COOLDOWN_SEC = 1800  # 30 minutos entre alertas del mismo recurso

_prev_cpu = None
_alerts_enabled = bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)
_svc_fail_counts = {}
_svc_is_down = {}
_resource_last_alert = {}


def send_telegram(text):
    if not _alerts_enabled:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = json.dumps({
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
        "disable_web_page_preview": True,
    }).encode("utf-8")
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
        return False


def alert_monitor_loop():
    """Hilo en segundo plano que envía alertas sin spam por caídas o recursos altos."""
    if not _alerts_enabled:
        return
    host_label = os.environ.get("HOST_LABEL", socket.gethostname())
    send_telegram(f"🟢 Monitoreo activo en {host_label}\nRevisando servicios y recursos cada {ALERT_INTERVAL_SEC}s.")

    while True:
        time.sleep(ALERT_INTERVAL_SEC)
        now = time.time()

        # 1. Revisar servicios HTTPS (requiere 2 fallos seguidos para evitar falsas alarmas)
        for svc in SERVICES:
            res = check_service(svc)
            name = svc["name"]
            if res["online"]:
                _svc_fail_counts[name] = 0
                if _svc_is_down.get(name):
                    _svc_is_down[name] = False
                    send_telegram(f"🟢 RECUPERADO: {name}\n{svc['url']}\nRespuesta: HTTP {res['status']} ({res['latency_ms']} ms)")
            else:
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


def read_cpu_percent():
    """Calcula el porcentaje de uso de CPU leyendo /proc/stat."""
    global _prev_cpu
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
            return 0.0
        return round(max(0.0, min(100.0, (1.0 - diff_idle / diff_total) * 100.0)), 1)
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
        "docker": read_docker_containers(),
        "alerts": {"enabled": _alerts_enabled, "threshold_pct": ALERT_THRESHOLD_PCT},
        "services": [check_service(s) for s in SERVICES] if include_services else [],
    }


class StatusHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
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
    if _alerts_enabled:
        t = threading.Thread(target=alert_monitor_loop, daemon=True)
        t.start()
        print("Alertas por Telegram: ACTIVADAS")
    else:
        print("Alertas por Telegram: DESACTIVADAS (faltan TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)")
    print(f"server-status escuchando en http://0.0.0.0:{PORT}")
    ThreadingHTTPServer(("0.0.0.0", PORT), StatusHandler).serve_forever()
