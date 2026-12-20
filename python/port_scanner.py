# -*- coding: utf-8 -*-
"""
Port Scanner — сканирование портов хоста или подсети с определением сервисов.
Веб-интерфейс: http://localhost:5010
Закрыли вкладку браузера — утилита выключается сама (heartbeat, ~15 сек).
"""
import ctypes
import csv
import io
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 5010
HEARTBEAT_TIMEOUT_SEC = 15
last_heartbeat = time.time()

# частые сервисы
SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 587: "SMTP-sub", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
}

PRESETS = {
    "top25": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587,
              993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017],
    "web": [80, 443, 8080, 8443, 8000, 8888, 3000, 5000],
    "windows": [135, 139, 445, 3389, 5985, 5986],
}

state = {"running": False, "progress": 0, "total": 0, "done": 0,
         "results": [], "log": [], "error": ""}


def hide_console():
    if sys.platform.startswith("win"):
        try:
            ctypes.windll.user32.ShowWindow(ctypes.windll.kernel32.GetConsoleWindow(), 0)
        except Exception:
            pass


def log(msg):
    state["log"].append(msg)
    state["log"] = state["log"][-300:]


def resolve_targets(text):
    """Один хост/IP или подсеть CIDR -> список IP-строк."""
    text = text.strip()
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        hosts = [str(ip) for ip in net.hosts()]
        if len(hosts) > 1024:
            raise ValueError("Слишком большая подсеть (максимум /22 — 1024 хоста)")
        return hosts
    try:
        ipaddress.ip_address(text)
        return [text]
    except ValueError:
        pass
    return [socket.gethostbyname(text)]  # DNS-имя; кинет исключение, если не резолвится


def scan_port(ip, port, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def run_scan(target_text, ports):
    state.update(running=True, results=[], log=[], error="", done=0, progress=0)
    try:
        targets = resolve_targets(target_text)
    except Exception as exc:
        state["error"] = f"Не удалось разобрать цель: {exc}"
        state["running"] = False
        return

    jobs = [(ip, p) for ip in targets for p in ports]
    state["total"] = len(jobs)
    log(f"Целей: {len(targets)}, портов на цель: {len(ports)}, всего проверок: {len(jobs)}")

    found = {}  # ip -> [ports]
    with ThreadPoolExecutor(max_workers=200) as pool:
        futures = {pool.submit(scan_port, ip, p, 0.8 if len(jobs) < 300 else 0.5): (ip, p)
                   for ip, p in jobs}
        for fut in as_completed(futures):
            ip, p = futures[fut]
            state["done"] += 1
            state["progress"] = round(state["done"] * 100 / state["total"])
            try:
                if fut.result():
                    found.setdefault(ip, []).append(p)
            except Exception:
                pass

    results = []
    for ip in targets:
        open_ports = sorted(found.get(ip, []))
        if not open_ports:
            continue
        try:
            host = socket.gethostbyaddr(ip)[0]
        except Exception:
            host = ""
        results.append({
            "ip": ip, "host": host,
            "ports": [{"port": p, "service": SERVICES.get(p, "")} for p in open_ports],
        })
    state["results"] = results
    total_open = sum(len(r["ports"]) for r in results)
    log(f"Готово: хостов с открытыми портами — {len(results)}, открытых портов — {total_open}")
    state["running"] = False


HTML = r"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>Port Scanner</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; font-family:'Segoe UI',system-ui,sans-serif; }
  body { min-height:100vh; background: radial-gradient(1200px 600px at 20% 10%, #1b2a4a 0%, #0d1117 55%); color:#e6edf3; padding:24px; display:flex; justify-content:center; }
  .wrap { width:100%; max-width:760px; }
  .card { background:rgba(22,27,34,.92); border:1px solid #30363d; border-radius:16px; padding:28px; box-shadow:0 20px 60px rgba(0,0,0,.5); backdrop-filter:blur(8px); margin-bottom:16px; }
  h1 { font-size:22px; color:#79c0ff; margin-bottom:4px; }
  .sub { color:#8b949e; font-size:13px; margin-bottom:20px; }
  .row { margin-bottom:14px; }
  label { font-size:12px; color:#8b949e; text-transform:uppercase; letter-spacing:.5px; display:block; margin-bottom:6px; }
  input[type=text] { width:100%; padding:10px 12px; background:#0d1117; border:1px solid #30363d; border-radius:8px; color:#e6edf3; font-size:14px; font-family:Consolas,monospace; }
  input[type=text]:focus { outline:none; border-color:#388bfd; }
  .ports-row { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }
  .preset { padding:6px 12px; background:#21262d; border:1px solid #30363d; border-radius:999px; font-size:13px; color:#c9d1d9; cursor:pointer; }
  .preset:hover { border-color:#388bfd; }
  .preset.active { background:rgba(31,111,235,.2); border-color:#388bfd; color:#79c0ff; }
  .actions { display:flex; gap:10px; }
  button { flex:1; padding:12px; border:none; border-radius:10px; font-size:15px; font-weight:600; cursor:pointer; transition:.15s; color:#fff; }
  .btn-go { background:linear-gradient(135deg,#1f6feb,#388bfd); }
  .btn-go:hover { background:linear-gradient(135deg,#388bfd,#58a6ff); }
  .btn-go:disabled { opacity:.5; cursor:not-allowed; }
  .btn-csv { background:#21262d; border:1px solid #30363d; color:#c9d1d9; }
  .btn-csv:hover { background:#30363d; }
  .bar { height:6px; background:#21262d; border-radius:3px; overflow:hidden; margin:14px 0; display:none; }
  .bar > div { height:100%; background:linear-gradient(90deg,#1f6feb,#58a6ff); width:0%; transition:width .2s; }
  .log { background:#010409; border:1px solid #30363d; border-radius:8px; padding:12px; font-family:Consolas,monospace; font-size:12px; color:#7ee787; max-height:140px; overflow:auto; white-space:pre-wrap; }
  .host { border:1px solid #30363d; border-radius:10px; padding:12px 14px; margin-bottom:10px; }
  .host h3 { font-size:15px; color:#e6edf3; font-family:Consolas,monospace; }
  .host .name { color:#8b949e; font-size:13px; margin-left:8px; }
  .pill { display:inline-block; padding:3px 10px; margin:6px 6px 0 0; border-radius:999px; font-size:12.5px; background:rgba(46,160,67,.15); color:#3fb950; border:1px solid rgba(46,160,67,.35); font-family:Consolas,monospace; }
  .err { color:#f85149; font-size:14px; margin-top:10px; }
  .empty { color:#8b949e; font-size:14px; text-align:center; padding:20px; }
</style></head><body>
<div class="wrap">
<div class="card">
  <h1>Port Scanner</h1>
  <div class="sub">Сканирование портов хоста или подсети · всё локально (127.0.0.1)</div>
  <div class="row">
    <label>Цель: IP, имя хоста или подсеть CIDR</label>
    <input type="text" id="target" placeholder="192.168.1.1 или 192.168.1.0/24" value="127.0.0.1">
  </div>
  <div class="row">
    <label>Порты (через запятую, диапазоны 1-1024)</label>
    <input type="text" id="ports" value="21,22,23,25,53,80,110,135,139,143,443,445,3389,8080">
  </div>
  <div class="ports-row">
    <span class="preset" onclick="setPreset('top25')">Top-25</span>
    <span class="preset" onclick="setPreset('web')">Веб</span>
    <span class="preset" onclick="setPreset('windows')">Windows</span>
    <span class="preset" onclick="setPreset('1-1024')">1–1024</span>
  </div>
  <div class="actions">
    <button class="btn-go" id="go" onclick="start()">Сканировать</button>
    <button class="btn-csv" onclick="csv()">Экспорт CSV</button>
  </div>
  <div class="err" id="err"></div>
</div>
<div class="card">
  <div class="bar" id="bar"><div id="barfill"></div></div>
  <div class="log" id="log">Готов к работе.&#10;</div>
</div>
<div class="card" id="results"><div class="empty">Результаты появятся здесь</div></div>
</div>
<script>
const PRESETS = %PRESETS%;
function setPreset(name){
  const el = document.getElementById('ports');
  if(name === '1-1024'){ el.value = '1-1024'; }
  else { el.value = PRESETS[name].join(','); }
  document.querySelectorAll('.preset').forEach(p => p.classList.remove('active'));
  event.target.classList.add('active');
}
let timer = null;
async function start(){
  const target = document.getElementById('target').value.trim();
  const ports = document.getElementById('ports').value.trim();
  document.getElementById('err').textContent = '';
  const r = await fetch('/api/scan', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({target, ports})});
  const j = await r.json();
  if(j.error){ document.getElementById('err').textContent = j.error; return; }
  document.getElementById('go').disabled = true;
  document.getElementById('bar').style.display = 'block';
  timer = setInterval(poll, 500);
}
async function poll(){
  const r = await (await fetch('/api/status')).json();
  document.getElementById('barfill').style.width = r.progress + '%';
  document.getElementById('log').textContent = r.log.join('\n');
  document.getElementById('log').scrollTop = 1e9;
  if(r.error){ document.getElementById('err').textContent = r.error; }
  if(!r.running){
    clearInterval(timer);
    document.getElementById('go').disabled = false;
    render(r.results);
  }
}
function render(results){
  const box = document.getElementById('results');
  if(!results.length){ box.innerHTML = '<div class="empty">Открытых портов не найдено</div>'; return; }
  box.innerHTML = results.map(h =>
    `<div class="host"><h3>${h.ip}<span class="name">${h.host||''}</span></h3>` +
    h.ports.map(p => `<span class="pill">${p.port}${p.service ? ' · '+p.service : ''}</span>`).join('') +
    `</div>`).join('');
}
function csv(){ window.location = '/api/csv'; }
setInterval(()=>fetch('/api/heartbeat'), 3000);
</script></body></html>"""


def parse_ports(text):
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    ports = {p for p in ports if 1 <= p <= 65535}
    if not ports:
        raise ValueError("Нет ни одного корректного порта")
    if len(ports) > 10000:
        raise ValueError("Слишком много портов (максимум 10000)")
    return sorted(ports)


def make_csv():
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["IP", "Имя хоста", "Порт", "Сервис"])
    for h in state["results"]:
        for p in h["ports"]:
            w.writerow([h["ip"], h["host"], p["port"], p["service"]])
    return buf.getvalue().encode("utf-8-sig")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, data, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj):
        self._send(json.dumps(obj, ensure_ascii=False))

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def do_GET(self):
        global last_heartbeat
        path = self.path.split("?")[0]
        if path == "/":
            last_heartbeat = time.time()
            self._send(HTML.replace("%PRESETS%", json.dumps(PRESETS)), "text/html; charset=utf-8")
        elif path == "/api/heartbeat":
            last_heartbeat = time.time()
            self._json({"ok": True})
        elif path == "/api/status":
            self._json(state)
        elif path == "/api/csv":
            self._send(make_csv(), "text/csv; charset=utf-8",
                       [("Content-Disposition", 'attachment; filename="scan.csv"')])
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/api/scan":
            if state["running"]:
                self._json({"error": "Сканирование уже идёт"})
                return
            req = self._body()
            try:
                ports = parse_ports(req.get("ports", ""))
            except ValueError as exc:
                self._json({"error": str(exc)})
                return
            target = req.get("target", "").strip()
            if not target:
                self._json({"error": "Укажите цель"})
                return
            threading.Thread(target=run_scan, args=(target, ports), daemon=True).start()
            self._json({"ok": True})
        else:
            self.send_response(404)
            self.end_headers()


def main():
    hide_console()
    webbrowser.open(f"http://localhost:{PORT}")

    def watchdog():
        while True:
            time.sleep(3)
            if time.time() - last_heartbeat > HEARTBEAT_TIMEOUT_SEC:
                os._exit(0)

    threading.Thread(target=watchdog, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
