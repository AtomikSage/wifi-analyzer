# -*- coding: utf-8 -*-
"""
Wi-Fi Analyzer — сети вокруг: SSID, сигнал, каналы, загруженность эфира.
Веб-интерфейс: http://localhost:5012
Закрыли вкладку браузера — утилита выключается сама (heartbeat, ~15 сек).
"""
import ctypes
import json
import os
import re
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 5012
HEARTBEAT_TIMEOUT_SEC = 15
last_heartbeat = time.time()


def hide_console():
    if sys.platform.startswith("win"):
        try:
            ctypes.windll.user32.ShowWindow(ctypes.windll.kernel32.GetConsoleWindow(), 0)
        except Exception:
            pass


def wifi_scan():
    r = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"],
                       capture_output=True, text=True, encoding="cp866", errors="replace",
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    out = r.stdout + r.stderr
    if r.returncode != 0 and ("не запущена" in out.lower() or "not running" in out.lower()):
        return None, "Служба Wi-Fi не запущена или адаптер отсутствует"
    networks = []
    cur = None
    for line in out.splitlines():
        line = line.strip()
        m = re.match(r"SSID\s+\d+\s*:\s*(.*)$", line, re.IGNORECASE)
        if m:
            cur = {"ssid": m.group(1).strip(), "auth": "", "bssids": []}
            networks.append(cur)
            continue
        m = re.match(r"(?:Проверка подлинности|Authentication)\s*:\s*(.+)$", line, re.IGNORECASE)
        if m and cur is not None:
            cur["auth"] = m.group(1).strip()
            continue
        m = re.match(r"BSSID\s+\d+\s*:\s*([0-9a-fA-F:]+)", line, re.IGNORECASE)
        if m and cur is not None:
            cur["bssids"].append({"mac": m.group(1), "signal": None, "channel": None})
            continue
        m = re.match(r"(?:Сигнал|Signal)\s*:\s*(\d+)%", line, re.IGNORECASE)
        if m and cur is not None and cur["bssids"]:
            cur["bssids"][-1]["signal"] = int(m.group(1))
            continue
        m = re.match(r"(?:Канал|Channel)\s*:\s*(\d+)", line, re.IGNORECASE)
        if m and cur is not None and cur["bssids"]:
            cur["bssids"][-1]["channel"] = int(m.group(1))
    networks = [n for n in networks if n["ssid"] and n["bssids"]]
    channels = {}
    for n in networks:
        for b in n["bssids"]:
            ch = b["channel"]
            if ch and ch <= 14:
                channels[str(ch)] = channels.get(str(ch), 0) + 1
    return {"networks": networks, "channels": channels}, None


HTML = r"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>Wi-Fi Analyzer</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; font-family:'Segoe UI',system-ui,sans-serif; }
  body { min-height:100vh; background: radial-gradient(1200px 600px at 20% 10%, #1b2a4a 0%, #0d1117 55%); color:#e6edf3; padding:24px; display:flex; justify-content:center; }
  .wrap { width:100%; max-width:820px; }
  .card { background:rgba(22,27,34,.92); border:1px solid #30363d; border-radius:16px; padding:28px; box-shadow:0 20px 60px rgba(0,0,0,.5); backdrop-filter:blur(8px); margin-bottom:16px; }
  h1 { font-size:22px; color:#79c0ff; margin-bottom:4px; }
  .sub { color:#8b949e; font-size:13px; margin-bottom:20px; }
  label { font-size:12px; color:#8b949e; text-transform:uppercase; letter-spacing:.5px; display:block; margin-bottom:6px; }
  button.go { padding:12px 24px; border:none; border-radius:10px; font-size:15px; font-weight:600; cursor:pointer; color:#fff; background:linear-gradient(135deg,#1f6feb,#388bfd); transition:.15s; }
  button.go:hover { background:linear-gradient(135deg,#388bfd,#58a6ff); }
  .err { color:#f85149; font-size:14px; margin-top:10px; }
  table { width:100%; border-collapse:collapse; font-size:13.5px; margin-top:14px; }
  th { text-align:left; color:#8b949e; font-weight:600; font-size:11.5px; text-transform:uppercase; letter-spacing:.5px; padding:8px 6px; border-bottom:1px solid #30363d; }
  td { padding:8px 6px; border-bottom:1px solid #21262d; font-family:Consolas,monospace; }
  tr:hover td { background:rgba(31,111,235,.06); }
  .good { color:#3fb950; } .mid { color:#d29922; } .bad { color:#f85149; }
  .chanbar { display:flex; align-items:flex-end; gap:6px; height:100px; margin:10px 0 4px; }
  .chanbar .col { flex:1; display:flex; flex-direction:column; align-items:center; gap:4px; height:100%; justify-content:flex-end; }
  .chanbar .colbar { width:100%; border-radius:4px 4px 0 0; background:linear-gradient(180deg,#388bfd,#1f6feb); min-height:3px; }
  .chanbar .lab { font-size:11px; color:#8b949e; font-family:Consolas,monospace; }
  .chanbar .num { font-size:12px; color:#79c0ff; font-family:Consolas,monospace; }
  .empty { color:#8b949e; font-size:14px; text-align:center; padding:20px; }
</style></head><body>
<div class="wrap">
<div class="card">
  <h1>Wi-Fi Analyzer</h1>
  <div class="sub">Сети вокруг: SSID, сигнал, каналы, загруженность 2.4 ГГц · всё локально (127.0.0.1)</div>
  <button class="go" onclick="scan()">Сканировать эфир</button>
  <span class="err" id="err"></span>
</div>
<div class="card" id="out"><div class="empty">Нажмите «Сканировать эфир»</div></div>
</div>
<script>
async function scan(){
  document.getElementById('err').textContent = '';
  const box = document.getElementById('out');
  box.innerHTML = '<div class="empty">Сканирую...</div>';
  const r = await (await fetch('/api/scan')).json();
  if(r.error){ document.getElementById('err').textContent = r.error; box.innerHTML = '<div class="empty">—</div>'; return; }
  let h = '';
  const chans = r.channels || {};
  if(Object.keys(chans).length){
    const max = Math.max(...Object.values(chans));
    h += '<label>Загруженность каналов 2.4 ГГц</label><div class="chanbar">' +
      Object.entries(chans).sort((a,b)=>a[0]-b[0]).map(([ch,n]) =>
        `<div class="col"><div class="num">${n}</div><div class="colbar" style="height:${Math.round(n/max*100)}%"></div><div class="lab">${ch}</div></div>`).join('') + '</div>';
  }
  h += '<table><tr><th>SSID</th><th>BSSID</th><th>Защита</th><th>Сигнал</th><th>Канал</th></tr>';
  for(const n of r.networks){
    for(const b of n.bssids){
      const sig = b.signal === null ? '—' : b.signal + '%';
      const cls = b.signal === null ? '' : (b.signal >= 60 ? 'good' : (b.signal >= 35 ? 'mid' : 'bad'));
      h += `<tr><td>${n.ssid}</td><td>${b.mac}</td><td>${n.auth||'—'}</td><td class="${cls}">${sig}</td><td>${b.channel??'—'}</td></tr>`;
    }
  }
  box.innerHTML = h + '</table>';
}
setInterval(()=>fetch('/api/heartbeat'), 3000);
scan();
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, data, ctype="application/json; charset=utf-8"):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj):
        self._send(json.dumps(obj, ensure_ascii=False))

    def do_GET(self):
        global last_heartbeat
        path = self.path.split("?")[0]
        if path == "/":
            last_heartbeat = time.time()
            self._send(HTML, "text/html; charset=utf-8")
        elif path == "/api/heartbeat":
            last_heartbeat = time.time()
            self._json({"ok": True})
        elif path == "/api/scan":
            data, err = wifi_scan()
            self._json({"error": err} if err else data)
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
