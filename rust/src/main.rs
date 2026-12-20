#![windows_subsystem = "windows"]
// Wi-Fi Analyzer (Rust) — сети вокруг: SSID, сигнал, каналы, загруженность эфира.
// Веб-интерфейс: http://localhost:5018
// Закрыли вкладку — процесс сам завершается через ~15 секунд (heartbeat).
// Только стандартная библиотека; использует netsh.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

const PORT: u16 = 5018;
static LAST_BEAT: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn touch() { LAST_BEAT.store(now_secs(), Ordering::SeqCst); }

fn decode_cp866(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        let c = match b {
            0x00..=0x7F => b as char,
            0x80..=0xAF => char::from_u32(0x0410 + (b as u32 - 0x80)).unwrap_or('?'),
            0xE0..=0xEF => char::from_u32(0x0440 + (b as u32 - 0xE0)).unwrap_or('?'),
            0xF0 => 'Ё', 0xF1 => 'ё',
            0xB0..=0xDF => '░',
            _ => '?',
        };
        out.push(c);
    }
    out
}

struct Bssid { mac: String, signal: Option<u32>, channel: Option<u32> }
struct Network { ssid: String, auth: String, bssids: Vec<Bssid> }

fn wifi_scan() -> Result<(Vec<Network>, Vec<(u32, u32)>), String> {
    let mut cmd = Command::new("netsh");
    cmd.args(["wlan", "show", "networks", "mode=bssid"]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = match cmd.output() {
        Ok(o) => decode_cp866(&[o.stdout, o.stderr].concat()),
        Err(e) => return Err(format!("netsh не запустился: {}", e)),
    };
    let low = out.to_lowercase();
    if low.contains("не запущена") || low.contains("not running") {
        return Err("Служба Wi-Fi не запущена или адаптер отсутствует".into());
    }

    let mut networks: Vec<Network> = Vec::new();
    for raw in out.lines() {
        let line = raw.trim();
        if let Some(rest) = strip_prefix_ci(line, "SSID") {
            if let Some((_, name)) = rest.split_once(':') {
                let ssid = name.trim().to_string();
                networks.push(Network { ssid, auth: String::new(), bssids: Vec::new() });
                continue;
            }
        }
        if let Some(rest) = strip_prefix_ci(line, "Проверка подлинности")
            .or_else(|| strip_prefix_ci(line, "Authentication")) {
            if let Some((_, v)) = rest.split_once(':') {
                if let Some(n) = networks.last_mut() {
                    n.auth = v.trim().to_string();
                }
            }
            continue;
        }
        if let Some(rest) = strip_prefix_ci(line, "BSSID") {
            if let Some((_, mac)) = rest.split_once(':') {
                let mac_full = format!("{}:{}", mac.trim(), "");
                // пересобираем: netsh пишет "BSSID 1 : aa:bb:cc:dd:ee:ff"
                let mac = line.split(':').skip(1).collect::<Vec<_>>().join(":");
                let _ = mac_full;
                if let Some(n) = networks.last_mut() {
                    n.bssids.push(Bssid { mac, signal: None, channel: None });
                }
            }
            continue;
        }
        if let Some(rest) = strip_prefix_ci(line, "Сигнал").or_else(|| strip_prefix_ci(line, "Signal")) {
            if let Some((_, v)) = rest.split_once(':') {
                let num: String = v.trim().trim_end_matches('%').chars()
                    .filter(|c| c.is_ascii_digit()).collect();
                if let Ok(sig) = num.parse::<u32>() {
                    if let Some(n) = networks.last_mut() {
                        if let Some(b) = n.bssids.last_mut() { b.signal = Some(sig); }
                    }
                }
            }
            continue;
        }
        if let Some(rest) = strip_prefix_ci(line, "Канал").or_else(|| strip_prefix_ci(line, "Channel")) {
            if let Some((_, v)) = rest.split_once(':') {
                let num: String = v.trim().chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(ch) = num.parse::<u32>() {
                    if let Some(n) = networks.last_mut() {
                        if let Some(b) = n.bssids.last_mut() { b.channel = Some(ch); }
                    }
                }
            }
        }
    }
    networks.retain(|n| !n.ssid.is_empty() && !n.bssids.is_empty());

    let mut counts: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
    for n in &networks {
        for b in &n.bssids {
            if let Some(ch) = b.channel {
                if ch <= 14 { *counts.entry(ch).or_insert(0) += 1; }
            }
        }
    }
    Ok((networks, counts.into_iter().collect()))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if let Some(head) = s.get(..prefix.len()) {
        if head.to_lowercase() == prefix.to_lowercase() {
            return s.get(prefix.len()..);
        }
    }
    None
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn scan_json() -> String {
    match wifi_scan() {
        Err(e) => format!("{{\"error\":\"{}\"}}", esc(&e)),
        Ok((networks, channels)) => {
            let nets: Vec<String> = networks.iter().map(|n| {
                let bs: Vec<String> = n.bssids.iter().map(|b| format!(
                    "{{\"mac\":\"{}\",\"signal\":{},\"channel\":{}}}",
                    b.mac,
                    b.signal.map(|v| v.to_string()).unwrap_or("null".into()),
                    b.channel.map(|v| v.to_string()).unwrap_or("null".into()))).collect();
                format!("{{\"ssid\":\"{}\",\"auth\":\"{}\",\"bssids\":[{}]}}",
                        esc(&n.ssid), esc(&n.auth), bs.join(","))
            }).collect();
            let chans: Vec<String> = channels.iter()
                .map(|(ch, n)| format!("\"{}\":{}", ch, n)).collect();
            format!("{{\"networks\":[{}],\"channels\":{{{}}}}}", nets.join(","), chans.join(","))
        }
    }
}

fn read_request(stream: &mut TcpStream) -> (String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf).to_string();
                    let line = head.lines().next().unwrap_or("").to_string();
                    let mut parts = line.split_whitespace();
                    return (parts.next().unwrap_or("").to_string(),
                            parts.next().unwrap_or("/").to_string());
                }
            }
            Err(_) => break,
        }
    }
    (String::new(), String::new())
}

fn send(stream: &mut TcpStream, ctype: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n",
                       ctype, body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

const HTML: &str = include_str!("index.html");

fn main() {
    touch();
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetConsoleWindow() -> *mut core::ffi::c_void;
            fn ShowWindow(hwnd: *mut core::ffi::c_void, cmd: i32) -> i32;
        }
        let w = GetConsoleWindow();
        if !w.is_null() { ShowWindow(w, 0); }
    }
    thread::spawn(|| {
        thread::sleep(Duration::from_millis(400));
        let _ = Command::new("rundll32")
    });
    thread::spawn(|| loop {
        thread::sleep(Duration::from_secs(3));
        if now_secs().saturating_sub(LAST_BEAT.load(Ordering::SeqCst)) > 15 {
            std::process::exit(0);
        }
    });

    let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("bind");
    for stream in listener.incoming() {
        let mut stream = match stream { Ok(s) => s, Err(_) => continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        thread::spawn(move || {
            let (method, path) = read_request(&mut stream);
            let path = path.split('?').next().unwrap_or("/").to_string();
            match (method.as_str(), path.as_str()) {
                ("GET", "/") => { touch(); send(&mut stream, "text/html; charset=utf-8", HTML.as_bytes()); }
                ("GET", "/api/heartbeat") => { touch(); send(&mut stream, "application/json", b"{\"ok\":true}"); }
                ("GET", "/api/scan") => {
                    send(&mut stream, "application/json; charset=utf-8", scan_json().as_bytes());
                }
                _ => { let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"); }
            }
        });
    }
}
