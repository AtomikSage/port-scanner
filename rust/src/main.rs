#![windows_subsystem = "windows"]
// Port Scanner (Rust) — сканирование портов хоста или подсети.
// Веб-интерфейс: http://localhost:5016
// Закрыли вкладку — процесс сам завершается через ~15 секунд (heartbeat).
// Только стандартная библиотека.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const PORT: u16 = 5016;
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);

static LAST_BEAT: AtomicU64 = AtomicU64::new(0);

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn touch() {
    LAST_BEAT.store(now_secs(), Ordering::SeqCst);
}

#[derive(Default, Clone)]
struct HostResult {
    ip: String,
    host: String,
    ports: Vec<u16>,
}

#[derive(Default)]
struct Job {
    running: bool,
    progress: usize,
    total: usize,
    results: Vec<HostResult>,
    log: Vec<String>,
    error: String,
}

fn service_name(p: u16) -> &'static str {
    match p {
        21 => "FTP", 22 => "SSH", 23 => "Telnet", 25 => "SMTP", 53 => "DNS",
        80 => "HTTP", 110 => "POP3", 135 => "RPC", 139 => "NetBIOS", 143 => "IMAP",
        443 => "HTTPS", 445 => "SMB", 465 => "SMTPS", 587 => "SMTP-sub",
        993 => "IMAPS", 995 => "POP3S", 1433 => "MSSQL", 3306 => "MySQL",
        3389 => "RDP", 5432 => "PostgreSQL", 5900 => "VNC", 6379 => "Redis",
        8080 => "HTTP-alt", 8443 => "HTTPS-alt", 27017 => "MongoDB",
        _ => "",
    }
}

fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut ports: Vec<u16> = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() { continue; }
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| "Некорректный порт".to_string())?;
            let b: u16 = b.trim().parse().map_err(|_| "Некорректный порт".to_string())?;
            if a == 0 || b > 0 && b >= a {
                for p in a..=b { ports.push(p); }
            }
        } else {
            let p: u16 = part.parse().map_err(|_| format!("Некорректный порт: {}", part))?;
            if p >= 1 { ports.push(p); }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() { return Err("Нет ни одного корректного порта".into()); }
    if ports.len() > 10000 { return Err("Слишком много портов (максимум 10000)".into()); }
    Ok(ports)
}

fn resolve_targets(text: &str) -> Result<Vec<String>, String> {
    let text = text.trim();
    if let Some((base, bits)) = text.split_once('/') {
        let bits: u32 = bits.parse().map_err(|_| "Некорректный CIDR".to_string())?;
        if bits > 32 || bits < 22 { return Err("Подсеть максимум /22 (1024 хоста)".into()); }
        let ip: std::net::Ipv4Addr = base.trim().parse().map_err(|_| "Некорректный IP".to_string())?;
        let base_u = u32::from(ip) & (!0u32 << (32 - bits));
        let count = 1u32 << (32 - bits);
        let mut out = Vec::new();
        for i in 1..count.saturating_sub(1).max(1) {
            out.push(std::net::Ipv4Addr::from(base_u + i).to_string());
        }
        return Ok(out);
    }
    if text.parse::<std::net::Ipv4Addr>().is_ok() { return Ok(vec![text.to_string()]); }
    match format!("{}:0", text).to_socket_addrs() {
        Ok(mut it) => it.next()
            .map(|a| vec![a.ip().to_string()])
            .ok_or_else(|| "Не удалось разрешить имя".to_string()),
        Err(e) => Err(format!("Не удалось разобрать цель: {}", e)),
    }
}

fn scan_one(ip: &str, port: u16, timeout: Duration) -> bool {
    let addr = format!("{}:{}", ip, port);
    let sock = match addr.to_socket_addrs() {
        Ok(mut it) => match it.next() { Some(a) => a, None => return false },
        Err(_) => return false,
    };
    TcpStream::connect_timeout(&sock, timeout).is_ok()
}

fn run_scan(job: Arc<Mutex<Job>>, target: String, ports: Vec<u16>) {
    {
        let mut j = job.lock().unwrap();
        j.running = true;
        j.results.clear();
        j.log.clear();
        j.error.clear();
        j.progress = 0;
    }
    let targets = match resolve_targets(&target) {
        Ok(t) => t,
        Err(e) => {
            let mut j = job.lock().unwrap();
            j.error = e;
            j.running = false;
            return;
        }
    };
    let total = targets.len() * ports.len();
    {
        let mut j = job.lock().unwrap();
        j.total = total;
        j.log.push(format!("Целей: {}, портов на цель: {}, всего проверок: {}",
                           targets.len(), ports.len(), total));
    }
    let found: Arc<Mutex<HashMap<String, Vec<u16>>>> = Arc::new(Mutex::new(HashMap::new()));
    let done = Arc::new(AtomicUsize::new(0));
    let timeout = if total < 300 { Duration::from_millis(800) } else { Duration::from_millis(500) };

    // простая очередь задач
    let mut tasks: Vec<(String, u16)> = Vec::with_capacity(total);
    for ip in &targets {
        for &p in &ports { tasks.push((ip.clone(), p)); }
    }
    let tasks = Arc::new(Mutex::new(tasks));
    let workers = 200.min(total.max(1));
    let mut handles = Vec::new();
    for _ in 0..workers {
        let tasks = Arc::clone(&tasks);
        let found = Arc::clone(&found);
        let done = Arc::clone(&done);
        let job = Arc::clone(&job);
        handles.push(thread::spawn(move || loop {
            let task = tasks.lock().unwrap().pop();
            let (ip, port) = match task { Some(t) => t, None => break };
            if scan_one(&ip, port, timeout) {
                found.lock().unwrap().entry(ip.clone()).or_default().push(port);
            }
            let d = done.fetch_add(1, Ordering::SeqCst) + 1;
            if d % 16 == 0 || d == total {
                let mut j = job.lock().unwrap();
                j.progress = d * 100 / total;
            }
        }));
    }
    for h in handles { let _ = h.join(); }

    let found = found.lock().unwrap();
    let mut results = Vec::new();
    for ip in &targets {
        if let Some(ps) = found.get(ip) {
            let mut ps = ps.clone();
            ps.sort_unstable();
            results.push(HostResult { ip: ip.clone(), host: String::new(), ports: ps });
        }
    }
    let mut j = job.lock().unwrap();
    j.progress = 100;
    let total_open: usize = results.iter().map(|r| r.ports.len()).sum();
    j.log.push(format!("Готово: хостов с открытыми портами — {}, открытых портов — {}",
                       results.len(), total_open));
    j.results = results;
    j.running = false;
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn status_json(job: &Job) -> String {
    let mut hosts = String::from("[");
    for (i, h) in job.results.iter().enumerate() {
        if i > 0 { hosts.push(','); }
        let ports: Vec<String> = h.ports.iter()
            .map(|p| format!("{{\"port\":{},\"service\":\"{}\"}}", p, service_name(*p)))
            .collect();
        hosts.push_str(&format!("{{\"ip\":\"{}\",\"host\":\"{}\",\"ports\":[{}]}}",
                                h.ip, h.host, ports.join(",")));
    }
    hosts.push(']');
    let logs: Vec<String> = job.log.iter().map(|l| format!("\"{}\"", json_escape(l))).collect();
    format!(
        "{{\"running\":{},\"progress\":{},\"total\":{},\"results\":{},\"log\":[{}],\"error\":\"{}\"}}",
        job.running, job.progress, job.total, hosts, logs.join(","), json_escape(&job.error))
}

fn csv_response(job: &Job) -> Vec<u8> {
    let mut s = String::from("\u{FEFF}IP;Имя хоста;Порт;Сервис\r\n");
    for h in &job.results {
        for p in &h.ports {
            s.push_str(&format!("{};{};{};{}\r\n", h.ip, h.host, p, service_name(*p)));
        }
    }
    s.into_bytes()
}

fn read_request(stream: &mut TcpStream) -> (String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut headers_end = None;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if headers_end.is_none() {
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") { headers_end = Some(pos); }
                }
                if let Some(pos) = headers_end {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let clen: usize = head.lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok()))
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + clen {
                        let line = head.lines().next().unwrap_or("").to_string();
                        let mut parts = line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let path = parts.next().unwrap_or("/").to_string();
                        return (method, path, buf[pos + 4..pos + 4 + clen].to_vec());
                    }
                }
            }
            Err(_) => break,
        }
    }
    (String::new(), String::new(), Vec::new())
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn send(stream: &mut TcpStream, ctype: &str, body: &[u8], extra: &str) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{}\r\n",
        ctype, body.len(), extra);
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn json_get(body: &[u8], key: &str) -> String {
    // минимальный извлекатель "key":"value"
    let s = String::from_utf8_lossy(body);
    let pat = format!("\"{}\":\"", key);
    if let Some(pos) = s.find(&pat) {
        let rest = &s[pos + pat.len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

const HTML: &str = include_str!("index.html");

fn main() {
    touch();
    // спрятать консоль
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
                .args(["url.dll,FileProtocolHandler", &format!("http://localhost:{}", PORT)])
            .spawn();
    });
    thread::spawn(|| loop {
        thread::sleep(Duration::from_secs(3));
        if now_secs().saturating_sub(LAST_BEAT.load(Ordering::SeqCst)) > HEARTBEAT_TIMEOUT.as_secs() {
            std::process::exit(0);
        }
    });

    let job = Arc::new(Mutex::new(Job::default()));
    let listener = TcpListener::bind(("127.0.0.1", PORT)).expect("bind");
    for stream in listener.incoming() {
        let mut stream = match stream { Ok(s) => s, Err(_) => continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let job = Arc::clone(&job);
        thread::spawn(move || {
            let (method, path, body) = read_request(&mut stream);
            let path = path.split('?').next().unwrap_or("/").to_string();
            match (method.as_str(), path.as_str()) {
                ("GET", "/") => {
                    touch();
                    send(&mut stream, "text/html; charset=utf-8", HTML.as_bytes(), "");
                }
                ("GET", "/api/heartbeat") => {
                    touch();
                    send(&mut stream, "application/json", b"{\"ok\":true}", "");
                }
                ("GET", "/api/status") => {
                    let j = job.lock().unwrap();
                    send(&mut stream, "application/json; charset=utf-8", status_json(&j).as_bytes(), "");
                }
                ("GET", "/api/csv") => {
                    let j = job.lock().unwrap();
                    send(&mut stream, "text/csv; charset=utf-8", &csv_response(&j),
                         "Content-Disposition: attachment; filename=\"scan.csv\"\r\n");
                }
                ("POST", "/api/scan") => {
                    let running = job.lock().unwrap().running;
                    if running {
                        send(&mut stream, "application/json; charset=utf-8",
                             "{\"error\":\"Сканирование уже идёт\"}".as_bytes(), "");
                        return;
                    }
                    let target = json_get(&body, "target");
                    let ports_text = json_get(&body, "ports");
                    match parse_ports(&ports_text) {
                        Err(e) => send(&mut stream, "application/json; charset=utf-8",
                                       format!("{{\"error\":\"{}\"}}", json_escape(&e)).as_bytes(), ""),
                        Ok(ports) => {
                            if target.is_empty() {
                                send(&mut stream, "application/json; charset=utf-8",
                                     "{\"error\":\"Укажите цель\"}".as_bytes(), "");
                                return;
                            }
                            let job2 = Arc::clone(&job);
                            thread::spawn(move || run_scan(job2, target, ports));
                            send(&mut stream, "application/json", b"{\"ok\":true}", "");
                        }
                    }
                }
                _ => {
                    let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });
    }
}
