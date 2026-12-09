//! Containment by analysis worker processes (`zword::isolation`), through
//! the `zword-mcp` binary over Streamable HTTP with two client sessions.
//!
//! A debug-build test hook in the worker overflows its stack, allocates
//! past the memory limit, sleeps past the deadline or writes a malformed
//! reply. Each must fail only its own call, with the documented reason,
//! while a call of the other client on the other worker completes; the
//! pool must then serve both clients again from a new worker.

#![cfg(debug_assertions)]

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

#[path = "common/native_fixtures.rs"]
mod fixtures;
#[path = "common/onecall_fixtures.rs"]
mod onecall_fixtures;

const HOOK: &str = "zword_worker_test_hook";
/// The HTTP transport's bearer token (ZWORD_MCP_HTTP_TOKEN) for the test
/// servers.
const TOKEN: &str = "worker-isolation-test-token-0123456789abcdef";

fn http_post(
    address: SocketAddr,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Vec<(String, String)>, String) {
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(180)))
        .unwrap();
    let mut request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nConnection: close\r\n\
         Authorization: Bearer {TOKEN}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("an HTTP response head");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .expect("an HTTP status line");
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    if headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked"))
    {
        let mut decoded = Vec::new();
        let mut at = 0;
        loop {
            let end = at + body[at..].windows(2).position(|w| w == b"\r\n").unwrap();
            let size_text = String::from_utf8_lossy(&body[at..end]).into_owned();
            let size =
                usize::from_str_radix(size_text.split(';').next().unwrap().trim(), 16).unwrap();
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(&body[end + 2..end + 2 + size]);
            at = end + 2 + size + 2;
        }
        body = decoded;
    }
    (status, headers, String::from_utf8(body).unwrap())
}

/// One MCP session; calls may come from several threads.
struct Client {
    address: SocketAddr,
    session: Option<String>,
    next: AtomicU64,
}

impl Client {
    fn start(address: SocketAddr) -> Self {
        let initialize = json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "isolation-test", "version": "1"},
            },
        });
        let (status, headers, body) = http_post(
            address,
            &[("MCP-Protocol-Version", "2025-03-26")],
            &initialize.to_string(),
        );
        assert_eq!(status, 200, "{body}");
        // The server does not keep legacy sessions; each client is its own
        // sequence of requests.
        let session = headers
            .iter()
            .find(|(name, _)| name == "mcp-session-id")
            .map(|(_, value)| value.clone());
        let client = Self {
            address,
            session,
            next: AtomicU64::new(1),
        };
        let (status, _, _) =
            client.post(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        assert!((200..300).contains(&status));
        client
    }

    fn post(&self, message: &Value) -> (u16, Vec<(String, String)>, String) {
        let mut headers = vec![("MCP-Protocol-Version", "2025-03-26")];
        if let Some(session) = &self.session {
            headers.push(("Mcp-Session-Id", session.as_str()));
        }
        http_post(self.address, &headers, &message.to_string())
    }

    /// The tool result: `isError` and the JSON document of its text block.
    fn call(&self, tool: &str, arguments: Value) -> (bool, Value) {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (status, _, body) = self.post(&json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }));
        assert_eq!(status, 200, "{tool}: {body}");
        let text = body
            .lines()
            .find_map(|line| line.strip_prefix("data:"))
            .map_or(body.as_str(), str::trim);
        let message: Value = serde_json::from_str(text).unwrap();
        assert!(message.get("error").is_none(), "{message}");
        let result = &message["result"];
        let document = result["content"][0]["text"]
            .as_str()
            .map(|text| serde_json::from_str(text).unwrap())
            .unwrap_or(Value::Null);
        (result["isError"] == true, document)
    }
}

struct Server {
    child: Child,
    address: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn server(store: &std::path::Path, import_root: &std::path::Path, extra: &[&str]) -> Server {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
        .args(["--listen", "127.0.0.1:0", "--jobs", "2", "--store"])
        .arg(store)
        .arg("--import-root")
        .arg(import_root)
        .args(extra)
        .env("ZWORD_MCP_HTTP_TOKEN", TOKEN)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting zword-mcp");
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let address = loop {
        let mut line = String::new();
        assert!(stderr.read_line(&mut line).unwrap() > 0, "no listen line");
        if let Some(rest) = line.trim().strip_prefix("Listening at http://") {
            break rest.trim_end_matches("/mcp").parse().unwrap();
        }
    };
    std::thread::spawn(move || {
        let mut line = String::new();
        while stderr.read_line(&mut line).is_ok_and(|read| read > 0) {
            if std::env::var_os("ZWORD_TEST_SHOW_STDERR").is_some() {
                eprint!("{line}");
            }
            line.clear();
        }
    });
    Server { child, address }
}

fn fixture() -> (fixtures::Scratch, std::path::PathBuf, std::path::PathBuf) {
    let scratch = fixtures::Scratch::new("worker-isolation");
    let import_root = scratch.0.join("inputs");
    std::fs::create_dir_all(&import_root).unwrap();
    std::fs::write(
        import_root.join("fixture.elf"),
        onecall_fixtures::elf(fixtures::elf64()),
    )
    .unwrap();
    let store = scratch.0.join("store");
    (scratch, store, import_root)
}

/// A real analysis call must succeed.
fn analyze(client: &Client) {
    let (failed, document) = client.call("list_functions", json!({"path": "fixture.elf"}));
    assert!(!failed, "{document}");
    assert_ne!(document["status"], "failed", "{document}");
}

/// The pid of the worker that answers a test-hook call.
fn hook_pid(client: &Client, arguments: Value) -> u64 {
    let (failed, document) = client.call(HOOK, arguments);
    assert!(!failed, "{document}");
    assert_eq!(document["status"], "complete", "{document}");
    document["pid"].as_u64().unwrap()
}

fn contained(action: &str, reason: &str) {
    let (_scratch, store, import_root) = fixture();
    let server = server(
        &store,
        &import_root,
        &[
            "--workers",
            "2",
            "--worker-test-hooks",
            "--worker-memory-mb",
            "256",
            "--worker-stack-mb",
            "8",
            // The test tool has the read deadline.
            "--worker-deadline-secs",
            "read=5",
        ],
    );
    let (first, second) = (Client::start(server.address), Client::start(server.address));
    // Both workers are up and serve real calls.
    analyze(&first);
    analyze(&second);

    let started = Instant::now();
    let (failure, survivor) = std::thread::scope(|scope| {
        let doomed = scope.spawn(|| {
            first.call(
                HOOK,
                json!({
                    "action": action,
                    "ms": if action == "sleep" { 600_000 } else { 0 },
                    "delay_ms": 1000,
                }),
            )
        });
        // In flight on the other worker while the first one dies.
        std::thread::sleep(Duration::from_millis(200));
        let survivor = hook_pid(&second, json!({"action": "sleep", "ms": 2000}));
        (doomed.join().unwrap(), survivor)
    });
    let elapsed = started.elapsed();
    let (is_error, document) = failure;
    assert!(is_error, "{document}");
    assert_eq!(document["status"], "failed", "{document}");
    assert_eq!(document["error"], "worker_exited", "{document}");
    assert_eq!(document["reason"], reason, "{document}");
    assert_eq!(document["tool"], HOOK, "{document}");
    let dead = document["worker"]["pid"].as_u64().expect("the worker pid");
    assert_ne!(dead, survivor, "the second client ran on the dying worker");
    assert!(
        elapsed < Duration::from_secs(60),
        "{action} took {elapsed:?}"
    );

    // Recovery: both clients are served again, by a replaced worker too.
    analyze(&first);
    analyze(&second);
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut pids = std::collections::HashSet::new();
    while pids.len() < 2 && Instant::now() < deadline {
        // Two concurrent calls occupy both workers.
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| hook_pid(&first, json!({"action": "sleep", "ms": 300})));
            let b = scope.spawn(|| hook_pid(&second, json!({"action": "sleep", "ms": 300})));
            (a.join().unwrap(), b.join().unwrap())
        });
        pids.extend([a, b]);
    }
    assert_eq!(pids.len(), 2, "the pool did not return to two workers");
    assert!(!pids.contains(&dead), "the dead worker still answers");
}

#[test]
fn a_stack_overflow_fails_only_its_call() {
    contained("stack_overflow", "stack_overflow");
}

#[test]
// The worker aborts on the failed allocation. A Linux kernel with a pipe
// core_pattern (WSL, systemd-coredump, apport) writes that core despite
// RLIMIT_CORE=0, past the call's deadline, unless the worker cleared its
// dumpable flag with prctl, a Linux-only call the generic Unix paths do not
// make. The BSDs honour RLIMIT_CORE=0, so only this Linux build skips it.
#[cfg_attr(
    all(zword_generic_unix, target_os = "linux"),
    ignore = "a Linux pipe core_pattern ignores RLIMIT_CORE=0; the generic Unix path has no PR_SET_DUMPABLE"
)]
fn an_allocation_past_the_memory_limit_fails_only_its_call() {
    contained("out_of_memory", "out_of_memory");
}

#[test]
fn a_call_past_its_deadline_is_stopped() {
    contained("sleep", "deadline");
}

#[test]
fn a_malformed_reply_fails_the_worker() {
    contained("malformed_reply", "malformed_reply");
}

#[test]
fn an_oversized_reply_fails_the_worker() {
    contained("oversized_reply", "malformed_reply");
}

/// One input that keeps killing workers is refused without analysis.
#[test]
fn repeated_deaths_on_one_input_are_answered_at_once() {
    let (_scratch, store, import_root) = fixture();
    let server = server(
        &store,
        &import_root,
        &["--workers", "2", "--worker-test-hooks"],
    );
    let client = Client::start(server.address);
    let input = "ab".repeat(32);
    let crash = json!({"action": "stack_overflow", "binary_id": input});
    for _ in 0..2 {
        let (failed, document) = client.call(HOOK, crash.clone());
        assert!(failed);
        assert_eq!(document["reason"], "stack_overflow", "{document}");
        assert_eq!(document["input"]["sha256"], input, "{document}");
        assert!(document.get("quarantined").is_none(), "{document}");
    }
    let started = Instant::now();
    let (failed, document) = client.call(HOOK, crash.clone());
    assert!(failed);
    assert_eq!(document["quarantined"], true, "{document}");
    assert_eq!(document["reason"], "stack_overflow", "{document}");
    assert_eq!(document["deaths"], 2, "{document}");
    assert!(started.elapsed() < Duration::from_secs(2));
    // Other inputs, and the same tool with other arguments, still run.
    let other = json!({"action": "echo", "binary_id": "cd".repeat(32)});
    let (failed, document) = client.call(HOOK, other);
    assert!(!failed, "{document}");
    analyze(&client);
}

/// One worker starts with the server; concurrent calls start more, and a
/// worker beyond the first that stays idle exits and is started again
/// when calls need it.
#[test]
fn workers_start_on_demand_and_exit_when_idle() {
    let (_scratch, store, import_root) = fixture();
    let server = server(
        &store,
        &import_root,
        &[
            "--workers",
            "3",
            "--worker-test-hooks",
            "--worker-idle-secs",
            "1",
        ],
    );
    let clients: Vec<Client> = (0..3).map(|_| Client::start(server.address)).collect();
    // Sequential calls share the warm worker.
    let warm = hook_pid(&clients[0], json!({"action": "echo"}));
    assert_eq!(hook_pid(&clients[1], json!({"action": "echo"})), warm);
    let concurrent = |ms: u64| -> std::collections::HashSet<u64> {
        std::thread::scope(|scope| {
            let calls: Vec<_> = clients
                .iter()
                .map(|client| {
                    scope.spawn(move || hook_pid(client, json!({"action": "sleep", "ms": ms})))
                })
                .collect();
            calls.into_iter().map(|call| call.join().unwrap()).collect()
        })
    };
    // Three calls at once run on three workers.
    let first = concurrent(5000);
    assert_eq!(first.len(), 3, "{first:?}");
    assert!(first.contains(&warm), "{first:?}");
    // Idle: the two extra workers exit, the warm one stays.
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(hook_pid(&clients[2], json!({"action": "echo"})), warm);
    analyze(&clients[0]);
    let second = concurrent(5000);
    assert_eq!(second.len(), 3, "{second:?}");
    assert!(second.contains(&warm), "{second:?}");
    assert_eq!(
        second.intersection(&first).count(),
        1,
        "idle workers were not replaced: {first:?} {second:?}"
    );
}

/// `--in-process` serves the same calls without workers.
#[test]
fn in_process_mode_serves_without_workers() {
    let (_scratch, store, import_root) = fixture();
    let server = server(
        &store,
        &import_root,
        &["--in-process", "--worker-test-hooks"],
    );
    let client = Client::start(server.address);
    analyze(&client);
    // The test tool exists only behind the pool.
    let id = client.next.fetch_add(1, Ordering::SeqCst);
    let (_, _, body) = client.post(&json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": HOOK, "arguments": {}},
    }));
    assert!(body.contains("error") || body.contains("isError"), "{body}");
}
