//! Saved annotations through the `zword` CLI and the `zword-mcp` server:
//! set, show at read time, list, export and import, and concurrent writers
//! in separate processes on one store.
//!
//! Addresses are the literals documented in `common/onecall_fixtures.rs`:
//! `main` at 0x400100 calls `helper` at 0x400110 from 0x400107 and
//! addresses the string at 0x600200.

use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[path = "common/native_fixtures.rs"]
mod fixtures;
#[path = "common/onecall_fixtures.rs"]
mod onecall_fixtures;

fn zword(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{args:?} printed invalid JSON ({error}): {stdout}"))
}

fn fixture(directory: &Path) -> std::path::PathBuf {
    std::fs::create_dir_all(directory).unwrap();
    let path = directory.join("fixture.elf");
    std::fs::write(&path, onecall_fixtures::elf(fixtures::elf64())).unwrap();
    path
}

#[test]
fn annotations_are_saved_shown_listed_exported_and_imported() {
    let scratch = fixtures::Scratch::new("annotations-cli");
    let store = scratch.0.join("store");
    let path = fixture(&scratch.0.join("inputs"));
    let path = path.to_str().unwrap();

    let before = zword(&store, &["decompile", path, "main"]);
    let id = before["binary_id"].as_str().unwrap().to_owned();
    let before = zword(&store, &["decompile", &id, "main"]);
    assert!(before.get("annotations").is_none(), "{before}");
    let callees_before = zword(&store, &["callees", &id, "main"]);

    let edits = json!([
        {"kind": "function_name", "address": "0x400110", "value": "do_work"},
        {"kind": "function_comment", "address": "0x400100", "value": "entry of the program"},
        {"kind": "address_comment", "address": "0x400107", "value": "calls the worker"},
        {"kind": "global_name", "address": "0x600200", "value": "g_greeting"},
        {"kind": "note", "key": "conclusions", "value": "a greeting printer"},
        {"kind": "tag", "key": "reviewed"},
    ]);
    let applied = zword(
        &store,
        &[
            "annotate",
            &id,
            "--edits",
            &edits.to_string(),
            "--author",
            "tester",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    assert_eq!(applied["revision"], 1);
    assert_eq!(applied["outcomes"]["created"], 6);

    // A bad batch applies nothing and names the bad edit.
    let bad = json!([
        {"kind": "function_name", "address": "0x400100", "value": "fine_name"},
        {"kind": "function_name", "address": "0x400130", "value": "sub_400130"},
    ]);
    let rejected = zword(&store, &["annotate", &id, "--edits", &bad.to_string()]);
    assert_eq!(rejected["status"], "rejected", "{rejected}");
    assert_eq!(rejected["errors"][0]["index"], 1);
    assert_eq!(rejected["revision"], 1);

    // Variable names are checked against the pseudocode.
    let variable = zword(
        &store,
        &[
            "annotate",
            &id,
            "--kind",
            "variable_name",
            "--address",
            "0x400100",
            "--variable",
            "no_such_variable",
            "--value",
            "count",
        ],
    );
    assert_eq!(variable["status"], "rejected", "{variable}");
    assert!(
        variable["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("not a parameter or local"),
        "{variable}"
    );

    let after = zword(&store, &["decompile", &id, "main"]);
    let text = after["pseudocode"].as_str().unwrap();
    assert!(text.contains("do_work"), "{text}");
    assert!(text.contains("// calls the worker"), "{text}");
    assert_eq!(after["annotations"]["applied"], true, "{after}");
    assert_eq!(after["annotations"]["revision"], 1);
    assert_eq!(
        after["annotations"]["function"]["comment"],
        "entry of the program"
    );
    // The stored text is unchanged and available on request.
    let plain = zword(&store, &["decompile", &id, "main", "--no-annotations"]);
    assert_eq!(plain, before);
    let callees_plain = zword(&store, &["callees", &id, "main", "--no-annotations"]);
    assert_eq!(callees_plain, callees_before);

    // Rows name the annotated function beside its observed name.
    let callees = zword(&store, &["callees", &id, "main"]);
    let rows = callees["callees"].as_array().unwrap();
    let worker = rows
        .iter()
        .find(|row| row["address"] == "0x400110")
        .unwrap_or_else(|| panic!("{callees}"));
    assert_eq!(worker["annotation"]["name"], "do_work", "{worker}");
    assert_eq!(worker["name"], "helper", "{worker}");

    // find-function finds the annotated name; decompile accepts it.
    let found = zword(&store, &["find-function", &id, "do_work"]);
    assert_eq!(
        found["annotated_matches"]["rows"][0]["address"], "0x400110",
        "{found}"
    );
    // The index names nothing, and the brief answer says where the hit is
    // instead of reading as "nothing found".
    assert_eq!(found["total"], 0, "{found}");
    assert!(
        found["note"]
            .as_str()
            .is_some_and(|note| note.contains("annotated_matches")),
        "{found}"
    );
    assert_eq!(found["annotated_matches"]["total"], 1, "{found}");
    let by_name = zword(&store, &["decompile", &id, "do_work"]);
    assert_eq!(by_name["address"], "0x400110", "{by_name}");
    assert_eq!(by_name["annotation_match"]["name"], "do_work", "{by_name}");

    // Listing, filters and history.
    let listed = zword(&store, &["annotations", &id]);
    assert_eq!(listed["total"], 6, "{listed}");
    assert_eq!(listed["entries"][0]["by"], "user");
    assert_eq!(listed["entries"][0]["author"], "tester");
    let names = zword(&store, &["annotations", &id, "--kind", "function_name"]);
    assert_eq!(names["total"], 1);
    let renamed = zword(
        &store,
        &[
            "annotate",
            &id,
            "--kind",
            "function_name",
            "--address",
            "0x400110",
            "--value",
            "worker",
            "--by",
            "agent",
        ],
    );
    assert_eq!(
        renamed["edits"][0]["previous"]["value"], "do_work",
        "{renamed}"
    );
    let history = zword(
        &store,
        &[
            "annotations",
            &id,
            "--history",
            "--kind",
            "function_name",
            "--address",
            "0x400110",
        ],
    );
    assert_eq!(history["status"], "complete", "{history}");
    let values: Vec<&Value> = history["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| &row["value"])
        .collect();
    assert_eq!(values, [&json!("worker"), &json!("do_work")]);

    // Export, then import into another store that holds the same binary.
    let document = scratch.0.join("annotations.json");
    let exported = zword(
        &store,
        &[
            "annotations-export",
            &id,
            "--out",
            document.to_str().unwrap(),
        ],
    );
    assert_eq!(exported["entry_count"], 6, "{exported}");
    let other = scratch.0.join("other");
    zword(&other, &["import", path]);
    let imported = zword(
        &other,
        &["annotations-import", &id, document.to_str().unwrap()],
    );
    assert_eq!(imported["status"], "applied", "{imported}");
    let copy = zword(&other, &["annotations-export", &id]);
    let original = zword(&store, &["annotations-export", &id]);
    assert_eq!(statements(&copy), statements(&original));
    // A replace with a smaller document removes the rest.
    let mut smaller: Value = serde_json::from_slice(&std::fs::read(&document).unwrap()).unwrap();
    smaller["entries"].as_array_mut().unwrap().truncate(2);
    std::fs::write(&document, smaller.to_string()).unwrap();
    let replaced = zword(
        &other,
        &[
            "annotations-import",
            &id,
            document.to_str().unwrap(),
            "--replace",
        ],
    );
    assert_eq!(replaced["outcomes"]["removed"], 4, "{replaced}");
    assert_eq!(zword(&other, &["annotations", &id])["total"], 2);
}

/// A newline-delimited JSON-RPC session with a `zword-mcp` child.
struct Server {
    child: std::process::Child,
    reader: BufReader<std::process::ChildStdout>,
    next: u64,
}

impl Server {
    fn start(store: &Path, import_root: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
            .args(
                std::env::var("ZWORD_TEST_MCP_ARGS")
                    .unwrap_or_default()
                    .split_whitespace(),
            )
            .arg("--store")
            .arg(store)
            .arg("--import-root")
            .arg(import_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting zword-mcp");
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut server = Self {
            child,
            reader,
            next: 0,
        };
        server.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "annotations-test", "version": "1"},
            }),
        );
        server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        server
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut line = String::new();
            assert!(
                self.reader.read_line(&mut line).unwrap() > 0,
                "server closed stdout"
            );
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if message["id"] == id {
                assert!(message.get("error").is_none(), "{message}");
                return message["result"].clone();
            }
        }
    }

    /// The JSON answer of a tool call.
    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let result = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
        assert_eq!(result["isError"], false, "{tool}: {result}");
        let text = result["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn concurrent_servers_share_one_annotation_set() {
    let scratch = fixtures::Scratch::new("annotations-mcp");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    fixture(&inputs);
    let mut first = Server::start(&store, &inputs);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(&store).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "MCP store root is not owner-only");
    }
    let before = first.call("decompile", json!({"path": "fixture.elf", "name": "main"}));
    let id = before["binary_id"].as_str().unwrap().to_owned();
    let before = first.call("decompile", json!({"binary_id": id, "name": "main"}));

    // Two server processes write at once; no batch is lost.
    let writers: Vec<_> = (0..2)
        .map(|writer| {
            let (store, inputs, id) = (store.clone(), inputs.clone(), id.clone());
            std::thread::spawn(move || {
                let mut server = Server::start(&store, &inputs);
                for step in 0..15 {
                    let answer = server.call(
                        "annotate",
                        json!({
                            "binary_id": id,
                            "edits": [{"kind": "note", "key": format!("w{writer}-{step}"), "value": "x"}],
                        }),
                    );
                    assert_eq!(answer["status"], "applied", "{answer}");
                }
            })
        })
        .collect();
    let applied = first.call(
        "annotate",
        json!({
            "binary_id": id,
            "edits": [{"kind": "function_name", "address": "0x400110", "value": "do_work"}],
            "author": "first",
        }),
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    for writer in writers {
        writer.join().unwrap();
    }
    let listed = first.call("annotations", json!({"binary_id": id, "kind": "note"}));
    assert_eq!(listed["total"], 30, "{listed}");
    assert_eq!(listed["revision"], 31);
    assert_eq!(listed["entries"][0]["by"], "agent");

    // The server that answered before shows the new name now (its cached
    // answer is keyed by the annotation revision), and not on request.
    let after = first.call("decompile", json!({"binary_id": id, "name": "main"}));
    assert!(
        after["pseudocode"].as_str().unwrap().contains("do_work"),
        "{after}"
    );
    let plain = first.call(
        "decompile",
        json!({"binary_id": id, "name": "main", "annotations": false}),
    );
    assert_eq!(plain["pseudocode"], before["pseudocode"]);
    assert!(plain.get("annotations").is_none());
    let found = first.call("find_function", json!({"binary_id": id, "name": "do_work"}));
    assert_eq!(found["annotated_matches"]["total"], 1, "{found}");
    let listed = first.call("list_functions", json!({"binary_id": id}));
    assert!(
        listed["functions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["annotation"]["name"] == "do_work"),
        "{listed}"
    );

    // Export from one server, import into a new store through another.
    let document = first.call("export_annotations", json!({"binary_id": id}));
    assert_eq!(document["entry_count"], 31, "{document}");
    let other = scratch.0.join("other");
    let mut second = Server::start(&other, &inputs);
    second.call("decompile", json!({"path": "fixture.elf", "name": "main"}));
    let imported = second.call(
        "import_annotations",
        json!({"binary_id": id, "document": document}),
    );
    assert_eq!(imported["status"], "applied", "{imported}");
    let again = second.call("export_annotations", json!({"binary_id": id}));
    assert_eq!(statements(&again), statements(&document));
}

/// The entries of an exported document without `revision`, which counts
/// the revisions of the store that exported it.
fn statements(document: &Value) -> Vec<Value> {
    document["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let mut entry = entry.clone();
            entry.as_object_mut().unwrap().remove("revision");
            entry
        })
        .collect()
}
