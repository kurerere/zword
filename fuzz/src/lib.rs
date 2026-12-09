//! Entry point shared by every cargo-fuzz target.
//!
//! The targets run the same invariant checks as the in-tree mutation harness
//! (`tests/hostile_inputs.rs`): the corpus builders and checks are compiled
//! straight from `tests/common`, so a defect found here reproduces under
//! plain `cargo test` once its input is added as a regression seed.
//!
//! This file is also compiled by `tests/fuzz_targets.rs`, which runs each
//! target's entry point over its seed corpus on every platform, including
//! the ones where libFuzzer itself is unavailable.

#[path = "../../tests/common/mod.rs"]
pub mod common;

use std::{
    collections::HashMap,
    fs, io,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

use common::{Scratch, checks};
use sha2::{Digest, Sha256};

// Only the HTTP admission checks of the server's security module are
// fuzzed; the rest of it is used by zword-mcp, not here.
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../../src/bin/zword_mcp/security.rs"]
mod production_http_security;

struct State {
    family: checks::Family,
    scratch: Scratch,
}

fn state(name: &'static str) -> Arc<State> {
    static STATES: OnceLock<Mutex<HashMap<&'static str, Arc<State>>>> = OnceLock::new();
    let mut states = STATES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    states
        .entry(name)
        .or_insert_with(|| {
            Arc::new(State {
                family: checks::family_named(name),
                scratch: Scratch::new(&format!("fuzz-{name}")),
            })
        })
        .clone()
}

/// Run one input through a parser family. Panics, which libFuzzer records as
/// a crash, when an invariant is violated. A parser panic propagates as is.
pub fn run(name: &'static str, data: &[u8]) {
    let state = state(name);
    if let Err(violation) = (state.family.check)(&state.scratch, data) {
        panic!("{name}: invariant violated: {violation}");
    }
    // A coverage-guided fuzzer cannot satisfy a checksum by chance. Families
    // with an integrity fix-up are also driven with the checksums repaired.
    if let Some((fixup, _)) = state.family.fixup {
        let mut repaired = data.to_vec();
        fixup(&mut repaired);
        if let Err(violation) = (state.family.check)(&state.scratch, &repaired) {
            panic!("{name}: invariant violated after fix-up: {violation}");
        }
    }
}

/// The names of every fuzz target, which are the parser family names.
pub fn target_names() -> Vec<&'static str> {
    checks::families()
        .into_iter()
        .map(|family| family.name)
        .collect()
}

/// Write the valid seed inputs of one target into `directory`, one file per
/// corpus entry. Returns the number of files written.
pub fn write_seed_corpus(name: &'static str, directory: &Path) -> io::Result<usize> {
    std::fs::create_dir_all(directory)?;
    let seeds = (checks::family_named(name).seeds)();
    for seed in &seeds {
        std::fs::write(directory.join(&seed.name), &seed.bytes)?;
    }
    Ok(seeds.len())
}

pub fn boundary_target_names() -> &'static [&'static str] {
    &["deep_mcp_transport", "deep_cli_paths", "deep_store_fault"]
}

pub fn boundary_seeds(name: &str) -> Vec<Vec<u8>> {
    match name {
        "deep_mcp_transport" => vec![
            vec![7],
            b"\x01{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}".to_vec(),
            vec![2],
            vec![3, b'X'],
            vec![4, b'h'],
            vec![5, b'o'],
            vec![6],
            b"\x00GET /mcp HTTP/1.1\r\nHost: bad.example\r\nConnection: close\r\n\r\n".to_vec(),
            b"\x08{".to_vec(),
        ],
        "deep_cli_paths" => {
            let mut seeds: Vec<Vec<u8>> = (0..20).map(|case| vec![case, b'Z']).collect();
            seeds.extend([
                b"\x0egood.bin".to_vec(),
                b"\x0esub/../good.bin".to_vec(),
                b"\x0e../outside.bin".to_vec(),
                b"\x0estore/secret.bin".to_vec(),
                b"\x0e\\\\?\\C:\\Windows\\win.ini".to_vec(),
                b"\x13\xff\xfesub/good.bin".to_vec(),
            ]);
            seeds
        }
        "deep_store_fault" => (0..8).map(|case| vec![case, b'Z']).collect(),
        _ => panic!("unknown boundary fuzz target {name}"),
    }
}

pub fn write_boundary_seed_corpus(name: &str, directory: &Path) -> io::Result<usize> {
    let seeds = boundary_seeds(name);
    fs::create_dir_all(directory)?;
    for (index, seed) in seeds.iter().enumerate() {
        fs::write(directory.join(format!("seed-{index:02}")), seed)?;
    }
    Ok(seeds.len())
}

pub fn run_boundary(name: &str, data: &[u8]) {
    let result = match name {
        "deep_cli_paths" => fuzz_cli_paths(data),
        "deep_store_fault" => fuzz_store_fault(data),
        "deep_mcp_transport" => {
            #[cfg(unix)]
            {
                fuzz_mcp_transport(data)
            }
            #[cfg(not(unix))]
            {
                Ok(())
            }
        }
        _ => panic!("unknown boundary fuzz target {name}"),
    };
    if let Err(reason) = result {
        panic!("{name}: invariant violated: {reason}");
    }
}

fn fuzz_cli_paths(data: &[u8]) -> Result<(), String> {
    use zword::{onecall, store};

    let scratch = Scratch::new("cli-paths");
    let imports = scratch.path().join("imports");
    let nested = imports.join("sub");
    let store_root = imports.join("store");
    fs::create_dir_all(&nested).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder
        .create(&store_root)
        .map_err(|error| error.to_string())?;
    let inside_bytes = if data.len() > 1 {
        &data[1..data.len().min(2049)]
    } else {
        b"Z"
    };
    let inside = imports.join("good.bin");
    let nested_inside = nested.join("good.bin");
    let outside = scratch.path().join("outside.bin");
    fs::write(&inside, inside_bytes).map_err(|error| error.to_string())?;
    fs::write(&nested_inside, inside_bytes).map_err(|error| error.to_string())?;
    fs::write(&outside, b"outside sentinel").map_err(|error| error.to_string())?;
    fs::write(store_root.join("secret.bin"), b"store sentinel")
        .map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&inside, imports.join("link-in"))
            .map_err(|error| error.to_string())?;
        std::os::unix::fs::symlink(&outside, imports.join("link-out"))
            .map_err(|error| error.to_string())?;
        std::os::unix::fs::symlink("link-loop", imports.join("link-loop"))
            .map_err(|error| error.to_string())?;
    }
    let root = imports.canonicalize().map_err(|error| error.to_string())?;
    let anchor = store::ImportRootAnchor::new(&root).map_err(|error| error.to_string())?;
    let case = data.first().copied().unwrap_or(0) % 20;
    let path_bytes = data.get(1..data.len().min(257)).unwrap_or_default();
    let path_text = String::from_utf8_lossy(path_bytes);
    let requested = match case {
        0 => Path::new("good.bin").to_path_buf(),
        1 => inside.clone(),
        2 => Path::new("sub/good.bin").to_path_buf(),
        3 => Path::new("link-in").to_path_buf(),
        4 => Path::new("link-out").to_path_buf(),
        5 => Path::new("../outside.bin").to_path_buf(),
        6 => outside.clone(),
        7 => Path::new("store/secret.bin").to_path_buf(),
        8 => Path::new("link-loop").to_path_buf(),
        9 => {
            if let Err(error) = fs::rename(&root, scratch.path().join("imports-old")) {
                #[cfg(windows)]
                if error.raw_os_error() == Some(32) {
                    return Ok(());
                }
                return Err(error.to_string());
            }
            fs::create_dir(&root).map_err(|error| error.to_string())?;
            fs::write(root.join("good.bin"), b"replacement root")
                .map_err(|error| error.to_string())?;
            root.join("good.bin")
        }
        10 => root.clone(),
        11 => root.join(format!(
            "missing-{:02x}{:02x}",
            data.get(1).copied().unwrap_or(0),
            data.get(2).copied().unwrap_or(0)
        )),
        12 => Path::new("sub/../good.bin").to_path_buf(),
        13 => Path::new("good.bin/.").to_path_buf(),
        14 => Path::new(path_text.as_ref()).to_path_buf(),
        15 => Path::new("sub").join(path_text.as_ref()),
        16 => Path::new("..").join(path_text.as_ref()),
        17 => Path::new(&format!("sub\\{}\\good.bin", path_text)).to_path_buf(),
        18 => Path::new(&format!("{}good.bin", "x".repeat(path_bytes.len()))).to_path_buf(),
        _ => {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                Path::new(std::ffi::OsStr::from_bytes(path_bytes)).to_path_buf()
            }
            #[cfg(not(unix))]
            {
                Path::new(path_text.as_ref()).to_path_buf()
            }
        }
    };
    let result = anchor.resolve_file_outside_store(&requested, &store_root);
    match result {
        Ok((admitted, file)) => {
            if !matches!(case, 0 | 1 | 2 | 3 | 12 | 13 | 14..=19) {
                return Err(format!("case {case} admitted an out-of-policy path"));
            }
            let imported = onecall::import_admitted_file(&store_root, &admitted, file, 4096)
                .map_err(|error| error.to_string())?;
            let expected = store::hash_file(&inside).map_err(|error| error.to_string())?;
            if imported.binary_id != expected {
                return Err("admitted handle imported bytes outside the allowed file".into());
            }
            let snapshot = store::open_snapshot(&store_root, &imported.binary_id)
                .map_err(|error| error.to_string())?;
            if fs::read(snapshot).map_err(|error| error.to_string())? != inside_bytes {
                return Err("saved import differs from the admitted original bytes".into());
            }
        }
        Err(error) if matches!(case, 0 | 1 | 2) => {
            return Err(format!("ordinary in-root file was rejected: {error}"));
        }
        Err(_) => {}
    }
    Ok(())
}

fn fuzz_store_fault(data: &[u8]) -> Result<(), String> {
    use zword::store;

    fn write_staged(path: &Path, bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;

        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .and_then(|mut file| file.write_all(bytes))
            .map_err(|error| error.to_string())
    }

    let scratch = Scratch::new("store-fault");
    let root = scratch.path().join("store");
    let payload = if data.len() > 1 {
        &data[1..data.len().min(4097)]
    } else {
        b"Z"
    };
    let digest = format!("{:x}", Sha256::digest(payload));
    let case = data.first().copied().unwrap_or(0) % 8;
    let staging = store::Materialization::new(&root).map_err(|error| error.to_string())?;
    let staged = staging.directory().join(&digest);
    let mut contents = payload.to_vec();
    if case == 2 {
        contents[0] ^= 0x80;
    } else if case == 1 {
        contents.pop();
    }
    if case == 3 {
        #[cfg(unix)]
        {
            let outside = scratch.path().join("outside.bin");
            fs::write(&outside, payload).map_err(|error| error.to_string())?;
            std::os::unix::fs::symlink(&outside, &staged).map_err(|error| error.to_string())?;
        }
        #[cfg(not(unix))]
        {
            let mut damaged = payload.to_vec();
            damaged[0] ^= 1;
            write_staged(&staged, &damaged)?;
        }
    } else {
        write_staged(&staged, &contents)?;
    }
    if case == 4 {
        let abandoned = std::mem::ManuallyDrop::new(staging);
        let result = (|| {
            let fresh = store::Materialization::new(&root).map_err(|error| error.to_string())?;
            write_staged(&fresh.directory().join(&digest), payload)?;
            let saved = store::adopt_materialized(fresh, &digest, payload.len() as u64)
                .map_err(|error| error.to_string())?;
            if fs::read(saved.path).map_err(|error| error.to_string())? != payload {
                return Err("restart published bytes different from the staged input".into());
            }
            Ok(())
        })();
        drop(std::mem::ManuallyDrop::into_inner(abandoned));
        return result;
    }
    if case == 7 {
        let moved = scratch.path().join("moved-stage");
        fs::rename(staging.directory(), &moved).map_err(|error| error.to_string())?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&moved, staging.directory())
            .map_err(|error| error.to_string())?;
        if store::adopt_materialized(staging, &digest, payload.len() as u64).is_ok() {
            return Err("redirected staging directory was published".into());
        }
        return Ok(());
    }
    let result = store::adopt_materialized(staging, &digest, payload.len() as u64);
    if matches!(case, 1 | 2 | 3) {
        if result.is_ok() || store::open_snapshot(&root, &digest).is_ok() {
            return Err("damaged staging bytes were published".into());
        }
        return Ok(());
    }
    let saved = result.map_err(|error| error.to_string())?;
    if saved.binary_id != digest
        || fs::read(&saved.path).map_err(|error| error.to_string())? != payload
    {
        return Err("published input differs from its digest".into());
    }
    if case == 5 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&saved.path, fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
        }
        #[cfg(windows)]
        {
            let mut permissions = fs::metadata(&saved.path)
                .map_err(|error| error.to_string())?
                .permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&saved.path, permissions).map_err(|error| error.to_string())?;
        }
        let mut damaged = payload.to_vec();
        damaged[0] ^= 0x20;
        fs::write(&saved.path, damaged).map_err(|error| error.to_string())?;
        if store::open_snapshot(&root, &digest).is_ok() {
            return Err("mutated published input was accepted as original bytes".into());
        }
    } else if case == 6 {
        let second = store::Materialization::new(&root).map_err(|error| error.to_string())?;
        write_staged(&second.directory().join(&digest), payload)?;
        let repeated = store::adopt_materialized(second, &digest, payload.len() as u64)
            .map_err(|error| error.to_string())?;
        if repeated.binary_id != digest {
            return Err("repeat publication changed the child digest".into());
        }
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Clone)]
struct FuzzMcpHandler;

#[cfg(unix)]
impl rmcp::ServerHandler for FuzzMcpHandler {}

#[cfg(unix)]
fn fuzz_mcp_transport(data: &[u8]) -> Result<(), String> {
    use axum::middleware;
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    };
    use std::{sync::Arc, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const INITIALIZE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fuzz","version":"1"}}}"#;
    let data = &data[..data.len().min(20_480)];
    let case = data.first().copied().unwrap_or(7) % 9;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let bound = listener.local_addr().map_err(|error| error.to_string())?;
        let config = StreamableHttpServerConfig::default()
            .with_allowed_hosts([bound.ip().to_string(), "localhost".to_owned()])
            .enforce_origin_validation()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_max_request_body_bytes(production_http_security::MAX_HTTP_BODY_BYTES);
        let cancellation = config.cancellation_token.clone();
        let service = StreamableHttpService::new(
            || Ok(FuzzMcpHandler),
            Arc::new(LocalSessionManager::default()),
            config,
        );
        let guard = production_http_security::HttpGuard::new(TOKEN.to_owned(), bound);
        let router = axum::Router::new().nest_service("/mcp", service).layer(
            middleware::from_fn_with_state(Arc::new(guard), production_http_security::guard),
        );
        let limited = production_http_security::LimitedListener::with_limits(
            listener,
            2,
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        let server = tokio::spawn(async move {
            axum::serve(limited, router).await
        });
        let mut request = if case == 0 {
            let mut raw = data.get(1..).unwrap_or_default().to_vec();
            if !raw.windows(4).any(|part| part == b"\r\n\r\n") {
                raw.extend_from_slice(b"\r\n\r\n");
            }
            raw
        } else {
            let body: &[u8] = match case {
                1 => data.get(1..).unwrap_or_default(),
                // Case 2 declares one byte over the cap and sends one byte:
                // the guard refuses it on the declared length before it
                // reads a body, so the harness need not allocate the cap.
                2 => b"X",
                8 => b"{",
                _ => INITIALIZE,
            };
            let declared = if case == 2 {
                production_http_security::MAX_HTTP_BODY_BYTES + 1
            } else {
                body.len()
            };
            let host = if case == 4 {
                format!("attacker.example:{}", bound.port())
            } else {
                bound.to_string()
            };
            let bearer = if case == 3 { "wrong" } else { TOKEN };
            let mut header = format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n",
                declared
            );
            if case == 5 {
                header.push_str("Origin: https://attacker.example\r\n");
            }
            if case == 6 {
                header.push_str(&format!("Authorization: Bearer {TOKEN}\r\n"));
            }
            header.push_str("\r\n");
            let mut request = header.into_bytes();
            request.extend_from_slice(body);
            request
        };
        if request.len() > 25_000 {
            request.truncate(25_000);
        }
        let exchange = async {
            let mut stream = tokio::net::TcpStream::connect(bound)
                .await
                .map_err(|error| error.to_string())?;
            stream
                .write_all(&request)
                .await
                .map_err(|error| error.to_string())?;
            // Only the raw case half-closes: its bytes may not end a request,
            // and the end of the stream tells the server so. The others are
            // complete requests with `Connection: close`, read as real
            // clients do. hyper closes a half-closed connection without
            // answering when it sees the end of the stream before the answer
            // is ready, which on macOS dropped 401 and 403 replies.
            if case == 0 {
                stream.shutdown().await.map_err(|error| error.to_string())?;
            }
            let mut reply = Vec::new();
            stream
                .take(128 * 1024 + 1)
                .read_to_end(&mut reply)
                .await
                .map_err(|error| error.to_string())?;
            if reply.len() > 128 * 1024 {
                return Err("HTTP response exceeded 128 KiB".to_owned());
            }
            let status = std::str::from_utf8(&reply)
                .ok()
                .and_then(|reply| reply.lines().next())
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok());
            if matches!(case, 1..=8) && status.is_none() {
                return Err("HTTP transport returned no status".to_owned());
            }
            let expected = match case {
                2 => Some(413),
                3 | 6 => Some(401),
                4 | 5 => Some(403),
                7 => Some(200),
                _ => None,
            };
            if expected.is_some() && expected != status {
                return Err(format!("HTTP status {status:?}, expected {expected:?}"));
            }
            Ok(())
        };
        let outcome = tokio::time::timeout(Duration::from_secs(3), exchange)
            .await
            .map_err(|_| "HTTP exchange exceeded 3 seconds".to_owned())?;
        cancellation.cancel();
        server.abort();
        outcome
    })
}
