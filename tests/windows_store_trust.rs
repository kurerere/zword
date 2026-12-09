//! The Windows access-control check of the store, end to end through the
//! executables.
//!
//! Default mode: a store below a parent that a broad group can change (the
//! stock shape of a second drive) is created owner-only and used, with one
//! note; a store folder swapped for another is refused; a store whose own
//! access list lets another account write is refused.
//!
//! Strict mode (`--strict-path-trust`, `ZWORD_STRICT_PATH_TRUST=1`), which
//! was the only mode before: an orphaned account SID on a parent folder is
//! ignored with a note, a principal a token could hold is refused with the
//! folder, the SID and the commands, and the operator override admits
//! exactly the SID named.
#![cfg(windows)]

#[allow(dead_code)]
#[path = "common/native_fixtures.rs"]
mod native_fixtures;

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// A made-up account SID of another installation: no account has it.
const ORPHAN: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
/// A made-up capability SID: no account has it either, but a process could.
const CAPABILITY: &str = "S-1-15-3-1024-11-22-33-44-55-66-77-88";

const GRANT: &str = "$folder = New-Object System.IO.DirectoryInfo($env:ZWORD_TEST_FOLDER); $acl = $folder.GetAccessControl('Access'); $sid = New-Object System.Security.Principal.SecurityIdentifier($env:ZWORD_TEST_SID); $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'); $acl.AddAccessRule($rule); $folder.SetAccessControl($acl)";

fn icacls(path: &Path, arguments: &[&str]) {
    let output = Command::new("icacls")
        .arg(path)
        .args(arguments)
        .output()
        .expect("running icacls");
    assert!(
        output.status.success(),
        "icacls {arguments:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn user_sid() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("running whoami");
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim()
        .rsplit(',')
        .next()
        .expect("whoami output")
        .trim_matches('"')
        .to_owned()
}

/// A new folder for the user, SYSTEM and Administrators only, whose parents
/// pass the check whatever other software granted on the profile:
/// `%LOCALAPPDATA%` when that passes, the drive root otherwise. Removed on
/// drop.
struct OwnerOnly(PathBuf);

impl OwnerOnly {
    fn new(name: &str) -> Self {
        let leaf = format!(
            "zword-trust-e2e-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let bases = [
            PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA")),
            PathBuf::from(format!("{drive}\\")),
        ];
        let sample = native_fixtures::elf64();
        let mut refusals = String::new();
        for base in bases {
            let root = base.join(&leaf);
            if fs::create_dir(&root).is_err() {
                continue;
            }
            let made = Self(root);
            icacls(
                &made.0,
                &[
                    "/inheritance:r",
                    "/grant:r",
                    &format!("*{}:(OI)(CI)F", user_sid()),
                    "*S-1-5-18:(OI)(CI)F",
                    "*S-1-5-32-544:(OI)(CI)F",
                ],
            );
            fs::write(made.0.join("sample.elf"), &sample).unwrap();
            let probe = made.zword(&made.0.join("probe-store"), &[]);
            if probe.status.success() {
                return made;
            }
            refusals.push_str(&String::from_utf8_lossy(&probe.stdout));
        }
        panic!("no folder on this computer passes the check: {refusals}");
    }

    /// A child folder that inherits, with one more entry: full control,
    /// inherited by everything below. Written through .NET: icacls refuses
    /// a SID that maps to no account.
    fn profile(&self, name: &str, sid: &str) -> PathBuf {
        let folder = self.0.join(name);
        fs::create_dir(&folder).unwrap();
        let output = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", GRANT])
            .env("ZWORD_TEST_FOLDER", &folder)
            .env("ZWORD_TEST_SID", sid)
            // A PowerShell 7 parent leaves its module path to Windows
            // PowerShell, which then cannot load its own modules.
            .env_remove("PSModulePath")
            .output()
            .expect("running powershell");
        assert!(
            output.status.success(),
            "granting full control to {sid}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        folder
    }

    /// [`Self::zword`] in strict mode: a parent that lets another
    /// principal in is the reason to refuse.
    fn strict(&self, store: &Path, environment: &[(&str, &str)]) -> Output {
        let mut environment = environment.to_vec();
        environment.push(("ZWORD_STRICT_PATH_TRUST", "1"));
        self.zword(store, &environment)
    }

    /// A folder below which Authenticated Users hold modify rights, as
    /// below the root of a second drive of a stock Windows installation,
    /// and a work folder in it that inherits them.
    fn stock_drive(&self) -> (PathBuf, PathBuf) {
        let drive = self.0.join("drive");
        fs::create_dir(&drive).unwrap();
        icacls(&drive, &["/grant", "*S-1-5-11:(OI)(CI)(M)"]);
        let work = drive.join("work");
        fs::create_dir(&work).unwrap();
        (drive, work)
    }

    /// `zword functions sample.elf` run in `directory` with the default
    /// store (`.zword` there) and the given extra arguments.
    fn zword_in(&self, directory: &Path, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_zword"))
            .arg("functions")
            .arg(self.0.join("sample.elf"))
            .args(arguments)
            .current_dir(directory)
            .env("ZWORD_STATE_DIR", self.0.join("state"))
            .env_remove("ZWORD_TRUST_WINDOWS_SIDS")
            .env_remove("ZWORD_STRICT_PATH_TRUST")
            .output()
            .expect("running zword")
    }

    /// Import the sample into a store, with Zword's own state inside this
    /// folder and no override unless given.
    fn zword(&self, store: &Path, environment: &[(&str, &str)]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zword"));
        command
            .arg("functions")
            .arg(self.0.join("sample.elf"))
            .arg("--store")
            .arg(store)
            .env("ZWORD_STATE_DIR", self.0.join("state"))
            .env_remove("ZWORD_TRUST_WINDOWS_SIDS")
            .env_remove("ZWORD_STRICT_PATH_TRUST");
        for (name, value) in environment {
            command.env(name, value);
        }
        command.output().expect("running zword")
    }
}

impl Drop for OwnerOnly {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn store_is_created_below_a_folder_with_an_orphaned_account_entry() {
    let root = OwnerOnly::new("orphan");
    let profile = root.profile("profile", ORPHAN);
    let store = profile.join("zword").join("store");
    let output = root.strict(&store, &[]);
    let (stdout, stderr) = text(&output);
    if !output.status.success() {
        // Only a computer in a domain or an Entra tenant may refuse it.
        assert!(
            stdout.contains("joined to a domain") && stdout.contains(ORPHAN),
            "refused for another reason: {stdout}\n{stderr}"
        );
        return;
    }
    assert!(store.is_dir(), "{stdout}\n{stderr}");
    assert!(
        fs::read_dir(&store).unwrap().next().is_some(),
        "the store is empty"
    );
    let note = stderr
        .lines()
        .find(|line| line.contains(ORPHAN))
        .unwrap_or_else(|| panic!("no note for the ignored entry: {stderr}"));
    assert!(
        note.contains("ignored: no account on this computer has this SID"),
        "{note}"
    );
    assert!(
        note.contains(&format!("\"{}\"", profile.display())),
        "{note}"
    );
    assert_eq!(
        stderr.lines().filter(|line| line.contains(ORPHAN)).count(),
        1,
        "{stderr}"
    );
    // The stored answer is read back the same way.
    let again = root.strict(&store, &[]);
    assert!(again.status.success(), "{:?}", text(&again));
    assert_eq!(again.stdout, output.stdout);
}

#[test]
fn a_principal_a_token_could_hold_is_refused_until_the_operator_names_it() {
    let root = OwnerOnly::new("override");
    let profile = root.profile("profile", CAPABILITY);
    let store = profile.join("zword").join("store");

    let refused = root.strict(&store, &[]);
    let (stdout, stderr) = text(&refused);
    assert!(!refused.status.success(), "{stdout}\n{stderr}");
    let reply: serde_json::Value = serde_json::from_str(stdout.trim()).expect("JSON reply");
    let message = reply["message"].as_str().expect("message");
    let shown = profile.display().to_string();
    for needle in [
        "Windows access-control check refused".to_owned(),
        format!("\"{shown}\""),
        format!("{CAPABILITY} (no account on this computer has this SID)"),
        "full control (access mask 0x1f01ff)".to_owned(),
        "not an account SID".to_owned(),
        format!("Get-Item -LiteralPath '{shown}'"),
        format!("PurgeAccessRules([System.Security.Principal.SecurityIdentifier]'{CAPABILITY}')"),
        format!("\"*{}:(OI)(CI)F\"", user_sid()),
        "ZWORD_STATE_DIR".to_owned(),
        format!("--trust-windows-sid {CAPABILITY}"),
        format!("ZWORD_TRUST_WINDOWS_SIDS={CAPABILITY}"),
    ] {
        assert!(
            message.contains(&needle),
            "missing {needle:?} in:\n{message}"
        );
    }
    assert!(!store.exists(), "a refused store was created");

    // Another SID, or a broad group, does not open it.
    let other = root.strict(&store, &[("ZWORD_TRUST_WINDOWS_SIDS", ORPHAN)]);
    assert!(!other.status.success(), "{:?}", text(&other));
    let broad = root.strict(&store, &[("ZWORD_TRUST_WINDOWS_SIDS", "S-1-1-0")]);
    let (stdout, _) = text(&broad);
    assert!(!broad.status.success(), "{stdout}");
    assert!(stdout.contains("broad built-in group"), "{stdout}");
    let junk = root.strict(&store, &[("ZWORD_TRUST_WINDOWS_SIDS", "off")]);
    assert!(!junk.status.success(), "{:?}", text(&junk));
    assert!(!store.exists(), "a refused store was created");

    let accepted = root.strict(&store, &[("ZWORD_TRUST_WINDOWS_SIDS", CAPABILITY)]);
    let (stdout, stderr) = text(&accepted);
    assert!(accepted.status.success(), "{stdout}\n{stderr}");
    assert!(stderr.contains("operator override ON"), "{stderr}");
    assert!(stderr.contains(CAPABILITY), "{stderr}");
    assert!(store.is_dir());
}

#[test]
fn setup_names_the_folder_and_the_commands_before_configuring_a_client() {
    let root = OwnerOnly::new("setup");
    let profile = root.profile("profile", CAPABILITY);
    let store = profile.join("zword").join("store");
    let home = root.0.join("home");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    let setup = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
            .arg("setup")
            .args(["--client", "cursor", "--store"])
            .arg(&store)
            .arg("--import-root")
            .arg(root.0.join("samples"))
            .arg("--project-dir")
            .arg(&root.0)
            .args(extra)
            .env_remove("HOME")
            .env("USERPROFILE", &home)
            .env("ZWORD_STATE_DIR", root.0.join("state"))
            .env_remove("ZWORD_TRUST_WINDOWS_SIDS")
            // Strict mode: the parent's entry is the reason to refuse.
            .env("ZWORD_STRICT_PATH_TRUST", "1")
            .output()
            .expect("running zword-mcp setup")
    };
    let remove =
        format!("PurgeAccessRules([System.Security.Principal.SecurityIdentifier]'{CAPABILITY}')");

    let dry = setup(&["--print"]);
    let (stdout, stderr) = text(&dry);
    assert!(dry.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("would refuse this store location"),
        "{stdout}"
    );
    assert!(stdout.contains(&remove), "{stdout}");

    let refused = setup(&[]);
    let (stdout, stderr) = text(&refused);
    assert!(!refused.status.success(), "{stdout}\n{stderr}");
    assert!(stderr.contains(&remove), "{stderr}");
    assert!(stderr.contains("no client was configured"), "{stderr}");
    assert!(!stderr.contains("local data I/O failed"), "{stderr}");
    assert!(!home.join(".cursor").join("mcp.json").exists());

    let accepted = setup(&["--trust-windows-sid", CAPABILITY]);
    let (stdout, stderr) = text(&accepted);
    assert!(accepted.status.success(), "{stdout}\n{stderr}");
    assert!(stderr.contains("operator override ON"), "{stderr}");
    let entry = fs::read_to_string(home.join(".cursor").join("mcp.json")).unwrap();
    assert!(entry.contains("--trust-windows-sid"), "{entry}");
    assert!(entry.contains(CAPABILITY), "{entry}");
}

/// The security descriptor of a folder in SDDL form.
fn sddl(path: &Path) -> String {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-Acl -LiteralPath $env:ZWORD_TEST_FOLDER).Sddl",
        ])
        .env("ZWORD_TEST_FOLDER", path)
        .env_remove("PSModulePath")
        .output()
        .expect("running powershell");
    assert!(output.status.success(), "{:?}", text(&output));
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn private_folder(path: &Path) {
    fs::create_dir(path).unwrap();
    icacls(
        path,
        &[
            "/inheritance:r",
            "/grant:r",
            &format!("*{}:(OI)(CI)F", user_sid()),
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
    );
}

#[test]
fn default_store_below_a_broadly_writable_parent_is_created_owner_only_and_used() {
    let root = OwnerOnly::new("default");
    let (drive, work) = root.stock_drive();
    // The work folder really inherits the grant (AU: Authenticated Users).
    assert!(sddl(&work).contains(";;;AU)"), "{}", sddl(&work));

    let first = root.zword_in(&work, &[]);
    let (stdout, stderr) = text(&first);
    assert!(first.status.success(), "{stdout}\n{stderr}");
    let store = work.join(".zword");
    assert!(fs::read_dir(&store).unwrap().next().is_some());
    // Owner-only, nothing inherited: a protected access list without the
    // group, although the parent hands the grant down.
    let descriptor = sddl(&store);
    assert!(descriptor.contains("D:P"), "{descriptor}");
    assert!(!descriptor.contains(";;;AU)"), "{descriptor}");
    assert!(!descriptor.contains(";;;WD)"), "{descriptor}");
    assert!(!descriptor.contains(";;;BU)"), "{descriptor}");
    // One short note, which asks for no change to any access list.
    let notes: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("can be changed by other accounts"))
        .collect();
    assert_eq!(notes.len(), 1, "{stderr}");
    assert!(
        notes[0].contains(&format!("\"{}\"", drive.display())),
        "{stderr}"
    );
    assert!(notes[0].contains("S-1-5-11"), "{stderr}");
    assert!(notes[0].contains("--strict-path-trust"), "{stderr}");
    for word in ["icacls", "/grant", "/remove", "SetAccessControl"] {
        assert!(!stderr.contains(word), "{word} in {stderr}");
    }
    // The stored answer is read back by a later run.
    let again = root.zword_in(&work, &[]);
    assert!(again.status.success(), "{:?}", text(&again));
    assert_eq!(again.stdout, first.stdout);

    // Strict mode refuses the same location, by the flag and by the
    // environment, and creates nothing.
    let other = work.join("strict-store");
    let other_text = other.display().to_string();
    for refused in [
        root.zword_in(&work, &["--strict-path-trust", "--store", &other_text]),
        root.zword_in(&work, &["--store", &other_text, "--strict-path-trust"]),
        root.strict(&other, &[]),
    ] {
        let (stdout, stderr) = text(&refused);
        assert!(!refused.status.success(), "{stdout}\n{stderr}");
        let reply: serde_json::Value = serde_json::from_str(stdout.trim()).expect("JSON reply");
        let message = reply["message"].as_str().expect("message");
        assert!(
            message.contains("Windows access-control check refused"),
            "{message}"
        );
        assert!(
            message.contains(&format!("\"{}\"", drive.display())),
            "{message}"
        );
        assert!(message.contains("S-1-5-11 (account "), "{message}");
        assert!(!other.exists(), "a refused store was created");
    }
}

#[test]
fn a_store_folder_swapped_for_another_is_refused() {
    let root = OwnerOnly::new("swap");
    let (_, work) = root.stock_drive();
    let first = root.zword_in(&work, &[]);
    assert!(first.status.success(), "{:?}", text(&first));
    let store = work.join(".zword");
    let away = work.join("away");
    // Same path, another folder: even one that is private and the user's.
    fs::rename(&store, &away).unwrap();
    private_folder(&store);
    let swapped = root.zword_in(&work, &[]);
    let (stdout, stderr) = text(&swapped);
    assert!(!swapped.status.success(), "{stdout}\n{stderr}");
    let reply: serde_json::Value = serde_json::from_str(stdout.trim()).expect("JSON reply");
    let message = reply["message"].as_str().expect("message");
    assert!(
        message.starts_with("Windows access-control check refused"),
        "{message}"
    );
    assert!(
        message.contains(&format!("\"{}\"", store.display())),
        "{message}"
    );
    assert!(
        message.contains("not the folder Zword recorded"),
        "{message}"
    );
    assert!(
        fs::read_dir(&store).unwrap().next().is_none(),
        "the swapped folder was written"
    );
    // The recorded folder back under its name is used again.
    fs::remove_dir(&store).unwrap();
    fs::rename(&away, &store).unwrap();
    let back = root.zword_in(&work, &[]);
    assert!(back.status.success(), "{:?}", text(&back));
    assert_eq!(back.stdout, first.stdout);
}

#[test]
fn a_store_whose_own_access_list_lets_another_account_write_is_refused() {
    let root = OwnerOnly::new("own-acl");
    let (_, work) = root.stock_drive();
    // Made the ordinary way, the folder inherits the group's modify
    // rights; it already holds a file, so Zword cannot make it private.
    let store = work.join("shared-store");
    fs::create_dir(&store).unwrap();
    fs::write(store.join("planted"), b"not ours").unwrap();
    let refused = root.zword(&store, &[]);
    let (stdout, stderr) = text(&refused);
    assert!(!refused.status.success(), "{stdout}\n{stderr}");
    let reply: serde_json::Value = serde_json::from_str(stdout.trim()).expect("JSON reply");
    let message = reply["message"].as_str().expect("message");
    assert!(
        message.contains("Windows access-control check refused"),
        "{message}"
    );
    assert!(
        message.contains(&format!("\"{}\"", store.display())),
        "{message}"
    );
    assert!(message.contains("S-1-5-11 (account "), "{message}");
    assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
}

#[test]
fn setup_accepts_a_store_below_a_broadly_writable_parent_unless_strict() {
    let root = OwnerOnly::new("setup-default");
    let (drive, work) = root.stock_drive();
    let store = work.join("zword-store");
    let home = root.0.join("home");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    let setup = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
            .arg("setup")
            .args(["--print", "--client", "cursor", "--store"])
            .arg(&store)
            .arg("--import-root")
            .arg(root.0.join("samples"))
            .arg("--project-dir")
            .arg(&root.0)
            .args(extra)
            .env_remove("HOME")
            .env("USERPROFILE", &home)
            .env("ZWORD_STATE_DIR", root.0.join("state"))
            .env_remove("ZWORD_TRUST_WINDOWS_SIDS")
            .env_remove("ZWORD_STRICT_PATH_TRUST")
            .output()
            .expect("running zword-mcp setup")
    };
    let default = setup(&[]);
    let (stdout, stderr) = text(&default);
    assert!(default.status.success(), "{stdout}\n{stderr}");
    assert!(!stdout.contains("would refuse"), "{stdout}");
    assert!(!stdout.contains("--strict-path-trust\""), "{stdout}");

    let strict = setup(&["--strict-path-trust"]);
    let (stdout, stderr) = text(&strict);
    assert!(strict.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("would refuse this store location"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("\"{}\"", drive.display())),
        "{stdout}"
    );
    assert!(stdout.contains("S-1-5-11 (account "), "{stdout}");
}

#[test]
fn a_running_server_keeps_its_store_folder_and_the_folders_above_in_place() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    let root = OwnerOnly::new("held");
    let (_, work) = root.stock_drive();
    assert!(root.zword_in(&work, &[]).status.success());
    let store = work.join(".zword");
    let samples = root.0.join("samples");
    fs::create_dir(&samples).unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
        .arg("--store")
        .arg(&store)
        .arg("--import-root")
        .arg(&samples)
        .env("ZWORD_STATE_DIR", root.0.join("state"))
        .env_remove("ZWORD_TRUST_WINDOWS_SIDS")
        .env_remove("ZWORD_STRICT_PATH_TRUST")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("starting zword-mcp");
    // The server answers once it has admitted its store.
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "store-trust-test", "version": "1"},
        },
    });
    let mut stdin = server.stdin.take().unwrap();
    writeln!(stdin, "{request}").unwrap();
    stdin.flush().unwrap();
    let mut answer = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut answer)
        .unwrap();
    assert!(answer.contains("serverInfo"), "{answer}");

    // While it runs, the store and the folder above cannot be renamed or
    // removed, so no other folder can take the store's place.
    let renamed_store = fs::rename(&store, work.join("away"));
    let renamed_work = fs::rename(&work, work.with_file_name("work-away"));
    drop(stdin);
    let _ = server.kill();
    let _ = server.wait();
    assert!(
        renamed_store.is_err(),
        "the store was renamed under a server"
    );
    assert!(renamed_work.is_err(), "a parent was renamed under a server");
    // Once it has ended they can.
    let mut moved = fs::rename(&store, work.join("away"));
    for _ in 0..50 {
        if moved.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        moved = fs::rename(&store, work.join("away"));
    }
    moved.expect("the store stayed held after the server ended");
}
