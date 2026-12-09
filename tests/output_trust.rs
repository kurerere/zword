//! macOS: the commands that write a file where the caller says
//! (`patch-write --out`, `interop-export --out`, `libsig-build --output`)
//! refuse an output directory that an access-control entry opens to another
//! user, and say which directory.
//!
//! The directory's POSIX mode is 0700 throughout: only the path trust check
//! sees the entry. The release boundary test makes the `patch-write` calls
//! against the packaged binary.
#![cfg(target_os = "macos")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/macho_fixups/lld-arm64-chained.dylib"
);

const OBJECT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/relocatable/big-gcc-medium.o"
);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("zword-output-trust-{label}-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    /// A 0700 directory whose access-control list lets another user add
    /// and delete entries.
    fn named_acl(&self) -> PathBuf {
        let named = self.directory("named-acl");
        let added = Command::new("chmod")
            .args(["+a", "_www allow add_file,delete_child"])
            .arg(&named)
            .output()
            .unwrap();
        assert!(
            added.status.success(),
            "{}",
            String::from_utf8_lossy(&added.stderr)
        );
        assert_eq!(
            std::fs::metadata(&named).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        named
    }
}

/// The command failed with an error that names `role` and the directory,
/// and wrote nothing into it.
fn assert_refused(output: &Output, role: &str, directory: &Path) {
    let refusal = reply(output);
    assert!(!output.status.success(), "{refusal}");
    assert_eq!(refusal["status"], "error", "{refusal}");
    let message = refusal["message"].as_str().unwrap();
    assert!(
        message.contains(role)
            && message.contains(&directory.display().to_string())
            && message.contains("ACL grants mutation rights"),
        "{message}"
    );
    assert!(
        std::fs::read_dir(directory).unwrap().next().is_none(),
        "something was written into the refused directory"
    );
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn zword(arguments: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .output()
        .expect("running zword")
}

fn reply(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn patch_write(store: &Path, out: &Path) -> Output {
    zword(&[
        "patch-write".as_ref(),
        FIXTURE.as_ref(),
        "--set".as_ref(),
        "output-trust".as_ref(),
        "--store".as_ref(),
        store.as_os_str(),
        "--out".as_ref(),
        out.as_os_str(),
    ])
}

#[test]
fn patch_write_refuses_a_named_acl_output_directory() {
    let original = std::fs::read(FIXTURE).unwrap();
    assert_eq!(original[0x450..0x454], [0xff, 0x43, 0x00, 0xd1]);
    let scratch = Scratch::new("patch");
    let store = scratch.0.join("store");
    let applied = zword(&[
        "patch".as_ref(),
        FIXTURE.as_ref(),
        "--set".as_ref(),
        "output-trust".as_ref(),
        "--at".as_ref(),
        "0x450".as_ref(),
        "--bytes".as_ref(),
        "1f2003d5".as_ref(),
        "--store".as_ref(),
        store.as_os_str(),
    ]);
    assert_eq!(reply(&applied)["status"], "applied");

    // A private directory is written into.
    let private = scratch.directory("private");
    let out = private.join("patched.dylib");
    let written = patch_write(&store, &out);
    assert!(written.status.success(), "{}", reply(&written));
    assert_eq!(reply(&written)["status"], "written");
    let mut expected = original.clone();
    expected[0x450..0x454].copy_from_slice(&[0x1f, 0x20, 0x03, 0xd5]);
    assert_eq!(std::fs::read(&out).unwrap(), expected);
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o7777,
        0o600
    );

    // One whose access-control list lets another user add and delete
    // entries is not, whatever its mode says.
    let named = scratch.named_acl();
    let refused = patch_write(&store, &named.join("patched.dylib"));
    assert_refused(&refused, "patch output directory", &named);
}

#[test]
fn interop_export_refuses_a_named_acl_output_directory() {
    let scratch = Scratch::new("interop");
    let store = scratch.0.join("store");
    let export = |out: &Path| {
        zword(&[
            "interop-export".as_ref(),
            FIXTURE.as_ref(),
            "--format".as_ref(),
            "csv".as_ref(),
            "--store".as_ref(),
            store.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ])
    };
    let private = scratch.directory("private");
    let out = private.join("names.csv");
    let written = export(&out);
    assert!(written.status.success(), "{}", reply(&written));
    assert!(out.is_file());

    let named = scratch.named_acl();
    let refused = export(&named.join("names.csv"));
    assert_refused(&refused, "interop export directory", &named);
}

#[test]
fn libsig_build_refuses_a_named_acl_output_directory() {
    let scratch = Scratch::new("libsig");
    let store = scratch.0.join("store");
    let build = |out: &Path| {
        zword(&[
            "libsig-build".as_ref(),
            OBJECT.as_ref(),
            "--store".as_ref(),
            store.as_os_str(),
            "--output".as_ref(),
            out.as_os_str(),
        ])
    };
    let private = scratch.directory("private");
    let out = private.join("big.sig");
    let written = build(&out);
    assert!(written.status.success(), "{}", reply(&written));
    assert_eq!(
        reply(&written)["sets"][0]["output"],
        out.display().to_string()
    );
    assert!(out.is_file());

    let named = scratch.named_acl();
    let refused = build(&named.join("big.sig"));
    assert_refused(&refused, "signature set output directory", &named);
}
