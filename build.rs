use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    emit_build_commit();
    emit_platform_cfgs();
    embed_windows_resources();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // Debug Clap parsers use larger stack frames as the command set grows.
    // Give the CLI an 8 MiB stack reservation, leaving the initial commit size alone.
    let flag = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => "/STACK:8388608",
        Ok("gnu") => "-Wl,--stack,8388608",
        _ => return,
    };
    println!("cargo:rustc-link-arg-bin=zword={flag}");
}

/// The platform cfgs the sources use instead of `target_os = "linux"` and
/// `target_os = "android"`: `zword_linux` and `zword_android`. They are set
/// for those targets unless the build passes `--cfg zword_generic_unix`
/// (`RUSTFLAGS='--cfg zword_generic_unix'`), a test switch for the
/// portable POSIX code paths that the BSDs and other Unix systems take:
/// with it a Linux build sets neither alias, so it compiles and runs the
/// generic Unix paths (no prctl, /proc, cgroups, O_PATH or Linux-only link
/// calls) instead of the Linux ones. Normal builds never pass the flag and
/// are unchanged. CI runs the Linux test suite both ways.
fn emit_platform_cfgs() {
    println!("cargo::rustc-check-cfg=cfg(zword_generic_unix)");
    println!("cargo::rustc-check-cfg=cfg(zword_linux)");
    println!("cargo::rustc-check-cfg=cfg(zword_android)");
    let generic = std::env::var_os("CARGO_CFG_ZWORD_GENERIC_UNIX").is_some();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if generic {
        // Only meaningful where it replaces Linux paths; anywhere else a
        // stale RUSTFLAGS would silently test nothing.
        assert!(
            os == "linux" || os == "android",
            "--cfg zword_generic_unix is a Linux test switch; target_os is {os}"
        );
        return;
    }
    match os.as_str() {
        "linux" => println!("cargo::rustc-cfg=zword_linux"),
        "android" => println!("cargo::rustc-cfg=zword_android"),
        _ => {}
    }
}

/// Sets `ZWORD_BUILD_COMMIT` for `--version`. Sources, in order: the
/// `ZWORD_BUILD_COMMIT` environment variable, the git checkout, the
/// `build-commit.txt` line that `git archive` fills in through
/// `export-subst`, and finally `unknown`.
fn emit_build_commit() {
    println!("cargo:rerun-if-env-changed=ZWORD_BUILD_COMMIT");
    println!("cargo:rerun-if-changed=build-commit.txt");
    let commit = std::env::var("ZWORD_BUILD_COMMIT")
        .ok()
        .and_then(|value| clean_commit(&value))
        .or_else(git_commit)
        .or_else(archive_commit)
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=ZWORD_BUILD_COMMIT={commit}");
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=ZWORD_BUILD_TARGET={target}");
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

fn git_commit() -> Option<String> {
    // Only trust git when this package is the top of the work tree, so a
    // source archive unpacked inside another repository reports its own commit.
    let top = git(&["rev-parse", "--show-toplevel"])?;
    let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let same = std::fs::canonicalize(&top).ok()? == std::fs::canonicalize(&manifest).ok()?;
    if !same {
        return None;
    }
    let head = git(&["rev-parse", "--git-path", "HEAD"]).map(PathBuf::from);
    let packed_refs = git(&["rev-parse", "--git-path", "packed-refs"]).map(PathBuf::from);
    let branch_ref = git(&["symbolic-ref", "-q", "HEAD"])
        .and_then(|name| git(&["rev-parse", "--git-path", &name]))
        .map(PathBuf::from);
    for path in commit_watch_paths(
        head.as_deref(),
        packed_refs.as_deref(),
        branch_ref.as_deref(),
    ) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    // Uncommitted edits are not detected: the script reruns only when HEAD
    // moves, so a dirty marker could go stale.
    clean_commit(&git(&["rev-parse", "HEAD"])?)
}

/// The git files whose change can move the commit HEAD names. Cargo treats a
/// `rerun-if-changed` path that does not exist as always stale and then
/// rebuilds the whole package on every build, so only existing paths are
/// returned. `packed-refs` is absent in many repositories, and `git gc` packs
/// branch refs and deletes their loose files; a missing branch ref is
/// therefore watched through its nearest existing directory up to `refs`,
/// where the next commit creates the loose file again.
pub fn commit_watch_paths(
    head: Option<&Path>,
    packed_refs: Option<&Path>,
    branch_ref: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = [head, packed_refs]
        .into_iter()
        .flatten()
        .filter(|path| path.is_file())
        .map(Path::to_path_buf)
        .collect();
    if let Some(branch_ref) = branch_ref {
        if branch_ref.is_file() {
            paths.push(branch_ref.to_path_buf());
        } else {
            for ancestor in branch_ref.ancestors().skip(1) {
                if ancestor.as_os_str().is_empty() {
                    break;
                }
                if ancestor.is_dir() {
                    paths.push(ancestor.to_path_buf());
                    break;
                }
                if ancestor.file_name().is_some_and(|name| name == "refs") {
                    break;
                }
            }
        }
    }
    paths
}

fn archive_commit() -> Option<String> {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let text = std::fs::read_to_string(Path::new(&manifest).join("build-commit.txt")).ok()?;
    clean_commit(text.lines().next()?)
}

/// Accepts a 7-64 digit hexadecimal commit and shortens it to 12 digits.
/// An unexpanded `$Format:%H$` placeholder is rejected.
pub fn clean_commit(value: &str) -> Option<String> {
    let value = value.trim();
    if !(7..=64).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(value[..value.len().min(12)].to_ascii_lowercase())
}

/// Gives `zword.exe` and `zword-mcp.exe` the project icon (`assets/zword.ico`)
/// and a version resource. A no-op for other target systems. The resource
/// script is compiled with the toolchain's own resource compiler: `rc.exe` of
/// the Windows SDK (or `llvm-rc`) for MSVC targets, `windres` for GNU targets.
/// A missing or failing compiler is reported as a warning and the executables
/// are built without the resources.
fn embed_windows_resources() {
    const BINARIES: [(&str, &str); 2] = [
        ("zword", "Zword reverse engineering engine"),
        ("zword-mcp", "Zword MCP server"),
    ];
    println!("cargo:rerun-if-changed=assets/zword.ico");
    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rerun-if-env-changed=WINDRES");
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    if env("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    let msvc = match env("CARGO_CFG_TARGET_ENV").as_str() {
        "msvc" => true,
        "gnu" => false,
        _ => return,
    };
    let result = (|| -> Result<(), String> {
        let out = PathBuf::from(env("OUT_DIR"));
        // The compiler runs in OUT_DIR and reads the icon by its bare name,
        // so no checkout path reaches the command line or the script.
        let icon = Path::new(&env("CARGO_MANIFEST_DIR")).join("assets/zword.ico");
        std::fs::copy(&icon, out.join("zword.ico"))
            .map_err(|error| format!("copying {}: {error}", icon.display()))?;
        let compiler = if msvc {
            find_msvc_resource_compiler()
        } else {
            find_gnu_resource_compiler()
        }
        .ok_or_else(|| {
            if msvc {
                "rc.exe was not found (set RC, or install the Windows SDK)".to_owned()
            } else {
                "windres was not found (set WINDRES, or put the MinGW bin directory on PATH)"
                    .to_owned()
            }
        })?;
        let quoted = |text: &str| text.replace('\\', "\\\\").replace('"', "\"\"");
        let number = |name: &str| env(name).parse::<u16>().unwrap_or(0);
        let version = format!(
            "{},{},{},0",
            number("CARGO_PKG_VERSION_MAJOR"),
            number("CARGO_PKG_VERSION_MINOR"),
            number("CARGO_PKG_VERSION_PATCH")
        );
        let mut outputs = Vec::new();
        for (name, title) in BINARIES {
            let script = format!(
                "#pragma code_page(65001)\n\
                 1 ICON \"zword.ico\"\n\
                 1 VERSIONINFO\n\
                 FILEVERSION {version}\n\
                 PRODUCTVERSION {version}\n\
                 FILEFLAGSMASK 0x3fL\n\
                 FILEFLAGS 0x0L\n\
                 FILEOS 0x40004L\n\
                 FILETYPE 0x1L\n\
                 FILESUBTYPE 0x0L\n\
                 BEGIN\n\
                 BLOCK \"StringFileInfo\"\n\
                 BEGIN\n\
                 BLOCK \"040904b0\"\n\
                 BEGIN\n\
                 VALUE \"ProductName\", \"Zword\"\n\
                 VALUE \"FileDescription\", \"{title}\"\n\
                 VALUE \"Comments\", \"{comments}\"\n\
                 VALUE \"FileVersion\", \"{text}\"\n\
                 VALUE \"ProductVersion\", \"{text}\"\n\
                 VALUE \"InternalName\", \"{name}\"\n\
                 VALUE \"OriginalFilename\", \"{name}.exe\"\n\
                 VALUE \"LegalCopyright\", \"{license}\"\n\
                 END\n\
                 END\n\
                 BLOCK \"VarFileInfo\"\n\
                 BEGIN\n\
                 VALUE \"Translation\", 0x409, 1200\n\
                 END\n\
                 END\n",
                comments = quoted(&env("CARGO_PKG_DESCRIPTION")),
                text = quoted(&env("CARGO_PKG_VERSION")),
                license = quoted(&format!("Licensed under {}", env("CARGO_PKG_LICENSE"))),
            );
            let source = format!("{name}.rc");
            std::fs::write(out.join(&source), script)
                .map_err(|error| format!("writing {source}: {error}"))?;
            let object = format!("{name}-resources.{}", if msvc { "res" } else { "o" });
            let mut command = Command::new(&compiler);
            if msvc {
                command.args(["/nologo", "/fo", &object, &source]);
            } else {
                command.args(["--input", &source, "--output", &object]);
                command.args(["--output-format=coff", "--codepage=65001"]);
            }
            let output = command
                .current_dir(&out)
                .output()
                .map_err(|error| format!("running {}: {error}", compiler.display()))?;
            if !output.status.success() {
                return Err(format!(
                    "{} failed for {source} ({}): {} {}",
                    compiler.display(),
                    output.status,
                    String::from_utf8_lossy(&output.stdout).trim(),
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            outputs.push((name, out.join(object)));
        }
        // Link arguments are emitted only once every resource compiled, so a
        // failure never leaves one executable pointing at a missing file.
        for (name, object) in outputs {
            println!("cargo:rustc-link-arg-bin={name}={}", object.display());
        }
        Ok(())
    })();
    if let Err(error) = result {
        println!("cargo:warning=building without the Windows icon and version resource: {error}");
    }
}

fn find_on_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
        .find(|candidate| candidate.is_file())
}

fn find_gnu_resource_compiler() -> Option<PathBuf> {
    if let Some(chosen) = std::env::var_os("WINDRES").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(chosen));
    }
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let prefixed = format!("{arch}-w64-mingw32-windres");
    let prefixed_exe = format!("{prefixed}.exe");
    find_on_path(&[&prefixed_exe, &prefixed, "windres.exe", "windres"])
}

/// `RC`, then `rc.exe` on `PATH`, then the newest Windows 10/11 SDK under the
/// Program Files directories (the host's architecture first), then `llvm-rc`.
fn find_msvc_resource_compiler() -> Option<PathBuf> {
    if let Some(chosen) = std::env::var_os("RC").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(chosen));
    }
    if let Some(found) = find_on_path(&["rc.exe"]) {
        return Some(found);
    }
    let host = std::env::var("HOST").unwrap_or_default();
    let native = if host.starts_with("aarch64") {
        "arm64"
    } else if host.starts_with("x86_64") {
        "x64"
    } else {
        "x86"
    };
    for root in ["ProgramFiles(x86)", "ProgramFiles"] {
        let Some(root) = std::env::var_os(root) else {
            continue;
        };
        let bin = Path::new(&root).join("Windows Kits").join("10").join("bin");
        let Ok(entries) = std::fs::read_dir(&bin) else {
            continue;
        };
        let version = |path: &Path| -> Vec<u32> {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(|name| {
                    name.split('.')
                        .filter_map(|part| part.parse().ok())
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut kits: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| version(path).len() == 4)
            .collect();
        kits.sort_by_key(|path| std::cmp::Reverse(version(path)));
        for kit in kits {
            for arch in [native, "x64", "x86"] {
                let candidate = kit.join(arch).join("rc.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    find_on_path(&["llvm-rc.exe", "llvm-rc"])
}
