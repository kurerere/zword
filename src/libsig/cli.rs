//! The CLI commands `libsig-build`, `libsig-apply` and `libsig-matches`.

use std::{path::PathBuf, time::Instant};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::{ApplyOptions, DEFAULT_LIMIT, Listing, format, generate, stored};
use crate::onecall::Session;

#[derive(clap::Args, Debug, Clone)]
pub struct BuildArgs {
    /// Static libraries (.a, .lib, .rlib) or object files (.o, .obj).
    pub inputs: Vec<PathBuf>,
    /// Also build from the libraries installed on this machine (libc,
    /// libstdc++, libgcc, zlib, ...; MinGW and Rust when present).
    #[arg(long)]
    pub system: bool,
    /// The set's name (default: the file name without extension). One
    /// input only.
    #[arg(long)]
    pub name: Option<String>,
    /// The set's version (default: sha256: and the input digest's first 12
    /// hex digits). One input only.
    #[arg(long = "set-version")]
    pub version: Option<String>,
    /// Write the set to this file instead of the store. One input only.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// The store that keeps the sets.
    #[arg(long, default_value = ".zword")]
    pub store: PathBuf,
    /// List the store's sets and build nothing.
    #[arg(long)]
    pub list: bool,
}

/// `zword libsig-build`.
pub fn build(args: &BuildArgs) -> Result<Value> {
    if args.list {
        let (sets, damaged) = stored::stored_sets(&args.store)?;
        return Ok(json!({
            "status": "complete",
            "sets": sets.iter().map(|loaded| {
                let header = &loaded.set.header;
                json!({
                    "id": loaded.id,
                    "name": header.name,
                    "version": header.version,
                    "arch": header.arch.map(format::Arch::as_str),
                    "object_format": header.object_format,
                    "source": header.source,
                    "functions": loaded.set.signatures.len(),
                    "compilers": header.compilers,
                })
            }).collect::<Vec<_>>(),
            "damaged": damaged,
        }));
    }
    if args.inputs.is_empty() && !args.system {
        bail!("give library or object files, or --system");
    }
    if (args.name.is_some() || args.version.is_some() || args.output.is_some())
        && (args.inputs.len() != 1 || args.system)
    {
        bail!("--name, --set-version and --output take exactly one input and no --system");
    }
    let started = Instant::now();
    let mut rows = Vec::new();
    for input in &args.inputs {
        let options = generate::BuildOptions {
            name: args.name.clone(),
            version: args.version.clone(),
            generator: super::generator(),
        };
        let one = Instant::now();
        let (sets, counts) = match generate::build_file(input, &options) {
            Ok(built) => built,
            Err(error) => {
                rows.push(json!({
                    "source": input.display().to_string(),
                    "status": "failed",
                    "message": format!("{error:#}"),
                }));
                continue;
            }
        };
        if sets.is_empty() {
            rows.push(json!({
                "source": input.display().to_string(),
                "status": "unsupported",
                "message": "no x86-64 or AArch64 ELF or COFF object with functions",
                "counts": counts,
            }));
            continue;
        }
        for set in sets {
            let mut row = json!({
                "source": input.display().to_string(),
                "set": set.header.name,
                "version": set.header.version,
                "arch": set.header.arch.map(format::Arch::as_str),
                "object_format": set.header.object_format,
                "functions": set.signatures.len(),
                "counts": counts,
                "ms": one.elapsed().as_millis() as u64,
            });
            match &args.output {
                Some(path) => {
                    let text = format::write(&set);
                    #[cfg(target_os = "macos")]
                    let _directory = crate::macos_path_trust::admit_output_parent(
                        path,
                        "signature set output directory",
                    )?;
                    std::fs::write(path, &text)
                        .with_context(|| format!("writing {}", path.display()))?;
                    row["output"] = json!(path.display().to_string());
                    row["bytes"] = json!(text.len());
                    row["id"] = json!(stored::loaded_from_text(&text)?.id);
                }
                None => {
                    let (id, new) = stored::save_set(&args.store, &set)?;
                    row["id"] = json!(id);
                    row["new"] = json!(new);
                }
            }
            rows.push(row);
        }
    }
    if args.system {
        rows.extend(super::build_system_sets(&args.store));
    }
    Ok(json!({
        "status": "complete",
        "sets": rows,
        "ms": started.elapsed().as_millis() as u64,
    }))
}

#[derive(clap::Args, Debug, Clone)]
pub struct ApplyArgs {
    /// A stored set by name or id (8 or more hex digits); repeat for more.
    /// Default: every stored set for the binary's architecture and format.
    #[arg(long = "set")]
    pub sets: Vec<String>,
    /// A set file to use; repeat for more.
    #[arg(long = "set-file")]
    pub set_files: Vec<PathBuf>,
    /// Do not build the system sets when the store has none.
    #[arg(long)]
    pub no_build_system: bool,
    /// Remove the binary's library names (publishes an empty revision).
    #[arg(long)]
    pub clear: bool,
    /// Shown matches in the reply, 1 to 256.
    #[arg(long, default_value_t = DEFAULT_LIMIT)]
    pub limit: usize,
    /// Milliseconds of matching at most (default 120000).
    #[arg(long)]
    pub time_limit_ms: Option<u64>,
    /// brief (default) or full.
    #[arg(long, default_value = "brief")]
    pub detail: String,
}

/// `zword libsig-apply`.
pub fn apply(session: &Session<'_>, args: &ApplyArgs) -> Result<Value> {
    let options = ApplyOptions {
        sets: args.sets.clone(),
        set_files: args.set_files.clone(),
        build_system: !args.no_build_system,
        clear: args.clear,
        limit: args.limit,
        time_limit_ms: args.time_limit_ms,
        full: full(&args.detail)?,
    };
    super::apply(session, &options)
}

#[derive(clap::Args, Debug, Clone)]
pub struct MatchesArgs {
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    /// Rows per page, 1 to 256.
    #[arg(long, default_value_t = DEFAULT_LIMIT)]
    pub limit: usize,
    /// matched, ambiguous or rejected.
    #[arg(long, value_parser = ["matched", "ambiguous", "rejected"])]
    pub status: Option<String>,
    /// low, medium or high.
    #[arg(long, value_parser = ["low", "medium", "high"])]
    pub min_confidence: Option<String>,
    /// Rows whose name, alias or candidate contains this text (any case).
    #[arg(long)]
    pub name_contains: Option<String>,
    /// Only the row of this start (0x...).
    #[arg(long)]
    pub address: Option<String>,
    /// Only the rows other answers show.
    #[arg(long)]
    pub shown_only: bool,
    /// Every row, unpaged (for scoring scripts).
    #[arg(long)]
    pub all: bool,
    /// brief (default) or full.
    #[arg(long, default_value = "brief")]
    pub detail: String,
}

fn full(detail: &str) -> Result<bool> {
    match detail {
        "brief" => Ok(false),
        "full" => Ok(true),
        other => bail!("detail is brief or full, not {other}"),
    }
}

pub fn parse_address(text: &str) -> Result<u64> {
    let digits = text
        .strip_prefix("0x")
        .context("an address starts with 0x")?;
    u64::from_str_radix(digits, 16).context("a malformed address")
}

/// `zword libsig-matches`.
pub fn matches(session: &Session<'_>, args: &MatchesArgs) -> Result<Value> {
    let listing = Listing {
        offset: args.offset,
        limit: args.limit,
        status: args.status.clone(),
        min_confidence: args.min_confidence.clone(),
        name_contains: args.name_contains.clone(),
        address: args.address.as_deref().map(parse_address).transpose()?,
        shown_only: args.shown_only,
    };
    if args.all {
        let mut listing = listing;
        let mut rows = Vec::new();
        let mut first = Value::Null;
        loop {
            listing.limit = super::MAX_LIMIT;
            let page = super::matches(session, &listing, full(&args.detail)?)?;
            if let Some(items) = page["rows"].as_array() {
                rows.extend(items.iter().cloned());
            }
            let next = page["next_offset"].as_u64();
            if first.is_null() {
                first = page;
            }
            match next {
                Some(next) => listing.offset = next as usize,
                None => break,
            }
        }
        if first.is_object() {
            first["rows"] = json!(rows);
            first["next_offset"] = Value::Null;
            first["offset"] = json!(args.offset);
        }
        return Ok(first);
    }
    super::matches(session, &listing, full(&args.detail)?)
}
