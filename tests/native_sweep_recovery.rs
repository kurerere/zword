use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use zword::{discovery::DiscoveryLimits, image::Image, store, sweep};

const TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn killed_claim_owner_does_not_change_committed_sweep_results() -> Result<()> {
    let scratch = Scratch::new()?;
    let source = scratch.0.join("fixture.elf");
    fs::write(&source, fixture())?;
    let baseline = Plan::create(scratch.0.join("baseline"), &source)?;
    let recovered = Plan::create(scratch.0.join("recovered"), &source)?;
    assert_eq!(baseline.binary, recovered.binary);
    assert_eq!(baseline.sweep, recovered.sweep);
    assert_eq!(baseline.run(3)?.pending, 0);
    assert_eq!(recovered.run(1)?.pending, 2);

    let committed = recovered.rows()?[0]["result"].clone();
    assert!(!committed.is_null());
    let checkpoint = scratch.0.join("claim-held");
    let mut victim = recovered.spawn(Some(&checkpoint))?;
    victim.wait_for_checkpoint(&checkpoint)?;

    // Another process skips the claimed second result and commits the third.
    recovered.spawn(None)?.wait_for_success()?;
    let rows = recovered.rows()?;
    assert_eq!(rows[0]["result"], committed);
    assert!(rows[1]["result"].is_null());
    assert!(!rows[2]["result"].is_null());
    victim.0.kill()?;
    assert!(!victim.0.wait()?.success());

    // A newly opened runner acquires the released claim and commits only that row.
    // Windows releases the lock of a terminated process asynchronously ("the
    // time it takes ... depends upon available system resources", LockFileEx
    // documentation), so the claim may still be held for a moment after the
    // process has exited. A run that finds it held commits nothing; retry it.
    let deadline = Instant::now() + TIMEOUT;
    let last = loop {
        let progress = recovered.run(3)?;
        if progress.processed_this_call != Some(0) || Instant::now() >= deadline {
            break progress;
        }
        assert_eq!(progress.pending, 1, "only the killed owner's row is left");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!((last.pending, last.failed, last.unsupported), (0, 0, 0));
    assert_eq!(last.processed_this_call, Some(1));
    let finished = recovered.rows()?;
    assert_eq!(finished[0]["result"], committed);
    assert_eq!(finished[2], rows[2]);
    assert_eq!(finished, baseline.rows()?);
    let packs = recovered.packs()?;
    assert_eq!(packs.len(), 6);
    assert_eq!(packs, baseline.packs()?);
    Ok(())
}

/// `sweep_progress` keeps a per-process tally of assumption-free rows and
/// re-reads only rows whose status changed. After every slice of a sweep
/// published one row at a time, its count must equal a count taken from
/// the published rows themselves.
#[test]
fn assumption_free_counts_follow_each_published_slice() -> Result<()> {
    let scratch = Scratch::new()?;
    let source = scratch.0.join("fixture.elf");
    fs::write(&source, fixture())?;
    let plan = Plan::create(scratch.0.join("store"), &source)?;
    let counted = |plan: &Plan| -> Result<(usize, usize)> {
        let rows = plan.rows()?;
        let complete: Vec<&Value> = rows
            .iter()
            .map(|row| &row["result"])
            .filter(|result| result["status"] == "complete")
            .collect();
        let zero = complete
            .iter()
            .filter(|result| result["assumptions"] == 0)
            .count();
        Ok((complete.len(), zero))
    };
    let mut seen = Vec::new();
    for slice in 0..4 {
        if slice > 0 {
            plan.run(1)?;
        }
        // Twice per state: the second call answers from the tally.
        for _ in 0..2 {
            let progress = sweep::sweep_progress(&plan.root, &plan.binary, &plan.sweep)?;
            let (complete, zero) = counted(&plan)?;
            assert_eq!(progress.complete, complete, "slice {slice}");
            assert_eq!(
                progress.complete_zero_assumptions,
                Some(zero),
                "slice {slice}"
            );
            assert_eq!(
                progress.complete_under_assumptions,
                Some(complete - zero),
                "slice {slice}"
            );
            seen.push(complete);
        }
    }
    // The third row, 0x100e, is a lone `ret`. Under System V (and AAPCS64)
    // XMM0 (V0) is both the first floating-point argument and the return
    // register, so a lone `ret` may hand a float argument back unchanged.
    // The floating-point row cannot rule that out and marks the row
    // `partial`, so it is neither complete nor counted as assumption-free,
    // and the complete count stays at 2 after the last slice.
    assert_eq!(seen, [0, 0, 1, 1, 2, 2, 2, 2]);
    Ok(())
}

#[test]
fn integrity_page_isolates_a_truncated_committed_batch() -> Result<()> {
    use sweep::{ResultIntegrity, SweepKind};

    let scratch = Scratch::new()?;
    let source = scratch.0.join("fixture.elf");
    fs::write(&source, fixture())?;
    let plan = Plan::create(scratch.0.join("store"), &source)?;
    let audit = |offset, limit| {
        sweep::read_sweep_integrity(
            &plan.root,
            &plan.binary,
            &plan.sweep,
            SweepKind::Native,
            offset,
            limit,
        )
    };
    let pending = audit(0, 1)?;
    assert_eq!(pending.next_offset, Some(1));
    assert_eq!(pending.entries.len(), 1);
    assert_eq!(pending.entries[0].integrity, ResultIntegrity::Pending);
    assert!(pending.entries[0].recorded_status.is_none());
    assert!(pending.entries[0].diagnostic.is_none());

    let results = plan
        .root
        .join("sweeps")
        .join(&plan.binary)
        .join(&plan.sweep)
        .join("results");
    assert_eq!(plan.run(1)?.pending, 2);
    let only_batch: Vec<_> = fs::read_dir(&results)?.collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(only_batch.len(), 1);
    let batch = only_batch[0].path();
    let original = fs::read(&batch)?;
    assert!(original.len() > 1);
    assert_eq!(plan.run(2)?.pending, 0);
    let read_results = || -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        fs::read_dir(&results)?
            .map(|entry| {
                let path = entry?.path();
                Ok((path.clone(), fs::read(path)?))
            })
            .collect()
    };
    let committed = read_results()?;
    assert_eq!(committed.len(), 2);
    let packs = plan.packs()?;
    let rows = plan.rows()?;
    let healthy = audit(0, 3)?;
    assert_eq!(healthy.entries.len(), 3);
    for (index, entry) in healthy.entries.iter().enumerate() {
        assert_eq!(entry.index, index);
        assert_eq!(entry.integrity, ResultIntegrity::Verified);
        assert!(entry.recorded_status.is_some());
        assert!(entry.diagnostic.is_none());
    }

    // This is our temporary store. Remove one byte from only its first batch.
    let shortened = &original[..original.len() - 1];
    fs::write(&batch, shortened)?;
    let damaged = read_results()?;
    assert_eq!(damaged.get(&batch).unwrap(), shortened);
    let focused = audit(0, 1)?;
    assert_eq!(focused.entries.len(), 1);
    let flagged = &focused.entries[0];
    assert_eq!(flagged.index, 0);
    assert_eq!(flagged.integrity, ResultIntegrity::Invalid);
    assert_eq!(flagged.recorded_status, healthy.entries[0].recorded_status);
    assert!(
        flagged
            .diagnostic
            .as_ref()
            .is_some_and(|message| !message.is_empty())
    );

    let others = audit(1, 2)?;
    assert_eq!(others.next_offset, None);
    assert_eq!(others.entries.len(), 2);
    for (index, entry) in (1..=2).zip(&others.entries) {
        assert_eq!(entry.index, index);
        assert_eq!(entry.integrity, ResultIntegrity::Verified);
        assert_eq!(
            entry.recorded_status,
            healthy.entries[index].recorded_status
        );
        assert!(entry.diagnostic.is_none());
    }
    let page = sweep::read_sweep_page(&plan.root, &plan.binary, &plan.sweep, 1, 2)?;
    for (i, entry) in page.entries.into_iter().enumerate() {
        let result = entry
            .result
            .as_ref()
            .context("expected unaffected committed row")?;
        let graph = result
            .graph_artifact_id
            .as_deref()
            .context("missing graph pin")?;
        let decomp = result
            .decompilation_artifact_id
            .as_deref()
            .context("missing semantic pin")?;
        let graph_page = store::read_function_page_artifact(
            &plan.root,
            &plan.binary,
            result.address,
            0,
            1,
            Some(graph),
        )?;
        assert_eq!(graph_page.artifact_id, graph);
        let semantic = zword::decomp_store::read_decompilation_page(
            &plan.root,
            &plan.binary,
            result.address,
            decomp,
            0,
            1,
        )?;
        assert_eq!(semantic.artifact.artifact_id, decomp);
        assert_eq!(serde_json::to_value(entry)?, rows[i + 1]);
    }
    assert_eq!(read_results()?, damaged);
    assert_eq!(plan.packs()?, packs);

    fs::write(&batch, original)?;
    assert_eq!(read_results()?, committed);
    assert_eq!(plan.rows()?, rows);
    assert!(
        audit(0, 3)?
            .entries
            .iter()
            .all(|entry| entry.integrity == ResultIntegrity::Verified)
    );
    Ok(())
}

#[test]
#[ignore = "spawned by killed_claim_owner_does_not_change_committed_sweep_results"]
fn sweep_worker_process() -> Result<()> {
    let Some(root) = env::var_os("ZWORD_SWEEP_TEST_ROOT") else {
        return Ok(());
    };
    let root = PathBuf::from(root);
    let binary = env::var("ZWORD_SWEEP_TEST_BINARY")?;
    let sweep = env::var("ZWORD_SWEEP_TEST_ID")?;
    let checkpoint = env::var_os("ZWORD_SWEEP_TEST_CHECKPOINT");
    let runner = sweep::SweepRunner::open(&root, &binary, &sweep)?;
    let progress = runner.run(1, || {
        if let Some(path) = &checkpoint {
            // The runner holds the authoritative OS file lock at this point.
            fs::write(path, [])?;
            loop {
                thread::park();
            }
        }
        Image::open(&store::open_snapshot(&root, &binary)?)
    })?;
    assert_eq!(progress.processed_this_call, Some(1));
    assert_eq!(progress.pending, 1);
    Ok(())
}

struct Plan {
    root: PathBuf,
    binary: String,
    sweep: String,
    #[cfg(windows)]
    snapshot: PathBuf,
}

impl Plan {
    fn create(root: PathBuf, source: &Path) -> Result<Self> {
        let snapshot = store::snapshot_input(source, &root, 4096)?;
        let prepared =
            sweep::prepare_sweep(&root, &snapshot.binary_id, DiscoveryLimits::default())?;
        assert_eq!(prepared.pending, 3);
        Ok(Self {
            root,
            binary: snapshot.binary_id,
            sweep: prepared.sweep_id,
            #[cfg(windows)]
            snapshot: snapshot.path,
        })
    }

    fn run(&self, limit: usize) -> Result<sweep::SweepProgress> {
        sweep::run_sweep_slice(&self.root, &self.binary, &self.sweep, limit)
    }

    fn rows(&self) -> Result<Vec<Value>> {
        let page = sweep::read_sweep_page(&self.root, &self.binary, &self.sweep, 0, 3)?;
        assert_eq!(page.next_offset, None);
        page.entries
            .into_iter()
            .map(|entry| Ok(serde_json::to_value(entry)?))
            .collect()
    }

    /// The name and bytes of every graph and semantic pack in the store. A
    /// pack held in a batch container is listed under the name and with the
    /// bytes of its own pack file, so stores that group the same packs into
    /// different containers compare equal.
    fn packs(&self) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        let mut packs = BTreeMap::new();
        for pack in store::stored_packs(&self.root, &self.binary, 4096)? {
            let (root, binary, id) = (&self.root, &self.binary, &pack.artifact_id);
            let (kind, bytes) = if pack.graph {
                let bytes = store::export_function_pack(root, binary, pack.address, id, 1 << 24)?;
                ("manifest", bytes)
            } else {
                let bytes = zword::decomp_store::export_decompilation_pack(
                    root,
                    binary,
                    pack.address,
                    id,
                    1 << 24,
                )?;
                ("decompilation", bytes)
            };
            let name = format!("{:016x}/{kind}-{id}.pack", pack.address);
            packs.insert(PathBuf::from(name), bytes);
        }
        Ok(packs)
    }

    fn spawn(&self, checkpoint: Option<&Path>) -> Result<Worker> {
        let mut command = Command::new(env::current_exe()?);
        command
            .args(["--ignored", "--exact", "sweep_worker_process"])
            .env("ZWORD_SWEEP_TEST_ROOT", &self.root)
            .env("ZWORD_SWEEP_TEST_BINARY", &self.binary)
            .env("ZWORD_SWEEP_TEST_ID", &self.sweep)
            .env_remove("ZWORD_SWEEP_TEST_CHECKPOINT");
        if let Some(path) = checkpoint {
            command.env("ZWORD_SWEEP_TEST_CHECKPOINT", path);
        }
        Ok(Worker(command.spawn()?))
    }
}

impl Drop for Plan {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Ok(metadata) = self.snapshot.metadata() {
            let mut permissions = metadata.permissions();
            permissions.set_readonly(false);
            let _ = fs::set_permissions(&self.snapshot, permissions);
        }
    }
}

struct Worker(Child);

impl Worker {
    fn wait_for_checkpoint(&mut self, path: &Path) -> Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        while !path.try_exists()? {
            ensure!(
                self.0.try_wait()?.is_none(),
                "claim owner exited before its checkpoint"
            );
            ensure!(Instant::now() < deadline, "claim owner timed out");
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn wait_for_success(&mut self) -> Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait()? {
                ensure!(status.success(), "sweep worker exited with {status}");
                return Ok(());
            }
            ensure!(Instant::now() < deadline, "sweep worker timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        // Tests of one process run in parallel and may read the same clock
        // value, so a counter keeps their directories apart.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        #[cfg(windows)]
        let parent = PathBuf::from(env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?);
        #[cfg(not(windows))]
        let parent = env::temp_dir();
        let parent = parent
            .canonicalize()
            .context("resolving the scratch parent")?;
        let path = parent.join(format!(
            "zword-recovery-{}-{now}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&path)?;
        #[cfg(windows)]
        zword::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
            &path,
        )?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Vec<u8> {
    // Two sequential call targets, each followed by RET, in one executable segment.
    let code = [
        0xe8, 2, 0, 0, 0, 0xc3, 0xcc, 0xe8, 2, 0, 0, 0, 0xc3, 0xcc, 0xc3,
    ];
    let mut elf = vec![0; 0x100 + code.len()];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1_u16.to_le_bytes());
    elf[64..68].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
    elf[68..72].copy_from_slice(&5_u32.to_le_bytes()); // PF_R | PF_X
    elf[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    elf[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    elf[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[0x100..].copy_from_slice(&code);
    elf
}
