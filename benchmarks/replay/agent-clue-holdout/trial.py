"""Shared trial, resource, scoring and summary machinery for cold MCP agent tasks.

Each trial starts a fresh Codex client and a fresh stock MCP server (Zword or
Borer) in WSL, samples the server's process tree, and scores the final answer
against an oracle. `holdout.py` supplies the tasks, prompts and schemas.

`score_turn` reads an oracle answer whose integer fields must match exactly and
whose two hexadecimal string fields, `helper_address` and
`failure_payload_value`, must parse to the expected numbers. Callers with other
hexadecimal fields adapt them (see `holdout.score_turn`).
"""

from decimal import Decimal
import json
import math
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "agent-cold-gate"))
from gate import Client  # noqa: E402
from model_gate import run_agent  # noqa: E402
sys.path.insert(0, str(HERE.parent / "real-agent-peer"))
from bench import byte_witnesses  # noqa: E402


def median_interval(ratios):
    """Exact two-sided sign interval with at least 95% coverage under independence."""
    ordered = sorted(ratios)
    n = len(ordered)
    tail = 0
    for rank in range(n // 2):
        tail += math.comb(n, rank)
        if 40 * tail > 2 ** n:
            return ordered[rank - 1], ordered[n - rank]
    raise ValueError("too few observations for the median interval")


def p95(values):
    return sorted(values)[(95 * len(values) + 99) // 100 - 1]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, default=str) + "\n", encoding="utf-8")


def strict(properties):
    return {"type": "object", "properties": properties,
            "required": list(properties), "additionalProperties": False}


def normalized_citation(row):
    if not isinstance(row, dict):
        raise ValueError("citation is not an object")
    return int(row["address"], 16), bytes.fromhex(row["bytes"])


def score_turn(events, final, oracle, exit_code, resource):
    started, completed = {}, {}
    complete, outside, usage = False, False, None
    approval_errors = []
    for event in events:
        kind = event.get("type")
        if kind in {"item.started", "item.completed"}:
            item = event.get("item", {})
            if item.get("type") == "mcp_tool_call":
                error = item.get("error")
                if (kind == "item.completed" and item.get("status") == "failed"
                        and isinstance(error, dict)
                        and re.search(r"approval|auto.?review|reject|denied",
                                      str(error.get("message", "")), re.I)):
                    approval_errors.append(str(error["message"])[:500])
                if item.get("server") != "subject":
                    outside = True
                else:
                    started[item.get("id")] = item.get("tool")
                    if kind == "item.completed" and item.get("status") == "completed":
                        completed[item.get("id")] = item.get("result")
            elif item.get("type") in {"command_execution", "file_change", "web_search",
                                      "collab_agent_tool_call", "dynamic_tool_call"}:
                outside = True
        elif kind == "turn.completed":
            complete, usage = True, event.get("usage")
    tokens = None
    names = ("input_tokens", "cached_input_tokens", "output_tokens")
    if isinstance(usage, dict) and all(type(usage.get(key)) is int and usage[key] >= 0
                                       for key in names):
        if usage["cached_input_tokens"] <= usage["input_tokens"]:
            tokens = {key: usage[key] for key in names}
    expected = oracle["answer"]
    expected_citations = {name: normalized_citation(row)
                          for name, row in expected["citations"].items()}
    semantic = False
    cited = False
    if isinstance(final, dict):
        numeric_names = [name for name, value in expected.items() if type(value) is int]
        semantic = (final.keys() == expected.keys()
                    and all(type(final.get(name)) is int and final[name] == expected[name]
                        for name in numeric_names)
                    and isinstance(final.get("helper_address"), str)
                    and int_or_none(final["helper_address"]) == int(expected["helper_address"], 16)
                    and isinstance(final.get("failure_payload_value"), str)
                    and int_or_none(final["failure_payload_value"]) ==
                    int(expected["failure_payload_value"], 16))
        try:
            cited = (final["citations"].keys() == expected_citations.keys()
                     and all(normalized_citation(final["citations"][name]) == value
                             for name, value in expected_citations.items()))
        except (AttributeError, KeyError, TypeError, ValueError):
            cited = False
    observed = {pair for reply in completed.values() for pair in byte_witnesses(reply)}
    evidence = set(expected_citations.values()) <= observed
    if approval_errors:
        failure = "approval_rejected"
    elif exit_code is None:
        failure = "cli_timeout"
    elif exit_code != 0:
        failure = "cli_failed"
    elif outside:
        failure = "outside_subject_mcp"
    elif not complete:
        failure = "turn_incomplete"
    elif not semantic or not cited:
        failure = "wrong_or_missing_answer"
    elif not evidence:
        failure = "missing_original_byte_mcp_evidence"
    elif tokens is None:
        failure = "missing_provider_usage"
    elif resource.get("peak_rss_kib") is None:
        failure = "missing_server_resource_receipt"
    elif resource.get("procfs_probe", {}).get("tree_size_limit_reached"):
        failure = "process_tree_limit_reached"
    elif (resource.get("procfs_probe", {}).get("child_pids_seen")
          and resource.get("peak_rss_source") != "procfs_tree_vmrss"):
        failure = "incomplete_process_tree_resource"
    else:
        failure = None
    return {
        "correct": failure is None,
        "failure": failure,
        "semantic_correct": semantic,
        "citations_correct": cited,
        "original_bytes_in_successful_subject_replies": evidence,
        "mcp_tool_calls": len(started),
        "tools": list(started.values()),
        "tokens": tokens,
        "approval_errors": approval_errors,
        "server_resource": resource,
    }


def int_or_none(value):
    try:
        return int(value, 16) if isinstance(value, str) else None
    except ValueError:
        return None


def winpath(path):
    return subprocess.check_output(["wslpath", "-w", str(path)], text=True).strip()


def validate_agent_sandbox(sandbox, live):
    # Both stock servers persist their first imported/indexed state. Codex
    # rejects those MCP calls before execution in its read-only sandbox.
    if live and sandbox != "workspace-write":
        raise ValueError("live stock MCP imports require workspace-write for both arms")


def server_override(args, arm, fixture, state, resource):
    exe = args.zword if arm == "zword" else args.borer
    environment = [f"XDG_{name}_HOME={state / name.lower()}"
                   for name in ("CACHE", "CONFIG", "DATA", "STATE")]
    for name in ("cache", "config", "data", "state"):
        (state / name).mkdir(parents=True, exist_ok=True)
    if arm == "borer":
        environment.append("BORER_NO_UPDATE_CHECK=1")
        options = []
    else:
        options = ["--tools", "compact", "--store", str(state / "store"),
                   "--import-root", str(fixture.parent)]
    command = ["-d", args.distro, "--exec", "/usr/bin/time", "-v", "-o", str(resource),
               "env", "--", *environment, "taskset", "-c", str(args.cpu), exe, *options]
    return "mcp_servers={subject={command=\"wsl.exe\",args=" + json.dumps(command) + "}}"


def _memory_kib(status, field):
    match = re.search(rf"^{re.escape(field)}:\s*(\d+)\s+kB$", status, re.MULTILINE)
    return int(match[1]) if match else None


def _process_cpu_ticks(stat):
    try:
        fields = stat.rsplit(")", 1)[1].split()
        start, user, system = (int(fields[index]) for index in (19, 11, 12))
        if min(start, user, system) < 0:
            return None
        return start, user, system
    except (IndexError, ValueError):
        return None


class ServerRssProbe:
    """Sample aggregate current RSS of an MCP server and its descendants.

    Codex can kill `/usr/bin/time` before it writes an exit report. The driver
    therefore identifies the server by executable and per-trial XDG state,
    then walks `/proc/PID/task/*/children` (the children of every thread, not
    only the main one) at a fixed interval. Each sample sums current VmRSS,
    never independent per-process VmHWM peaks.
    """

    MAX_TREE_PROCESSES = 256
    MAX_THREADS_PER_PROCESS = 1024

    def __init__(self, executable, state, proc_root=Path("/proc"), interval=0.05):
        self.executable = str(Path(executable).resolve())
        self.marker = ("XDG_STATE_HOME=" + str(state / "state")).encode()
        self.proc_root = proc_root
        self.interval = interval
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.pid = None
        self.peak_tree_rss_kib = None
        self.main_peak_hwm_kib = None
        self.samples = 0
        self.complete_samples = 0
        self.incomplete_samples = 0
        self.first_seen_ms = None
        self.child_pids_seen = set()
        self.max_tree_processes = 0
        self.tree_size_limit_reached = False
        self.cpu_tick_hz = os.sysconf("SC_CLK_TCK")
        self.cpu_ticks_by_process = {}
        self.cpu_complete_samples = 0
        self.cpu_incomplete_samples = 0
        self.started = time.monotonic()

    def _matches(self, candidate):
        try:
            return (str((candidate / "exe").resolve()) == self.executable
                    and self.marker in (candidate / "environ").read_bytes().split(b"\0"))
        except OSError:
            return False

    def _parent_pid(self, pid):
        try:
            stat = (self.proc_root / str(pid) / "stat").read_text()
            return int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            return None

    def _find_pid(self):
        matches = []
        for candidate in self.proc_root.iterdir():
            if candidate.name.isdecimal() and self._matches(candidate):
                matches.append(int(candidate.name))
        if not matches:
            return None
        matched = set(matches)
        roots = [pid for pid in matches if self._parent_pid(pid) not in matched]
        return min(roots or matches)

    def _children(self, pid):
        """Child PIDs of every thread of `pid`, and whether all were read.

        `/proc/PID/task/TID/children` lists only the children that thread
        forked. zword-mcp spawns its isolation workers from dedicated
        `zword-worker-{slot}` threads, so the main thread's file alone
        misses them. Threads are bounded like processes."""
        try:
            tasks = sorted((entry.name for entry in (self.proc_root / str(pid) / "task").iterdir()
                            if entry.name.isdecimal()), key=int)
        except OSError:
            return [], False
        complete = True
        if len(tasks) > self.MAX_THREADS_PER_PROCESS:
            self.tree_size_limit_reached = True
            tasks = tasks[:self.MAX_THREADS_PER_PROCESS]
            complete = False
        children = []
        for task in tasks:
            try:
                children.extend((self.proc_root / str(pid) / "task" / task
                                 / "children").read_text().split())
            except FileNotFoundError:
                # The thread exited between listing and reading.
                continue
            except OSError:
                complete = False
        return children, complete

    def _tree_pids(self, root):
        pending = [root]
        visited = set()
        complete = True
        while pending:
            pid = pending.pop()
            if pid in visited:
                continue
            if len(visited) >= self.MAX_TREE_PROCESSES:
                self.tree_size_limit_reached = True
                return visited, False
            visited.add(pid)
            children, read = self._children(pid)
            complete = complete and read
            for child in children:
                try:
                    child_pid = int(child)
                except ValueError:
                    complete = False
                    continue
                self.child_pids_seen.add(child_pid)
                pending.append(child_pid)
        return visited, complete

    def sample_once(self):
        if self.pid is None:
            self.pid = self._find_pid()
        if self.pid is None:
            return
        if not self._matches(self.proc_root / str(self.pid)):
            self.pid = None
            return
        tree, complete = self._tree_pids(self.pid)
        self.max_tree_processes = max(self.max_tree_processes, len(tree))
        current_rss = 0
        cpu_complete = complete
        for pid in tree:
            try:
                status = (self.proc_root / str(pid) / "status").read_text()
            except OSError:
                complete = False
                cpu_complete = False
                continue
            rss = _memory_kib(status, "VmRSS")
            if rss is None:
                complete = False
            else:
                current_rss += rss
            if pid == self.pid:
                high_water = _memory_kib(status, "VmHWM")
                if high_water is not None:
                    self.main_peak_hwm_kib = max(self.main_peak_hwm_kib or 0, high_water)
            try:
                ticks = _process_cpu_ticks((self.proc_root / str(pid) / "stat").read_text())
            except OSError:
                ticks = None
            if ticks is None:
                cpu_complete = False
            else:
                start, user, system = ticks
                key = (pid, start)
                before = self.cpu_ticks_by_process.get(key, (0, 0))
                self.cpu_ticks_by_process[key] = (max(before[0], user),
                                                  max(before[1], system))
        self.samples += 1
        if self.first_seen_ms is None:
            self.first_seen_ms = round((time.monotonic() - self.started) * 1000, 3)
        if complete:
            self.complete_samples += 1
            self.peak_tree_rss_kib = max(self.peak_tree_rss_kib or 0, current_rss)
        else:
            self.incomplete_samples += 1
        if cpu_complete:
            self.cpu_complete_samples += 1
        else:
            self.cpu_incomplete_samples += 1

    def _run(self):
        while not self.stop_event.is_set():
            self.sample_once()
            self.stop_event.wait(self.interval)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread.ident is not None:
            self.thread.join(timeout=2)
            if self.thread.is_alive():
                return {"probe_stop_status": "join_timeout",
                        "peak_tree_rss_kib": None,
                        "cpu_user_seconds_lower_bound": None,
                        "cpu_system_seconds_lower_bound": None,
                        "complete_samples": 0,
                        "tree_size_limit_reached": True}
        user_ticks = sum(value[0] for value in self.cpu_ticks_by_process.values())
        system_ticks = sum(value[1] for value in self.cpu_ticks_by_process.values())
        cpu_observed = bool(self.cpu_ticks_by_process)
        return {"probe_stop_status": ("complete" if self.thread.ident is not None
                                      else "manual_sample"),
                "peak_tree_rss_kib": self.peak_tree_rss_kib,
                "main_peak_hwm_kib": self.main_peak_hwm_kib,
                "samples": self.samples,
                "complete_samples": self.complete_samples,
                "incomplete_samples": self.incomplete_samples,
                "first_seen_ms": self.first_seen_ms,
                "poll_interval_ms": round(self.interval * 1000),
                "child_pids_seen": sorted(self.child_pids_seen),
                "max_tree_processes": self.max_tree_processes,
                "tree_size_limit_reached": self.tree_size_limit_reached,
                "cpu_user_seconds_lower_bound": (user_ticks / self.cpu_tick_hz
                                                 if cpu_observed else None),
                "cpu_system_seconds_lower_bound": (system_ticks / self.cpu_tick_hz
                                                   if cpu_observed else None),
                "cpu_tick_hz": self.cpu_tick_hz,
                "cpu_processes_seen": len(self.cpu_ticks_by_process),
                "cpu_complete_samples": self.cpu_complete_samples,
                "cpu_incomplete_samples": self.cpu_incomplete_samples}


def read_resource(path, probe=None):
    text = path.read_text(errors="replace") if path.is_file() else ""
    def number(pattern, cast):
        match = re.search(pattern, text, re.MULTILINE)
        return cast(match[1]) if match else None
    time_peak = number(r"^\s*Maximum resident set size \(kbytes\):\s*(\d+)", int)
    probe = probe or {}
    probe_peak = probe.get("peak_tree_rss_kib")
    if (probe_peak is not None and probe.get("complete_samples", 0) > 0
            and not probe.get("tree_size_limit_reached")):
        peak, source = probe_peak, "procfs_tree_vmrss"
    elif time_peak is not None:
        peak, source = time_peak, "gnu_time"
    else:
        peak, source = None, None
    gnu_user = number(r"^\s*User time \(seconds\):\s*([0-9.]+)", float)
    gnu_system = number(r"^\s*System time \(seconds\):\s*([0-9.]+)", float)
    cpu_source = ("gnu_time" if gnu_user is not None and gnu_system is not None
                  else "gnu_time_partial" if gnu_user is not None or gnu_system is not None
                  else None)
    sampled_user = probe.get("cpu_user_seconds_lower_bound")
    sampled_system = probe.get("cpu_system_seconds_lower_bound")
    sampled_source = ("procfs_sampled_tree_lower_bound"
                      if sampled_user is not None and sampled_system is not None
                      and probe.get("probe_stop_status") != "join_timeout" else None)
    return {"peak_rss_kib": peak, "peak_rss_source": source,
            "procfs_probe": probe, "gnu_time_peak_rss_kib": time_peak,
            "user_seconds": gnu_user, "system_seconds": gnu_system,
            "cpu_source": cpu_source,
            "sampled_user_seconds_lower_bound": sampled_user,
            "sampled_system_seconds_lower_bound": sampled_system,
            "sampled_cpu_source": sampled_source}


def run_trial(args, arm, fixture, task, oracle, output, state):
    output.mkdir()
    state.mkdir()
    resource = state / "time.txt"
    final_path = output / "final.json"
    # --approve-for-me selects workspace-write and is mutually exclusive with
    # the separate --sandbox flag in this Codex CLI version.
    command = [args.codex, "exec", "--json", "--ephemeral", "--skip-git-repo-check",
               "--approve-for-me", "--model", args.model,
               "-c", f"model_reasoning_effort={json.dumps(args.effort)}",
               "-c", server_override(args, arm, fixture, state, resource),
               "-C", winpath(output), "--output-schema", winpath(task["schema"]),
               "--output-last-message", winpath(final_path), task["prompt"]]
    probe = ServerRssProbe(args.zword if arm == "zword" else args.borer, state)
    probe.start()
    try:
        exit_code, wall_ms, timings, event_lines = run_agent(command, output, args.timeout)
    finally:
        observed_resource = probe.stop()
        write_json(output / "server-rss-probe.json", observed_resource)
    try:
        events = [json.loads(line) for line in event_lines if line]
        final = json.loads(final_path.read_bytes()) if final_path.is_file() else None
        score = score_turn(events, final, oracle, exit_code,
                           read_resource(resource, observed_resource))
    except (UnicodeError, ValueError, KeyError, TypeError) as error:
        score = {"correct": False, "failure": "invalid_cli_receipt", "detail": str(error)}
    return {"arm": arm, "process_wall_ms": wall_ms, "exit_code": exit_code,
            **timings, **score}


def summarize(rows, pairs):
    arms = {arm: [row for row in rows if row["arm"] == arm]
            for arm in ("zword", "borer")}
    report = {arm: {"qualified": sum(row["correct"] for row in data), "attempted": len(data)}
              for arm, data in arms.items()}
    if not all(row["correct"] for row in rows) or len(rows) != pairs * 2:
        report["paired_speed_score"] = "unranked"
        return report
    sources = {row["server_resource"].get("peak_rss_source") for row in rows}
    if len(sources) != 1 or None in sources:
        report["paired_speed_score"] = "unranked"
        report["resource_sources"] = sorted(str(source) for source in sources)
        return report
    report["peak_rss_source"] = next(iter(sources))
    for arm, data in arms.items():
        report[arm].update({
            "median_turn_ms": median(row["process_to_turn_completed_ms"] for row in data),
            "p95_turn_ms": str(p95([Decimal(str(row["process_to_turn_completed_ms"]))
                                 for row in data])),
            "median_calls": median(row["mcp_tool_calls"] for row in data),
            "median_peak_rss_kib": median(row["server_resource"]["peak_rss_kib"]
                                          for row in data),
            "median_provider_tokens": median(row["tokens"]["input_tokens"]
                                             + row["tokens"]["output_tokens"] for row in data),
        })
    cpu_sources = {row["server_resource"].get("cpu_source") for row in rows}
    sampled_sources = {row["server_resource"].get("sampled_cpu_source") for row in rows}
    if (cpu_sources == {"gnu_time"} and
            all(row["server_resource"].get(field) is not None for row in rows
                for field in ("user_seconds", "system_seconds"))):
        report["cpu_source"] = "gnu_time"
        report["cpu_comparison"] = "comparable"
        for arm, data in arms.items():
            report[arm]["median_server_cpu_seconds"] = median(
                row["server_resource"]["user_seconds"] +
                row["server_resource"]["system_seconds"] for row in data)
    elif sampled_sources == {"procfs_sampled_tree_lower_bound"}:
        report["cpu_source"] = "procfs_sampled_tree_lower_bound"
        report["cpu_comparison"] = "diagnostic_lower_bound"
        for arm, data in arms.items():
            report[arm]["median_sampled_server_cpu_seconds_lower_bound"] = median(
                row["server_resource"]["sampled_user_seconds_lower_bound"] +
                row["server_resource"]["sampled_system_seconds_lower_bound"]
                for row in data)
    else:
        report["cpu_comparison"] = "unranked"
        report["cpu_sources"] = sorted(str(source) for source in cpu_sources)
        report["sampled_cpu_sources"] = sorted(str(source) for source in sampled_sources)
    indexed = {(row["pair"], row["arm"]): row for row in rows}
    ratios = [Decimal(str(indexed[n, "zword"]["process_to_turn_completed_ms"])) /
              Decimal(str(indexed[n, "borer"]["process_to_turn_completed_ms"]))
              for n in range(1, pairs + 1)]
    report["zword_faster_pairs"] = sum(ratio < 1 for ratio in ratios)
    report["median_paired_ratio"] = str(median(ratios))
    report["median_paired_95_interval"] = ([str(x) for x in median_interval(ratios)]
                                            if pairs >= 40 else None)
    report["paired_speed_score"] = ("pass" if pairs >= 40
                                    and median(ratios) <= Decimal("0.90")
                                    and median_interval(ratios)[1] < 1
                                    and Decimal(report["zword"]["p95_turn_ms"])
                                    <= Decimal(report["borer"]["p95_turn_ms"])
                                    and report["zword"]["median_peak_rss_kib"]
                                    <= 1.1 * report["borer"]["median_peak_rss_kib"]
                                    and report["zword"]["median_provider_tokens"]
                                    <= 1.1 * report["borer"]["median_provider_tokens"]
                                    else "pilot" if pairs < 40 else "fail")
    return report
