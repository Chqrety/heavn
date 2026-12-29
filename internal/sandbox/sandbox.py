from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

DEFAULT_IMAGE: str = "heavn-sandbox:alpine"
_FORBIDDEN_ROOTS: tuple[str, ...] = ("/proc", "/sys", "/dev")

_SYSCALL_RE: re.Pattern[str] = re.compile(r"^(?:\[pid\s+\d+\]\s+)?([a-zA-Z0-9_]+)\(")
_NET_CONNECT_RE: re.Pattern[str] = re.compile(r"connect\([^)]*(?:AF_INET|AF_INET6)")
_OPEN_WRITE_RE: re.Pattern[str] = re.compile(
    r'open(?:at)?\([^"]*"([^"]+)"[^)]*(?:O_WRONLY|O_RDWR|O_CREAT)'
)
_EXECVE_SHELL_RE: re.Pattern[str] = re.compile(
    r'execve(?:at)?\([^"]*"([^"]*(?:/bin/sh|/bin/bash|/ash|/curl|/wget|/nc|"\s*,\s*\[[^\]]*"(?:sh|bash|ash|curl|wget|nc)"))'
)
_SENSITIVE_READ_RE: re.Pattern[str] = re.compile(
    r'open(?:at)?\([^"]*"([^"]*(?:/etc/shadow|/etc/passwd|\.ssh/|/proc/self/mem)[^"]*)"'
)
_PTRACE_RE: re.Pattern[str] = re.compile(r"\bptrace\(")
_CHMOD_EXEC_RE: re.Pattern[str] = re.compile(r"(?:f?chmod(?:at)?)\([^)]*,\s*0?[0-7]*[1357][0-7]{0,2}\b")
_FORK_RE: re.Pattern[str] = re.compile(r"\b(?:clone|clone3|fork|vfork)\(")


class RuntimeUnavailableError(RuntimeError):
    """Raised when podman/docker or the sandbox image is unavailable."""


@dataclass
class RuntimeInfo:
    Available: bool
    Runtime: str  # "podman" | "docker" | "none"
    Image: str
    ImageReady: bool


@dataclass
class Behavior:
    RuleID: str
    Category: str
    Severity: str
    Points: int
    Syscall: str
    Description: str

    def to_dict(self) -> dict[str, object]:
        return {
            "ruleId": self.RuleID,
            "category": self.Category,
            "severity": self.Severity,
            "points": self.Points,
            "syscall": self.Syscall,
            "description": self.Description,
        }


@dataclass
class SandboxResult:
    FilePath: str
    SHA256: str
    Runtime: str
    DurationMs: int
    TimedOut: bool
    ExitCode: int
    RiskScore: int
    Verdict: str
    Behaviors: list[Behavior] = field(default_factory=list)
    RawSyscallCount: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "filePath": self.FilePath,
            "sha256": self.SHA256,
            "runtime": self.Runtime,
            "durationMs": self.DurationMs,
            "timedOut": self.TimedOut,
            "exitCode": self.ExitCode,
            "riskScore": self.RiskScore,
            "verdict": self.Verdict,
            "behaviors": [b.to_dict() for b in self.Behaviors],
            "rawSyscallCount": self.RawSyscallCount,
        }


def _isForbidden(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm == root or norm.startswith(root + "/") for root in _FORBIDDEN_ROOTS)


def DetectRuntime(image: str = DEFAULT_IMAGE) -> RuntimeInfo:
    """Detects podman -> docker -> none and checks sandbox image readiness."""
    runtime = "none"
    for candidate in ("podman", "docker"):
        if shutil.which(candidate) is not None:
            runtime = candidate
            break

    if runtime == "none":
        return RuntimeInfo(Available=False, Runtime="none", Image=image, ImageReady=False)

    check_cmd = (
        [runtime, "image", "exists", image]
        if runtime == "podman"
        else [runtime, "image", "inspect", image]
    )
    try:
        res = subprocess.run(check_cmd, capture_output=True, timeout=5)
        ready = res.returncode == 0
    except Exception:
        ready = False

    return RuntimeInfo(Available=ready, Runtime=runtime, Image=image, ImageReady=ready)


def ParseStrace(output: str, timed_out: bool = False) -> tuple[int, str, list[Behavior], int]:
    """Parses strace output according to the 8 deterministic rules in CONTRACTS.md 4.2."""
    seen: set[str] = set()
    behaviors: list[Behavior] = []
    raw_syscalls = 0
    saw_initial_exec = False

    def add_rule(rule_id: str, cat: str, sev: str, pts: int, syscall: str, desc: str) -> None:
        if rule_id in seen:
            return
        seen.add(rule_id)
        behaviors.append(
            Behavior(
                RuleID=rule_id,
                Category=cat,
                Severity=sev,
                Points=pts,
                Syscall=syscall,
                Description=desc,
            )
        )

    for line in output.splitlines():
        m_sys = _SYSCALL_RE.match(line.strip())
        if m_sys:
            raw_syscalls += 1
            if m_sys.group(1) in ("execve", "execveat") and not saw_initial_exec:
                saw_initial_exec = True
                continue

        if _NET_CONNECT_RE.search(line):
            add_rule(
                "SBX_NET_CONNECT",
                "network",
                "high",
                35,
                "connect",
                "Mencoba membuka koneksi jaringan keluar (AF_INET/AF_INET6).",
            )

        m_write = _OPEN_WRITE_RE.search(line)
        if m_write:
            target = m_write.group(1)
            if not target.startswith("/tmp/") and target != "/dev/null":
                add_rule(
                    "SBX_SYSTEM_WRITE_ATTEMPT",
                    "filesystem",
                    "high",
                    30,
                    "openat",
                    "Mencoba menulis atau memodifikasi file di luar /tmp.",
                )

        if saw_initial_exec and _EXECVE_SHELL_RE.search(line):
            add_rule(
                "SBX_EXEC_SHELL",
                "process",
                "high",
                25,
                "execve",
                "Menjalankan shell atau utilitas jaringan sebagai proses anak.",
            )

        if _SENSITIVE_READ_RE.search(line):
            add_rule(
                "SBX_SENSITIVE_READ",
                "filesystem",
                "high",
                25,
                "openat",
                "Mencoba membaca berkas kredensial atau memori sensitif sistem.",
            )

        if _PTRACE_RE.search(line):
            add_rule(
                "SBX_ANTI_DEBUG_OR_PTRACE",
                "evasion",
                "high",
                25,
                "ptrace",
                "Melakukan panggilan `ptrace` (indikasi anti-debug atau injeksi proses).",
            )

        if _CHMOD_EXEC_RE.search(line):
            add_rule(
                "SBX_CHMOD_EXEC",
                "filesystem",
                "medium",
                20,
                "chmod",
                "Mencoba mengubah izin file menjadi executable (`+x`).",
            )

        if _FORK_RE.search(line):
            add_rule(
                "SBX_PROCESS_FORK",
                "process",
                "medium",
                15,
                "clone",
                "Membuat proses anak (child process) di dalam sandbox.",
            )

    if timed_out:
        add_rule(
            "SBX_TIMEOUT_KILL",
            "execution",
            "medium",
            20,
            "timeout",
            "Eksekusi melewati batas waktu dan dihentikan paksa (indikasi hang/loop).",
        )

    score = min(100, sum(b.Points for b in behaviors))
    if score >= 60:
        verdict = "MALICIOUS"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return score, verdict, behaviors, raw_syscalls


def BuildContainerArgs(
    runtime: str,
    image: str,
    host_file: str,
    container_name: str,
    is_elf: bool,
) -> list[str]:
    """Builds the hardened container run command with all mandatory AGENTS.md isolation flags."""
    target_cmd = ["/sample/target"] if is_elf else ["/bin/sh", "/sample/target"]
    return [
        runtime,
        "run",
        "--rm",
        f"--name={container_name}",
        "--network=none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=32m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=128m",
        "--cpus=0.5",
        "--pids-limit=64",
        "-v",
        f"{host_file}:/sample/target:ro",
        image,
        "strace",
        "-f",
        "-e",
        "trace=process,network,file,desc",
        *target_cmd,
    ]


def AnalyzeFile(
    file_path: str,
    timeout_sec: int = 10,
    image: str = DEFAULT_IMAGE,
    runtime_info: RuntimeInfo | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
) -> SandboxResult:
    """Executes file_path inside an isolated Alpine+strace container and scores behaviors."""
    norm_path = os.path.normpath(file_path)
    if not os.path.isabs(norm_path) or _isForbidden(norm_path):
        raise ValueError("Path target tidak valid atau berada di direktori terlarang.")

    st = os.lstat(norm_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("Target analisis harus berupa file reguler.")

    clamped_timeout = max(1, min(15, int(timeout_sec)))
    info = runtime_info if runtime_info is not None else DetectRuntime(image)
    if not info.Available or info.Runtime == "none" or not info.ImageReady:
        raise RuntimeUnavailableError("Runtime container atau image sandbox tidak tersedia.")

    with open(norm_path, "rb") as fh:
        data = fh.read()
    sha256 = hashlib.sha256(data).hexdigest()
    is_elf = data.startswith(b"\x7fELF")

    container_name = f"heavn-sbx-{uuid.uuid4().hex[:12]}"
    cmd = BuildContainerArgs(info.Runtime, info.Image, norm_path, container_name, is_elf)
    run_fn = runner if runner is not None else subprocess.run

    start = time.monotonic()
    timed_out = False
    exit_code = -1
    trace_bytes = b""

    try:
        proc = run_fn(cmd, capture_output=True, timeout=clamped_timeout)
        exit_code = proc.returncode
        trace_bytes = proc.stderr or b""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        trace_bytes = exc.stderr or b""
        try:
            _ = subprocess.run([info.Runtime, "rm", "-f", container_name], capture_output=True, timeout=5)
        except Exception:
            pass

    duration_ms = int((time.monotonic() - start) * 1000)
    trace_text = trace_bytes.decode("utf-8", errors="replace")
    score, verdict, behaviors, raw_count = ParseStrace(trace_text, timed_out=timed_out)

    return SandboxResult(
        FilePath=norm_path,
        SHA256=sha256,
        Runtime=info.Runtime,
        DurationMs=duration_ms,
        TimedOut=timed_out,
        ExitCode=exit_code,
        RiskScore=score,
        Verdict=verdict,
        Behaviors=behaviors,
        RawSyscallCount=raw_count,
    )
