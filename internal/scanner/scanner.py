from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field

MAX_FILE_SIZE: int = 100 * 1024 * 1024  # 100 MB
FORBIDDEN_ROOTS: tuple[str, ...] = ("/proc", "/sys", "/dev")

_NON_BIN_EXTS: frozenset[str] = frozenset(
    {".txt", ".log", ".md", ".jpg", ".png", ".pdf", ".doc"}
)
_COMPRESSED_OR_MEDIA_EXTS: frozenset[str] = frozenset(
    {".zip", ".gz", ".tar", ".xz", ".7z", ".png", ".jpg", ".jpeg", ".webp", ".pdf", ".woff2"}
)

_RISKY_SCRIPT_RE: re.Pattern[str] = re.compile(
    r"(?:eval\s*\(\s*base64|curl\b[^\n|]*\|\s*sh\b|wget\b[^\n|]*\|\s*bash\b|python[23]?\s+-c\b|nc\s+-e\b|/dev/tcp/)",
    re.IGNORECASE,
)
_PERSISTENCE_PATHS: tuple[str, ...] = (
    "/etc/cron",
    "/etc/systemd/system",
    ".bashrc",
    ".profile",
    "/etc/ld.so.preload",
)


@dataclass(frozen=True)
class SignatureRule:
    """Detection rule passed into Scanner without importing internal/db."""

    ID: str
    Name: str
    Type: str  # "hash" | "pattern"
    Value: str
    Severity: str


@dataclass
class Finding:
    """Matches finding payload in CONTRACTS.md 3.4."""

    FilePath: str
    FileName: str
    FileSize: int
    SHA256: str
    ThreatName: str
    DetectionMethod: str  # "hash" | "pattern" | "heuristic"
    Severity: str
    Score: int
    Verdict: str  # "SAFE" | "SUSPICIOUS" | "MALICIOUS"
    Reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "filePath": self.FilePath,
            "fileName": self.FileName,
            "fileSize": self.FileSize,
            "sha256": self.SHA256,
            "threatName": self.ThreatName,
            "detectionMethod": self.DetectionMethod,
            "severity": self.Severity,
            "score": self.Score,
            "verdict": self.Verdict,
            "reasons": list(self.Reasons),
        }


@dataclass
class ProgressSnapshot:
    TotalFiles: int
    ScannedFiles: int
    SkippedFiles: int
    InfectedCount: int
    Percent: int
    CurrentFile: str
    ElapsedMs: int


@dataclass
class ScanResult:
    Status: str  # "completed" | "cancelled" | "error"
    TotalFiles: int
    ScannedFiles: int
    SkippedFiles: int
    InfectedCount: int
    ElapsedMs: int
    Findings: list[Finding] = field(default_factory=list)
    ErrorMessage: str = ""


def _isForbiddenPath(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm == root or norm.startswith(root + "/") for root in FORBIDDEN_ROOTS)


def computeEntropy(data: bytes) -> float:
    """Computes Shannon entropy (0.0 - 8.0) of a byte buffer."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def evaluateHeuristics(
    file_path: str,
    file_name: str,
    file_size: int,
    mode: int,
    data: bytes,
) -> tuple[int, str, str, list[str]]:
    """Evaluates the 5 deterministic static heuristic rules in CONTRACTS.md 4.1."""
    score = 0
    reasons: list[str] = []
    ext = os.path.splitext(file_name)[1].lower()
    has_exec_header = data.startswith(b"\x7fELF") or data.startswith(b"#!")

    if ext in _NON_BIN_EXTS and has_exec_header:
        score += 45
        reasons.append("Ketidakcocokan ekstensi dengan magic bytes eksekusi (ELF/shebang)")

    if file_size >= 512 and ext not in _COMPRESSED_OR_MEDIA_EXTS:
        if computeEntropy(data) >= 7.2:
            score += 30
            reasons.append("Entropi Shannon tinggi (>= 7.2), indikasi obfuscation/packing")

    text = data.decode("utf-8", errors="ignore")
    if _RISKY_SCRIPT_RE.search(text):
        score += 30
        reasons.append("Pola skrip berisiko (eksekusi shell/payload dinamis)")

    if any(p in text for p in _PERSISTENCE_PATHS):
        score += 25
        reasons.append("Referensi jalur persistensi sistem Linux")

    if file_name.startswith(".") and (bool(mode & stat.S_IXUSR) or bool(mode & 0o111) or has_exec_header):
        score += 15
        reasons.append("File tersembunyi memiliki izin/header eksekusi")

    score = min(100, score)
    if score >= 70:
        return score, "MALICIOUS", "critical", reasons
    if score >= 30:
        sev = "high" if score >= 50 else "medium"
        return score, "SUSPICIOUS", sev, reasons
    return score, "SAFE", "low", reasons


class Scanner:
    """Concurrent static file scanner with hash, regex, and heuristic layers."""

    def __init__(
        self,
        rules: list[SignatureRule] | None = None,
        max_workers: int = 4,
    ) -> None:
        self._hash_rules: dict[str, SignatureRule] = {}
        self._pattern_rules: list[tuple[SignatureRule, re.Pattern[str]]] = []
        self._max_workers: int = max(1, max_workers)

        for rule in rules or []:
            if rule.Type == "hash":
                self._hash_rules[rule.Value.lower()] = rule
            elif rule.Type == "pattern":
                try:
                    compiled = re.compile(rule.Value)
                except re.error:
                    continue
                self._pattern_rules.append((rule, compiled))

    def _scanFile(self, file_path: str, cancel_event: threading.Event) -> tuple[bool, Finding | None]:
        if cancel_event.is_set():
            return False, None

        try:
            st = os.lstat(file_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return False, None
            if st.st_size > MAX_FILE_SIZE:
                return False, None
            with open(file_path, "rb") as fh:
                data = fh.read()
        except OSError:
            return False, None

        sha256 = hashlib.sha256(data).hexdigest()
        file_name = os.path.basename(file_path)

        hash_hit = self._hash_rules.get(sha256)
        if hash_hit is not None:
            return True, Finding(
                FilePath=file_path,
                FileName=file_name,
                FileSize=st.st_size,
                SHA256=sha256,
                ThreatName=hash_hit.Name,
                DetectionMethod="hash",
                Severity=hash_hit.Severity or "critical",
                Score=100,
                Verdict="MALICIOUS",
                Reasons=[f"Kecocokan hash SHA-256 ({hash_hit.ID})"],
            )

        text = data.decode("utf-8", errors="ignore")
        for pat_rule, regex in self._pattern_rules:
            if cancel_event.is_set():
                return False, None
            if regex.search(text):
                return True, Finding(
                    FilePath=file_path,
                    FileName=file_name,
                    FileSize=st.st_size,
                    SHA256=sha256,
                    ThreatName=pat_rule.Name,
                    DetectionMethod="pattern",
                    Severity=pat_rule.Severity or "high",
                    Score=100,
                    Verdict="MALICIOUS",
                    Reasons=[f"Kecocokan pola regex ({pat_rule.ID})"],
                )

        score, verdict, severity, reasons = evaluateHeuristics(
            file_path, file_name, st.st_size, st.st_mode, data
        )
        if verdict != "SAFE":
            return True, Finding(
                FilePath=file_path,
                FileName=file_name,
                FileSize=st.st_size,
                SHA256=sha256,
                ThreatName="Heuristic.SuspiciousFile" if verdict == "SUSPICIOUS" else "Heuristic.MaliciousFile",
                DetectionMethod="heuristic",
                Severity=severity,
                Score=score,
                Verdict=verdict,
                Reasons=reasons,
            )

        return True, None

    def Scan(
        self,
        target_path: str,
        cancel_event: threading.Event | None = None,
        on_progress: Callable[[ProgressSnapshot], None] | None = None,
    ) -> ScanResult:
        start = time.monotonic()
        ev = cancel_event or threading.Event()
        norm_target = os.path.normpath(target_path)

        if _isForbiddenPath(norm_target) or not os.path.isdir(norm_target):
            return ScanResult(
                Status="error",
                TotalFiles=0,
                ScannedFiles=0,
                SkippedFiles=0,
                InfectedCount=0,
                ElapsedMs=int((time.monotonic() - start) * 1000),
                ErrorMessage="Direktori target tidak valid atau tidak dapat dibaca.",
            )

        candidates: list[str] = []
        skipped = 0
        for root, dirs, files in os.walk(norm_target, topdown=True, followlinks=False):
            if ev.is_set():
                break
            kept_dirs: list[str] = []
            for d in dirs:
                full_d = os.path.join(root, d)
                if os.path.islink(full_d) or _isForbiddenPath(full_d):
                    skipped += 1
                else:
                    kept_dirs.append(d)
            dirs[:] = kept_dirs

            for f in files:
                full_f = os.path.join(root, f)
                if os.path.islink(full_f) or _isForbiddenPath(full_f):
                    skipped += 1
                    continue
                try:
                    if os.lstat(full_f).st_size > MAX_FILE_SIZE:
                        skipped += 1
                        continue
                except OSError:
                    skipped += 1
                    continue
                candidates.append(full_f)

        total_files = len(candidates)
        scanned = 0
        findings: list[Finding] = []

        if not ev.is_set() and total_files > 0:
            with ThreadPoolExecutor(max_workers=self._max_workers) as pool:
                futures: list[tuple[str, Future[tuple[bool, Finding | None]]]] = [
                    (path, pool.submit(self._scanFile, path, ev)) for path in candidates
                ]
                for path, fut in futures:
                    if ev.is_set():
                        fut.cancel()
                        continue
                    ok, finding = fut.result()
                    if ok:
                        scanned += 1
                    else:
                        skipped += 1
                    if finding is not None:
                        findings.append(finding)
                    if on_progress is not None:
                        percent = int((scanned / total_files) * 100) if total_files else 100
                        on_progress(
                            ProgressSnapshot(
                                TotalFiles=total_files,
                                ScannedFiles=scanned,
                                SkippedFiles=skipped,
                                InfectedCount=len(findings),
                                Percent=percent,
                                CurrentFile=path,
                                ElapsedMs=int((time.monotonic() - start) * 1000),
                            )
                        )

        elapsed_ms = int((time.monotonic() - start) * 1000)
        status = "cancelled" if ev.is_set() else "completed"
        return ScanResult(
            Status=status,
            TotalFiles=total_files,
            ScannedFiles=scanned,
            SkippedFiles=skipped,
            InfectedCount=len(findings),
            ElapsedMs=elapsed_ms,
            Findings=findings,
        )
