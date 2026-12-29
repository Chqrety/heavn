from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

from internal.sandbox.sandbox import (
    AnalyzeFile,
    BuildContainerArgs,
    ParseStrace,
    RuntimeInfo,
    RuntimeUnavailableError,
)


class TestSandbox(unittest.TestCase):
    def test_parse_strace_all_rules_dedup_and_thresholds(self) -> None:
        trace = "\n".join(
            [
                'execve("/bin/sh", ["/bin/sh", "/sample/target"], 0x0) = 0',
                'connect(3, {sa_family=AF_INET, sin_port=htons(443)}, 16) = -1 ENETUNREACH',
                'connect(4, {sa_family=AF_INET6, sin6_port=htons(80)}, 28) = -1 ENETUNREACH',
                'openat(AT_FDCWD, "/etc/cron.d/evil", O_WRONLY|O_CREAT, 0644) = -1 EROFS',
                'openat(AT_FDCWD, "/tmp/ok.txt", O_WRONLY|O_CREAT, 0644) = 3',
                'execve("/bin/bash", ["/bin/bash", "-c", "id"], 0x0) = 0',
                'openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3',
                "ptrace(PTRACE_TRACEME, 0, NULL, 0) = -1 EPERM",
                'chmod("/tmp/x", 0755) = 0',
                "clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID) = 123",
            ]
        )
        score, verdict, behaviors, raw_count = ParseStrace(trace, timed_out=True)
        rule_ids = {b.RuleID for b in behaviors}
        self.assertEqual(
            rule_ids,
            {
                "SBX_NET_CONNECT",
                "SBX_SYSTEM_WRITE_ATTEMPT",
                "SBX_EXEC_SHELL",
                "SBX_SENSITIVE_READ",
                "SBX_ANTI_DEBUG_OR_PTRACE",
                "SBX_CHMOD_EXEC",
                "SBX_PROCESS_FORK",
                "SBX_TIMEOUT_KILL",
            },
        )
        self.assertEqual(score, 100)  # sum > 100, capped at 100
        self.assertEqual(verdict, "MALICIOUS")
        self.assertEqual(raw_count, 10)

        # Thresholds: 20 -> SAFE, 25 -> SUSPICIOUS
        s_safe, v_safe, _, _ = ParseStrace(
            'execve("/sample/target", [], 0) = 0\nchmod("/tmp/a", 0755) = 0\n'
        )
        self.assertEqual(s_safe, 20)
        self.assertEqual(v_safe, "SAFE")

        s_susp, v_susp, _, _ = ParseStrace(
            'execve("/sample/target", [], 0) = 0\nopenat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3\n'
        )
        self.assertEqual(s_susp, 25)
        self.assertEqual(v_susp, "SUSPICIOUS")

    def test_build_container_args_includes_all_mandatory_flags(self) -> None:
        args = BuildContainerArgs("podman", "heavn-sandbox:alpine", "/tmp/a.sh", "sbx-1", False)
        joined = " ".join(args)
        for required in (
            "--rm",
            "--network=none",
            "--read-only",
            "/tmp:rw,noexec,nosuid,size=32m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=128m",
            "--cpus=0.5",
            "--pids-limit=64",
            "/tmp/a.sh:/sample/target:ro",
        ):
            self.assertIn(required, joined)

    def test_analyze_file_with_mock_runner_and_unavailable_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = os.path.join(tmp, "test.sh")
            with open(sample, "wb") as fh:
                fh.write(b"#!/bin/sh\necho hi\n")

            with self.assertRaises(RuntimeUnavailableError):
                _ = AnalyzeFile(
                    sample,
                    runtime_info=RuntimeInfo(False, "none", "heavn-sandbox:alpine", False),
                )

            def fake_runner(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout=b"",
                    stderr=b'execve("/bin/sh", [], 0) = 0\nconnect(3, {sa_family=AF_INET}, 16) = -1\n',
                )

            res = AnalyzeFile(
                sample,
                timeout_sec=99,
                runtime_info=RuntimeInfo(True, "podman", "heavn-sandbox:alpine", True),
                runner=fake_runner,
            )
            self.assertEqual(res.RiskScore, 35)
            self.assertEqual(res.Verdict, "SUSPICIOUS")
            self.assertEqual(res.Behaviors[0].RuleID, "SBX_NET_CONNECT")


if __name__ == "__main__":
    _ = unittest.main()
