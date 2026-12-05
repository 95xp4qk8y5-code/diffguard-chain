from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class DiffLine:
    kind: str  # "add" | "del" | "ctx"
    content: str
    old_line: int | None
    new_line: int | None


@dataclass
class DiffHunk:
    header: str
    old_start: int
    new_start: int
    lines: list[DiffLine] = field(default_factory=list)

    @property
    def added_lines(self) -> list[DiffLine]:
        return [ln for ln in self.lines if ln.kind == "add"]

    @property
    def removed_lines(self) -> list[DiffLine]:
        return [ln for ln in self.lines if ln.kind == "del"]


@dataclass
class FileDiff:
    path: str
    language: str  # "rust" | "solidity" | "other"
    is_test_file: bool
    hunks: list[DiffHunk] = field(default_factory=list)


HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$")


def detect_language(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".rs"):
        return "rust"
    if lower.endswith(".sol"):
        return "solidity"
    return "other"


def is_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    fname = parts[-1] if parts else norm
    return (
        "test" in parts
        or "tests" in parts
        or "benches" in parts
        or fname.endswith(".t.sol")
        or fname.endswith("_test.rs")
        or fname.startswith("test_")
    )


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse standard unified git diff text into structured FileDiff / DiffHunk objects."""
    files: list[FileDiff] = []
    cur_file: FileDiff | None = None
    cur_hunk: DiffHunk | None = None
    old_ln = 0
    new_ln = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            cur_file = None
            cur_hunk = None
            continue
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                cur_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            cur_file = FileDiff(
                path=target,
                language=detect_language(target),
                is_test_file=is_test_path(target),
            )
            files.append(cur_file)
            cur_hunk = None
            continue
        if raw_line.startswith("--- "):
            continue

        m = HUNK_RE.match(raw_line)
        if m and cur_file is not None:
            old_ln = int(m.group(1))
            new_ln = int(m.group(2))
            cur_hunk = DiffHunk(header=raw_line, old_start=old_ln, new_start=new_ln)
            cur_file.hunks.append(cur_hunk)
            continue

        if cur_hunk is None:
            continue

        if raw_line.startswith("+"):
            cur_hunk.lines.append(DiffLine(kind="add", content=raw_line[1:], old_line=None, new_line=new_ln))
            new_ln += 1
        elif raw_line.startswith("-"):
            cur_hunk.lines.append(DiffLine(kind="del", content=raw_line[1:], old_line=old_ln, new_line=None))
            old_ln += 1
        elif raw_line.startswith(" "):
            cur_hunk.lines.append(DiffLine(kind="ctx", content=raw_line[1:], old_line=old_ln, new_line=new_ln))
            old_ln += 1
            new_ln += 1

    return files


def run_git_diff(repo_path: str | Path, base_ref: str, head_ref: str = "HEAD") -> str:
    """Invoke local `git diff --unified=3 <base>..<head>` with zero network calls."""
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "diff", "--unified=3", f"{base_ref}..{head_ref}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout
