from __future__ import annotations

import fnmatch
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from .models import AuditReport, Finding, Severity

DEFAULT_IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".capy",
    ".idea",
    ".vscode",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".env",
    "dist",
    "build",
    "target",
    "vendor",
    "coverage",
    ".next",
    ".nuxt",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".ruff_cache",
    "site-packages",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svgz",
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".jar", ".war",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".lib", ".class",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".flac", ".woff", ".woff2", ".ttf", ".eot",
    ".pyc", ".pyo", ".pyd", ".db", ".sqlite", ".sqlite3", ".lock",
}

MAX_FILE_BYTES = 1_000_000


class IgnoreRules:
    """读取项目根目录下的 .secguardignore（按文件名通配，每行一条）。"""

    def __init__(self, patterns: list[str] | None = None):
        self.patterns = patterns or []

    @classmethod
    def load(cls, root: Path) -> "IgnoreRules":
        path = root / ".secguardignore"
        patterns: list[str] = []
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(line.rstrip("/"))
        return cls(patterns)

    def matches(self, rel: str) -> bool:
        for pattern in self.patterns:
            if fnmatch.fnmatch(rel, pattern):
                return True
            if pattern.count("*") == 0 and (
                fnmatch.fnmatch(rel, pattern + "/*")
                or any(fnmatch.fnmatch(part, pattern) for part in rel.split("/"))
            ):
                return True
        return False


@dataclass
class SourceFile:
    path: Path
    rel: str
    text: str

    @property
    def ext(self) -> str:
        return self.path.suffix.lower().lstrip(".")

    @property
    def name(self) -> str:
        return self.path.name

    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass
class AuditContext:
    root: Path
    files: list[SourceFile]
    options: dict = field(default_factory=dict)
    target_label: str = "."

    def option(self, key: str, default=None):
        return self.options.get(key, default)

    def by_rel(self) -> dict[str, SourceFile]:
        return {f.rel: f for f in self.files}


def collect_files(root: Path, ignore: IgnoreRules) -> list[SourceFile]:
    files: list[SourceFile] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_IGNORED_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if ignore.matches(rel):
                continue
            if path.suffix.lower() in BINARY_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:4096]:
                continue
            files.append(SourceFile(path=path, rel=rel, text=data.decode("utf-8", errors="replace")))
    return files


def _load_check_modules():
    from .checks import CHECK_MODULES

    return CHECK_MODULES


def run_audit(root: Path, options: dict | None = None, skip: set[str] | None = None) -> AuditReport:
    start = time.perf_counter()
    root = root.resolve()
    options = options or {}
    skip = skip or set()

    ignore = IgnoreRules.load(root)
    files = collect_files(root, ignore)
    ctx = AuditContext(
        root=root,
        files=files,
        options=options,
        target_label=options.get("target_label", str(root)),
    )

    findings: list[Finding] = []
    checks_run: list[str] = []
    for name, module in _load_check_modules().items():
        if name in skip:
            continue
        if not getattr(module, "enabled", lambda ctx: True)(ctx):  # type: ignore[attr-defined]
            continue
        checks_run.append(name)
        try:
            findings.extend(module.run(ctx))
        except Exception as exc:  # 单个检查失败不应中断整次审查
            findings.append(
                Finding(
                    rule_id="SG-ENGINE-001",
                    title="检查模块执行失败",
                    severity=Severity.INFO,
                    category="engine",
                    message=f"模块 {name} 执行异常：{exc!r}",
                    remediation="保留该提示并在问题修复后重新运行审查。",
                )
            )

    deduped: dict[tuple, Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line, finding.message)
        deduped.setdefault(key, finding)

    return AuditReport(
        target=ctx.target_label,
        findings=list(deduped.values()),
        scanned_files=len(files),
        checks_run=checks_run,
        duration_ms=int((time.perf_counter() - start) * 1000),
    )
