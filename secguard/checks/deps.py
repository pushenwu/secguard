"""依赖清单解析与已知漏洞核对（OSV 在线查询，可选 --online）。"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.request import Request, urlopen

from ..core import AuditContext
from ..models import Finding, Severity

OSV_QUERY_URL = "https://api.osv.dev/v1/query"

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*(.*?)\s*(?:#.*)?$"
)
_REQ_SPEC = re.compile(r"^(===|==|~=|>=|<=|>|<|!=)?\s*([0-9][0-9A-Za-z.+!\-]*)$")
_SEMVER = re.compile(r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)")


@dataclass
class Dependency:
    name: str
    ecosystem: str  # PyPI / npm
    version: str | None  # 精确版本（已锁定）
    spec: str
    source: str
    line: int


def parse_requirements(text: str, rel: str) -> tuple[list[Dependency], list[str]]:
    deps: list[Dependency] = []
    unpinned: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://", "file:")):
            continue
        match = _REQ_LINE.match(line)
        if not match:
            continue
        name, rest = match.group(1), match.group(2)
        spec_match = _REQ_SPEC.match(rest.split(";")[0].strip())
        version = None
        if spec_match and spec_match.group(1) in ("==", "==="):
            version = spec_match.group(2)
        if version is None:
            unpinned.append(name)
        deps.append(
            Dependency(name=name, ecosystem="PyPI", version=version, spec=rest or "*", source=rel, line=lineno)
        )
    return deps, unpinned


def parse_package_json(text: str, rel: str) -> tuple[list[Dependency], list[str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], []
    deps: list[Dependency] = []
    unpinned: list[str] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            spec = str(spec)
            version_match = _SEMVER.search(spec)
            version = version_match.group(1) if version_match else None
            if version is None or not _SEMVER.fullmatch(spec.strip()):
                # 只有精确版本号才算锁定；^ ~ >= * latest 都允许自动升级
                unpinned.append(name)
            deps.append(
                Dependency(
                    name=name,
                    ecosystem="npm",
                    version=version,
                    spec=spec,
                    source=rel,
                    line=0,
                )
            )
    return deps, unpinned


def parse_package_lock(text: str, rel: str) -> tuple[list[Dependency], list[str]]:
    """解析 package-lock.json v1/v2/v3，其中版本都已锁定。"""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], []
    deps: list[Dependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or not meta.get("version"):
                continue
            name = meta.get("name") or key.split("node_modules/")[-1]
            deps.append(Dependency(name=name, ecosystem="npm", version=str(meta["version"]), spec=str(meta["version"]), source=rel, line=0))
    else:
        for name, meta in (data.get("dependencies") or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                deps.append(Dependency(name=name, ecosystem="npm", version=str(meta["version"]), spec=str(meta["version"]), source=rel, line=0))
    return deps, []


_GO_REQUIRE_LINE = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9.\-_/~]+)\s+(v[0-9][0-9A-Za-z.\-+]*)")


def parse_go_mod(text: str, rel: str) -> tuple[list[Dependency], list[str]]:
    deps: list[Dependency] = []
    in_block = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        match = _GO_REQUIRE_LINE.match(line)
        if match and not match.group(2).endswith("+incompatible"):
            deps.append(
                Dependency(name=match.group(1), ecosystem="Go", version=match.group(2), spec=match.group(2), source=rel, line=lineno)
            )
    return deps, []


_POM_DEPENDENCY = re.compile(r"<dependency>(.*?)</dependency>", re.S)
_XML_TAG = lambda name: re.compile(rf"<{name}>\s*([^<]+?)\s*</{name}>")  # noqa: E731


def parse_pom_xml(text: str, rel: str) -> tuple[list[Dependency], list[str]]:
    deps: list[Dependency] = []
    for block in _POM_DEPENDENCY.findall(text):
        group = _XML_TAG("groupId").search(block)
        artifact = _XML_TAG("artifactId").search(block)
        version = _XML_TAG("version").search(block)
        if not (group and artifact):
            continue
        name = f"{group.group(1)}:{artifact.group(1)}"
        spec = version.group(1) if version else "*"
        resolved = spec if version and "${" not in spec else None
        deps.append(
            Dependency(
                name=name,
                ecosystem="Maven",
                version=resolved,
                spec=spec,
                source=rel,
                line=0,
            )
        )
    return deps, []


def collect_dependencies(ctx: AuditContext) -> tuple[list[Dependency], dict[str, list[str]]]:
    deps: list[Dependency] = []
    unpinned: dict[str, list[str]] = {}
    for source in ctx.files:
        name_lower = source.name.lower()
        if name_lower.startswith("requirements") and source.ext == "txt":
            parsed, unp = parse_requirements(source.text, source.rel)
        elif source.name == "package.json":
            parsed, unp = parse_package_json(source.text, source.rel)
        elif source.name == "package-lock.json":
            parsed, unp = parse_package_lock(source.text, source.rel)
        elif source.name == "go.mod":
            parsed, unp = parse_go_mod(source.text, source.rel)
        elif source.name == "pom.xml":
            parsed, unp = parse_pom_xml(source.text, source.rel)
        else:
            continue
        deps.extend(parsed)
        if unp:
            unpinned[source.rel] = unp
    return deps, unpinned


def _query_osv(dep: Dependency, timeout: float = 15.0) -> list[dict]:
    payload = {
        "package": {"name": dep.name, "ecosystem": dep.ecosystem},
        "version": dep.version,
    }
    request = Request(
        OSV_QUERY_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=timeout) as response:  # noqa: S310 - 固定的 OSV 官方地址
        data = json.loads(response.read().decode("utf-8"))
    return data.get("vulns", []) or []


def _vuln_severity(vuln: dict) -> Severity:
    labels = []
    db_specific = vuln.get("database_specific") or {}
    if isinstance(db_specific.get("severity"), str):
        labels.append(db_specific["severity"])
    for entry in vuln.get("severity") or []:
        if isinstance(entry, dict) and isinstance(entry.get("score"), str):
            labels.append(entry["score"])
    for label in labels:
        mapped = _SEVERITY_MAP.get(label.upper())
        if mapped:
            return mapped
    # 没有严重度标签时，用摘要中的 CVSS 粗略估计
    return Severity.MEDIUM


def _check_dep_online(dep: Dependency) -> list[Finding]:
    findings: list[Finding] = []
    try:
        vulns = _query_osv(dep)
    except Exception as exc:  # 网络失败时降级为提示，不误报
        return [
            Finding(
                rule_id="SG-DEP-002",
                title="无法完成 OSV 在线查询",
                severity=Severity.INFO,
                category="deps",
                message=f"查询 {dep.name} ({dep.ecosystem}) 失败：{exc}",
                remediation="检查网络后重试，或先用 --online 之外的离线规则。",
                path=dep.source,
            )
        ]
    for vuln in vulns:
        vuln_id = vuln.get("id", "UNKNOWN")
        summary = (vuln.get("summary") or vuln.get("details") or "").strip().replace("\n", " ")
        if len(summary) > 200:
            summary = summary[:199] + "…"
        aliases = ", ".join(vuln.get("aliases") or [])
        findings.append(
            Finding(
                rule_id="SG-DEP-001",
                title=f"依赖 {dep.name} {dep.version} 存在已知漏洞",
                severity=_vuln_severity(vuln),
                category="deps",
                message=f"{dep.name}=={dep.version} 命中 {vuln_id}：{summary or '（无摘要）'}",
                remediation=f"升级 {dep.name} 到已修复版本；详情见 https://osv.dev/vulnerability/{vuln_id}",
                path=dep.source,
                line=None,
                evidence=f"id={vuln_id}" + (f"; aliases={aliases}" if aliases else ""),
            )
        )
    return findings


def run(ctx: AuditContext) -> list[Finding]:
    deps, unpinned = collect_dependencies(ctx)
    findings: list[Finding] = []
    for rel, names in unpinned.items():
        shown = ", ".join(names[:8]) + ("…" if len(names) > 8 else "")
        findings.append(
            Finding(
                rule_id="SG-DEP-003",
                title="依赖未锁定版本",
                severity=Severity.LOW,
                category="deps",
                message=f"{rel} 中有 {len(names)} 个依赖使用浮动版本：{shown}",
                remediation="用锁文件（requirements.lock / package-lock.json）或精确版本号固定依赖，避免构建时被注入新版本。",
                path=rel,
                evidence=shown,
            )
        )

    if not ctx.option("online", False):
        return findings

    targets = [d for d in deps if d.version]
    seen: set[str] = set()
    unique: list[Dependency] = []
    for dep in targets:
        key = f"{dep.ecosystem}:{dep.name}:{dep.version}"
        if key in seen:
            continue
        seen.add(key)
        unique.append(dep)

    if unique:
        with ThreadPoolExecutor(max_workers=4) as pool:
            for result in pool.map(_check_dep_online, unique):
                findings.extend(result)
    return findings
