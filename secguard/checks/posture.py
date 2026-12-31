"""本机安全防护状态检查（仅在显式传入 --system 时运行）。

Windows 通过 PowerShell 读取防火墙、Defender 实时防护、SMBv1、UAC 状态；
Linux 读取 ufw/firewalld 与 sshd_config。
"""

from __future__ import annotations

import json
import platform
import subprocess
from pathlib import Path

from ..core import AuditContext
from ..models import Finding, Severity

_PS_SCRIPT = r"""
$r = [ordered]@{}
try { $r.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ name = $_.Name; enabled = [bool]$_.Enabled } }) } catch { $r.firewall = $null }
try { $r.defender_rtp = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled } catch { $r.defender_rtp = $null }
try { $r.smb1 = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol } catch { $r.smb1 = $null }
try { $r.uac = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA } catch { $r.uac = $null }
[pscustomobject]$r | ConvertTo-Json -Compress -Depth 4
"""


def _run(cmd: list[str], timeout: int = 25) -> str | None:
    kwargs: dict = {}
    if platform.system() == "Windows":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            errors="replace",
            text=True,
            **kwargs,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def _check_windows() -> list[Finding]:
    output = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_SCRIPT], timeout=30)
    if not output:
        return []
    try:
        status = json.loads(output)
    except json.JSONDecodeError:
        return []

    findings: list[Finding] = []

    firewall = status.get("firewall")
    if firewall:
        if isinstance(firewall, dict):
            firewall = [firewall]
        disabled = [item.get("name", "?") for item in firewall if not item.get("enabled")]
        if disabled:
            findings.append(
                Finding(
                    rule_id="SG-HOST-001",
                    title="Windows 防火墙配置未启用",
                    severity=Severity.HIGH,
                    category="posture",
                    message=f"以下网络配置的防火墙处于关闭状态：{', '.join(disabled)}。",
                    remediation="在 Windows 安全中心 → 防火墙和网络保护中为每个配置开启防火墙，或执行 Set-NetFirewallProfile -All -Enabled True。",
                    evidence="Get-NetFirewallProfile → " + ", ".join(f"{i.get('name')}={'on' if i.get('enabled') else 'off'}" for i in firewall),
                )
            )

    rtp = status.get("defender_rtp")
    if rtp is False:
        findings.append(
            Finding(
                rule_id="SG-HOST-002",
                title="Microsoft Defender 实时防护未启用",
                severity=Severity.HIGH,
                category="posture",
                message="Defender 的实时保护处于关闭状态，恶意文件落地时不会被拦截。",
                remediation="在 Windows 安全中心 → 病毒和威胁防护 → 管理设置中开启“实时保护”（或安装其他可信杀毒软件）。",
                evidence="Get-MpComputerStatus.RealTimeProtectionEnabled = False",
            )
        )

    if status.get("smb1") is True:
        findings.append(
            Finding(
                rule_id="SG-HOST-003",
                title="SMBv1 协议仍处于启用状态",
                severity=Severity.MEDIUM,
                category="posture",
                message="SMBv1 是已被弃用的文件共享协议，存在 EternalBlue 等已知高危漏洞。",
                remediation="以管理员身份执行 Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol。",
                evidence="Get-SmbServerConfiguration.EnableSMB1Protocol = True",
            )
        )

    if status.get("uac") == 0:
        findings.append(
            Finding(
                rule_id="SG-HOST-004",
                title="用户账户控制（UAC）已关闭",
                severity=Severity.HIGH,
                category="posture",
                message="EnableLUA=0 表示 UAC 被禁用，程序可无提示地以管理员权限运行。",
                remediation="在注册表 HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System 中把 EnableLUA 设为 1 并重启。",
                evidence="HKLM\\...\\Policies\\System\\EnableLUA = 0",
            )
        )
    return findings


def _check_linux() -> list[Finding]:
    findings: list[Finding] = []

    ufw = _run(["ufw", "status"]) if Path("/usr/sbin/ufw").exists() else None
    firewalld = _run(["systemctl", "is-active", "firewalld"])
    nft_rules = _run(["nft", "list", "ruleset"])
    firewall_active = bool(
        (ufw and "Status: active" in ufw)
        or (firewalld and firewalld.strip() == "active")
        or (nft_rules and "table " in nft_rules)
    )
    if not firewall_active:
        findings.append(
            Finding(
                rule_id="SG-HOST-010",
                title="未检测到启用的主机防火墙",
                severity=Severity.MEDIUM,
                category="posture",
                message="ufw / firewalld / nftables 均未处于生效状态，入站流量不受限制。",
                remediation="安装并启用 ufw（ufw default deny incoming && ufw enable）或 firewalld。",
            )
        )

    sshd = Path("/etc/ssh/sshd_config")
    if sshd.is_file():
        text = sshd.read_text(encoding="utf-8", errors="ignore")
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            lowered = stripped.lower()
            if lowered.startswith("permitrootlogin") and lowered.split()[-1] == "yes":
                findings.append(
                    Finding(
                        rule_id="SG-HOST-011",
                        title="SSH 允许 root 直接登录",
                        severity=Severity.MEDIUM,
                        category="posture",
                        message=f"/etc/ssh/sshd_config 第 {lineno} 行 PermitRootLogin yes。",
                        remediation="改为 PermitRootLogin no 或 prohibit-password，改用普通用户 + sudo。",
                        path=str(sshd),
                        line=lineno,
                    )
                )
            if lowered.startswith("passwordauthentication") and lowered.split()[-1] == "yes":
                findings.append(
                    Finding(
                        rule_id="SG-HOST-012",
                        title="SSH 允许口令登录",
                        severity=Severity.LOW,
                        category="posture",
                        message=f"/etc/ssh/sshd_config 第 {lineno} 行 PasswordAuthentication yes。",
                        remediation="如条件允许，改用密钥登录并关闭口令认证以抵御暴力破解。",
                        path=str(sshd),
                        line=lineno,
                    )
                )
    return findings


def enabled(ctx: AuditContext) -> bool:
    return bool(ctx.option("system", False))


def run(ctx: AuditContext) -> list[Finding]:
    system = platform.system()
    if system == "Windows":
        return _check_windows()
    if system == "Linux":
        return _check_linux()
    return []
