# 架构说明

## 目录结构

```
secguard/
  __main__.py         python -m secguard 入口
  cli.py              参数解析、退出码、规则清单
  core.py             扫描上下文：文件收集、忽略规则、模块调度、结果去重
  models.py           Finding / AuditReport / Severity 数据模型与评分
  report.py           Markdown / JSON / HTML 三种报告渲染
  http.py             基于 urllib 的最小 HTTP 客户端（不跟随重定向、可选忽略证书）
  logscan.py          访问日志攻击识别（`secguard logs` 子命令）
  checks/
    __init__.py       检查模块注册表 CHECK_MODULES
    secrets.py        硬编码凭据与密钥（正则 + 脱敏）
    code.py           危险代码用法（按语言扩展名的规则表）
    deps.py           依赖清单解析 + OSV 在线漏洞核对
    config.py         .env / 密钥文件 / Dockerfile / docker-compose 配置卫生
    iac.py            Kubernetes / Terraform / Nginx 配置风险识别
    protection.py     WAF/CDN 指纹、注入拦截验证、速率限制观测
    websec.py         Web 安全基线（响应头、Cookie、CORS、敏感路径、HTTP 方法）
    pentest.py        主动验证探针（SQLi / XSS / 路径穿越 / 命令注入 / 开放重定向 / SSRF / XXE / SSTI / CRLF）
    services.py       未授权服务探测（Redis / Memcached / FTP / ES / Docker API / etcd / Consul）
    posture.py        本机防护状态（Windows / Linux）
    network.py        端口扫描与 TLS 证书检查
lab/
  target.py           虚拟靶场：可切换“未加固 / 已加固”的 Web + 服务模拟
  simulate.py         多轮攻防模拟，生成 docs/lab-attack-defense-log.md
examples/
  vulnerable-app/     故意留漏洞的源码项目（供静态检查演示）
  vulnerable-web/     故意留漏洞的 Web 服务（供 Web/渗透演示）
tests/                unittest 用例（无外部依赖）
```

## 执行流程

1. `cli.py` 解析参数，校验路径与 `--pentest/--authorized` 约束。
2. `core.run_audit()` 读取 `.secguardignore`，遍历目标目录收集文本文件（跳过 `.git`、`node_modules`、二进制、超过 1MB 的文件）。
3. 依次调用 `CHECK_MODULES` 中启用了的模块；每个模块暴露两个函数：
   - `enabled(ctx) -> bool`：是否运行（例如 `websec` 只在传入 `--url` 时运行，`pentest` 需要 `--pentest --authorized`）。
   - `run(ctx) -> list[Finding]`：产出发现。
4. 单模块异常会被捕获并记成一条 `SG-ENGINE-001` 提示，不影响整次审查。
5. 按 `(rule_id, path, line, message)` 去重，生成 `AuditReport`。
6. `report.render()` 输出 Markdown / JSON / HTML；`cli.py` 根据 `--fail-on` 与最高严重级别决定退出码。

## 数据模型

- `Finding`：`rule_id`、`title`、`severity`、`category`、`message`、`remediation`、`path`、`line`、`evidence`。
- `Severity`：`critical > high > medium > low > info`，附带中文标签与排序键。
- `AuditReport`：发现列表、扫描文件数、已运行模块、耗时、评分（按严重度加权后指数衰减，满分 100）。
- `AuditContext`：根目录、文件列表、选项字典。所有模块只通过 `ctx.option(key)` 读取配置，方便单测直接构造上下文。

## 规则编号约定

| 前缀 | 模块 | 示例 |
| --- | --- | --- |
| `SG-SECRET-xxx` | secrets | `SG-SECRET-005` 硬编码凭据赋值 |
| `SG-CODE-xxx` | code | `SG-CODE-001` 动态代码执行 |
| `SG-DEP-xxx` | deps | `SG-DEP-001` 依赖命中 OSV 漏洞 |
| `SG-CFG-xxx` | config | `SG-CFG-014` 容器特权模式 |
| `SG-IAC-xxx` | iac | `SG-IAC-001` Kubernetes 特权容器、`SG-IAC-026` Terraform 管理端口对公网开放 |
| `SG-PROT-xxx` | protection | `SG-PROT-001` 检测到 WAF/CDN、`SG-PROT-005` 检测到速率限制 |
| `SG-LOG-xxx` | logscan | `SG-LOG-001` 疑似 SQL 注入请求、`SG-LOG-008` 疑似暴力破解 |
| `SG-WEB-xxx` | websec | `SG-WEB-004` CORS 任意来源 |
| `SG-PENTEST-xxx` | pentest | `SG-PENTEST-001` 疑似 SQL 注入、`SG-PENTEST-007` SSRF、`SG-PENTEST-008` XXE、`SG-PENTEST-009` SSTI、`SG-PENTEST-010` CRLF 注入 |
| `SG-SVC-xxx` | services | `SG-SVC-001` Redis 未授权 |
| `SG-HOST-xxx` | posture | `SG-HOST-001` 防火墙未启用 |
| `SG-NET-xxx` | network | `SG-NET-001` 开放端口 |

## 扩展一个检查模块

1. 在 `secguard/checks/` 新建模块，实现 `run(ctx)`，必要时实现 `enabled(ctx)`。
2. 在 `checks/__init__.py` 的 `CHECK_MODULES` 注册。
3. 如果是新参数，在 `cli.py` 的 `audit` 子命令里加选项并写进 `options` 字典；在 `collect_rules()` 里补充规则条目。
4. 在 `tests/` 添加对应单测。

## 安全边界

- 文件类检查是纯本地只读操作。
- `websec` 只发送 GET / OPTIONS 请求；`pentest` 仅在查询参数后追加特征载荷并读取响应，SSRF/XXE 探测使用进程内的本地金丝雀服务（127.0.0.1 随机端口）确认目标是否发起外部请求；`services` 只读取服务公开信息或执行无副作用的只读命令（Redis PING、Memcached version、FTP 匿名登录探测）。
- 所有主动探测都需要显式传入 `--url` / `--host`，注入类探测还要 `--pentest --authorized`。
- 靶场 `lab/` 只监听 127.0.0.1，不会暴露到局域网。
