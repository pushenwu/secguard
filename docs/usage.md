# 使用手册

## 环境要求

- Python ≥ 3.10，不需要安装任何第三方依赖（仅使用标准库）。
- 可选：`pip install -e .` 后可直接用 `secguard` 命令；否则用 `python -m secguard`。

## 命令总览

```text
python -m secguard audit [PATH] [选项]
python -m secguard logs PATH [--format markdown|json] [-o FILE] [--fail-on LEVEL]
python -m secguard rules [--format text|json]
```

### audit 选项

| 选项 | 说明 |
| --- | --- |
| `--format markdown\|json\|html` | 报告格式，默认 `markdown` |
| `-o, --output FILE` | 报告写入文件（UTF-8） |
| `--fail-on critical\|high\|medium\|low\|none` | 达到该级别返回退出码 `2`；默认 `high` |
| `--skip MODULE[,MODULE]` | 跳过模块：`secrets`,`code`,`deps`,`config`,`iac`,`websec`,`protection`,`pentest`,`services`,`posture`,`network` |
| `--online` | 通过 OSV API 核对依赖已知漏洞 |
| `--system` | 检查本机防护状态 |
| `--host HOST` | 扫描端口（内置 30+ 常见端口） |
| `--ports LIST` | 自定义端口列表，如 `22,80,443` |
| `--url URL` | HTTPS 证书检查 + Web 安全基线 |
| `--pentest` | 开启主动验证探针：SQLi / XSS / 路径穿越 / 命令注入 / 开放重定向 / SSRF / XXE / SSTI / CRLF（需同时 `--authorized`） |
| `--authorized` | 声明已获得目标测试授权 |
| `--param a,b` | URL 无查询参数时指定要测试的参数名 |
| `--insecure` | 忽略目标证书校验（自签名证书场景） |
| `--quiet` | 只打印一行结论，适合配合 `-o` |

### 退出码

| 码 | 含义 |
| --- | --- |
| `0` | 无达到阈值的发现 |
| `2` | 存在达到 `--fail-on` 阈值的发现（CI 门禁失败） |
| `1` | 参数错误、路径不存在、`--pentest` 缺少 `--authorized` |

## 常用组合

```bash
# 只做静态审查（最快）
python -m secguard audit .

# 静态 + 依赖漏洞（联网）
python -m secguard audit . --online --format json -o reports/deps.json

# 静态 + 本机防护 + 端口
python -m secguard audit . --system --host 127.0.0.1 -o reports/host.md

# Web 安全基线（被动）
python -m secguard audit . --url https://example.com -o reports/web.md

# Web 基线 + 参数注入 + 未授权服务（主动，需要授权）
python -m secguard audit . --url "https://example.com/item?id=1" --host example.com --pentest --authorized -o reports/full.html --format html

# CI 门禁
python -m secguard audit . --online --fail-on high
```

### logs 子命令（日志攻击识别）

```bash
python -m secguard logs /var/log/nginx/access.log -o reports/log.md
python -m secguard logs ./logs --fail-on high     # 发现高危则返回退出码 2
```

识别项：SQL 注入、XSS、路径穿越、命令注入、敏感路径探测、扫描器 UA（sqlmap/nikto/nuclei 等）、Webshell 特征，
以及按来源 IP 聚合的暴力破解（≥10 次 401/403）与目录扫描（≥20 次 404）。支持 Combined Log Format，目录会递归分析 `.log/.txt/.out`。

## 报告格式

- **Markdown**：适合提交到仓库、发到 IM、贴到工单。
- **JSON**：字段稳定，适合与 SIEM / 告警系统对接；顶层包含 `target`、`generated_at`、`score`、`counts`、`findings`。
- **HTML**：单文件自包含，带评分卡与级别统计，可直接发给非技术同事查看。

每条 `Finding` 的字段：`rule_id`、`title`、`severity`、`category`、`message`、`remediation`、`path`、`line`、`evidence`、`location`。

## 忽略规则 `.secguardignore`

放在被扫描目录根下，每行一条文件名通配（`fnmatch` 语义），匹配到的路径不参与静态扫描：

```
node_modules
examples
*.min.js
tests/fixtures
```

它不影响 `--host`、`--url`、`--system`、`--pentest`、`--services` 这类主动检查。

## 与 CI 集成

仓库自带 `.github/workflows/security-audit.yml`：

- 触发：`push`、`pull_request`、每周一 02:00 UTC、手动 `workflow_dispatch`
- 命令：`python -m secguard audit . --online --fail-on high -o secguard-report.md`
- 报告通过 `actions/upload-artifact` 上传，任务失败时仍会保留。

## 常见问题

**Q：`--url` 报了证书错误怎么办？**
自签名证书的目标加 `--insecure`；生产目标不要加，这是需要修复的问题本身。

**Q：渗透验证没有找到参数？**
在 URL 里带上一个示例参数（如 `?id=1`），或使用 `--param id,page` 指定要测试的参数名。

**Q：为什么加固后的靶场仍然有 1 条中危？**
靶场只跑在 HTTP 上，`SG-WEB-005（未强制跳转 HTTPS）` 属于预期残留；联网部署时用 TLS 即可消除。

**Q：能扫描别人的网站吗？**
不能。`--host`、`--url`、`--pentest` 只应对你拥有或已获得书面授权的目标使用。
