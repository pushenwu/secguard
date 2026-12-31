# secguard — 自动化网络安全审查工具

一个零第三方依赖的 Python 命令行工具（Python ≥ 3.10），对项目目录和本机做一次“体检”式安全审查，输出 Markdown / JSON 报告，并可作为 CI 门禁按严重级别返回非零退出码。

| 检查模块 | 内容 |
| --- | --- |
| `secrets` | 硬编码凭据扫描：AWS Key、GitHub/Slack 令牌、私钥块、口令赋值、带密码的连接串（报告内自动脱敏） |
| `code` | 危险代码用法：动态执行、pickle 反序列化、yaml 不安全加载、`shell=True`、SQL 字符串拼接、关闭 TLS 校验、`innerHTML`、弱哈希、调试模式、C 危险函数等（按语言扩展名生效） |
| `deps` | 解析 `requirements*.txt` / `package.json`：未锁定版本的依赖；加 `--online` 时调用 OSV 漏洞库核对已知 CVE/GHSA |
| `config` | `.env` 与密钥文件是否被 `.gitignore` 排除、Dockerfile 以 root 运行、`:latest` 基础镜像、`curl | sh`、`privileged`、挂载 `docker.sock` |
| `posture` | 本机防护状态（`--system`）：Windows 防火墙/Defender 实时防护/SMBv1/UAC；Linux 防火墙/SSH 配置 |
| `network` | 开放端口扫描（`--host`）与 HTTPS 证书、协议版本、到期检查（`--url`） |

## 快速开始

```bash
# 审查当前项目（源码/依赖/配置）
python -m secguard audit .

# 本机全面体检：项目 + 本机防护 + 本机端口
python -m secguard audit . --system --host 127.0.0.1 -o reports/audit.md

# 联网核对依赖漏洞
python -m secguard audit . --online --format json -o reports/audit.json

# 看全部规则
python -m secguard rules
```

也可以安装为命令行（`pip install -e .` 后直接 `secguard audit .`）。

## 常用参数

| 参数 | 说明 |
| --- | --- |
| `--format markdown\|json` | 报告格式，默认 `markdown` |
| `-o, --output FILE` | 把报告写入文件（UTF-8） |
| `--fail-on critical\|high\|medium\|low\|none` | 达到该级别返回退出码 `2`，默认 `high`；`none` 只报告不拦截 |
| `--skip secrets,code,...` | 跳过指定检查模块 |
| `--online` | 通过 OSV API（api.osv.dev）核对依赖已知漏洞 |
| `--system` | 检查本机安全防护状态（Windows 用 PowerShell 读取，Linux 读 ufw/firewalld/sshd_config） |
| `--host HOST` | 扫描该主机常见端口（数据库、Redis、RDP、SMB、Telnet 等 25 个高危/常见端口） |
| `--ports 22,80,443` | 配合 `--host` 自定义端口列表 |
| `--url https://example.com` | 检查 HTTPS 证书链、TLS 版本、到期时间 |
| `--quiet` | 只打印一行结论（配合 `-o` 使用） |

退出码：`0` 正常，`2` 存在达到 `--fail-on` 阈值的发现，`1` 参数或路径错误。

## 评分

满分 100，按发现加权后指数衰减：严重 25、高危 12、中危 5、低危 1。分数用于横向比较和趋势跟踪，不代表合规结论。

## 接入 CI

仓库已附带 `.github/workflows/security-audit.yml`：每次 push / PR 与每周定时运行，报告作为 artifact 上传，出现高危及以上时任务失败。本地等价命令：

```bash
python -m secguard audit . --online --fail-on high -o secguard-report.md
```

## 忽略规则

在项目根目录放 `.secguardignore`，每行一条文件名通配（如 `tests`、`examples`、`*.min.js`），匹配到的路径不参与源码/密钥/配置扫描（`--host`、`--url`、`--system` 不受影响）。

## 使用边界

- 端口扫描与证书检查只应针对你拥有或已获得书面授权的目标；工具默认只扫内置常见端口，连接超时 0.6 秒，不做任何利用行为。
- `secrets` / `code` 规则基于正则，可能有漏报和误报，报告中的证据和修复建议请人工复核。
- 在线依赖查询会把“包名 + 版本号”发送给 OSV 公共 API；不传 `--online` 时没有任何网络请求。

## 开发

```bash
python -m unittest discover -s tests      # 34 个用例
python -m secguard audit examples/vulnerable-app   # 故意留漏洞的示例项目
```
