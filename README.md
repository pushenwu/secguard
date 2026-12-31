# secguard — 自动化网络安全审查工具

一个零第三方依赖的 Python 命令行工具（Python ≥ 3.10），对项目目录、Web 站点和主机做“体检 + 验证”式安全评估：发现凭据泄露、危险代码、依赖漏洞、配置错误、Web 安全基线缺陷与可直接利用的注入点，输出 Markdown / JSON / HTML 报告，并可作为 CI 门禁按严重级别返回非零退出码。

| 检查模块 | 触发方式 | 内容 |
| --- | --- | --- |
| `secrets` | 默认 | 硬编码凭据扫描：AWS Key、GitHub/Slack 令牌、私钥块、口令赋值、带密码的连接串（报告内自动脱敏） |
| `code` | 默认 | 危险代码用法：动态执行、pickle 反序列化、yaml 不安全加载、`shell=True`、SQL 字符串拼接、关闭 TLS 校验、`innerHTML`、弱哈希、调试模式、C 危险函数等（按语言扩展名生效） |
| `deps` | 默认 / `--online` | 解析 `requirements*.txt`、`package.json`、`package-lock.json`、`go.mod`、`pom.xml`：未锁定版本的依赖；加 `--online` 时调用 OSV 漏洞库核对已知 CVE/GHSA |
| `config` | 默认 | `.env` 与密钥文件是否被 `.gitignore` 排除、Dockerfile 以 root 运行、`:latest` 基础镜像、`curl \| sh`、`privileged`、挂载 `docker.sock` |
| `iac` | 默认 | 基础设施配置识别：Kubernetes（privileged、hostNetwork/hostPID、hostPath、runAsUser=0、RBAC 通配）、Terraform（0.0.0.0/0 安全组、公网数据库、public-read、未加密）、Nginx（autoindex、过期 TLS、server_tokens、明文反代） |
| `websec` | `--url` | Web 安全基线：安全响应头、Cookie 属性、CORS 配置、HTTP→HTTPS 强制跳转、敏感路径暴露（`.git`、`.env`、Actuator、备份文件、Swagger 等 25 条）、目录列举、危险 HTTP 方法、版本信息泄露 |
| `protection` | `--url` | 防护识别：WAF/CDN 指纹（Cloudflare、Akamai、Sucuri、阿里云等 18 种）、注入特征串拦截验证、速率限制观测 |
| `pentest` | `--pentest --authorized --url` | 主动验证：报错型 SQL 注入、反射型 XSS、路径穿越/任意文件读取、命令注入（`id` 回显）、开放重定向、SSRF（金丝雀回调）、XXE 外部实体、SSTI 模板注入、CRLF 响应头注入 |
| `services` | `--pentest --authorized --host` | 未授权服务探测：Redis、Memcached、FTP 匿名登录、Elasticsearch、Docker Remote API、etcd、Consul |
| `posture` | `--system` | 本机防护状态：Windows 防火墙 / Defender 实时防护 / SMBv1 / UAC；Linux 防火墙与 sshd 配置 |
| `network` | `--host` / `--url` | 30+ 常见高危端口扫描（数据库、Redis、RDP、SMB、Docker、Kubelet 等）与 HTTPS 证书、协议版本、到期检查 |

## 快速开始

```bash
# 1. 审查当前项目（源码 / 依赖 / 配置）
python -m secguard audit .

# 2. 本机全面体检：项目 + 本机防护 + 本机端口
python -m secguard audit . --system --host 127.0.0.1 -o reports/audit.md

# 3. 联网核对依赖漏洞
python -m secguard audit . --online --format json -o reports/audit.json

# 4. Web 安全基线 + 渗透验证（需你有目标授权）
python -m secguard audit . --url "http://127.0.0.1:8080/?id=1&q=1" --pentest --authorized -o reports/web.html --format html

# 5. 从访问日志中识别攻击与扫描行为
python -m secguard logs access.log

# 6. 看全部规则
python -m secguard rules
```

也可以安装为命令行（`pip install -e .` 后直接 `secguard audit .`）。

## 常用参数

| 参数 | 说明 |
| --- | --- |
| `--format markdown\|json\|html` | 报告格式，默认 `markdown` |
| `-o, --output FILE` | 把报告写入文件（UTF-8） |
| `--fail-on critical\|high\|medium\|low\|none` | 达到该级别返回退出码 `2`，默认 `high`；`none` 只报告不拦截 |
| `--skip secrets,code,...` | 跳过指定检查模块 |
| `--online` | 通过 OSV API（api.osv.dev）核对依赖已知漏洞 |
| `--system` | 检查本机安全防护状态（Windows 用 PowerShell 读取，Linux 读 ufw/firewalld/sshd_config） |
| `--host HOST` | 扫描该主机常见端口；`--ports 22,443` 可自定义端口列表 |
| `--url URL` | HTTPS 证书 / TLS 版本检查 + Web 安全基线检查 |
| `--pentest` | 开启主动验证探针，必须同时传入 `--authorized` |
| `--authorized` | 声明你拥有目标系统的测试授权 |
| `--param id,page` | 与 `--pentest` 搭配：URL 中没有查询参数时指定要测试的参数名 |
| `--insecure` | 对自签名证书的目标跳过证书校验 |
| `--quiet` | 只打印一行结论（配合 `-o` 使用） |

退出码：`0` 正常，`2` 存在达到 `--fail-on` 阈值的发现，`1` 参数或路径错误。

## 渗透验证能做什么、不能做什么

`--pentest` 下的所有探测都是**只读、无破坏性**的：只在查询参数后追加探测载荷并检查响应特征，不写数据、不删数据、不做口令爆破。

- 报错型 SQL 注入：追加 `'` / `"` 并匹配各数据库的错误特征
- 反射型 XSS：注入 `<script>` / `<svg onload>` 标记并检查是否未转义地反射
- 路径穿越：注入 `../../etc/passwd`、`..\windows\win.ini` 并检查系统文件特征
- 命令注入：注入 `;id` 等分隔符并检测 `uid=` 回显
- 开放重定向：对 `next` / `redirect` / `url` 等参数注入外部域名并检查 `Location`
- SSRF：把 `url` / `src` / `dest` 等参数指向本地金丝雀地址，看目标是否替我们发起请求（回调命中即确认）
- XXE：向目标 POST 带外部实体的 XML，用金丝雀回调或 `/etc/passwd` 内容特征判断
- SSTI：注入 `{{7*7}}` / `${7*7}` / `<%= 7*7 %>` 并检查响应是否出现求值结果 `49`
- CRLF 注入：在跳转类参数中放入 `\r\nX-Secguard-Injected: 1`，检查响应头是否被注入新字段
- 未授权服务：Redis `PING`、Memcached `version`、FTP 匿名登录、Elasticsearch / Docker API / etcd / Consul 的匿名只读接口

**局限**：这是基于特征的探针，不覆盖盲注、时间盲注、二阶注入、存储型 XSS、业务逻辑漏洞与认证绕过，不能替代人工渗透测试；发现命中后请复核确认再修复。**未获授权请勿对他人系统使用 `--host`、`--url`、`--pentest`。**

## 评分

满分 100，按发现加权后指数衰减：严重 25、高危 12、中危 5、低危 1。分数用于横向比较和趋势跟踪，不代表合规结论。

## 接入 CI

仓库已附带 `.github/workflows/security-audit.yml`：每次 push / PR 与每周定时运行，报告作为 artifact 上传，出现高危及以上时任务失败。本地等价命令：

```bash
python -m secguard audit . --online --fail-on high -o secguard-report.md
```

## 忽略规则

在项目根目录放 `.secguardignore`，每行一条文件名通配（如 `tests`、`examples`、`*.min.js`），匹配到的路径不参与源码/密钥/配置扫描（`--host`、`--url`、`--system`、`--pentest` 不受影响）。

## 虚拟靶场与攻防演练

`lab/` 提供一个可切换“未加固 / 已加固”状态的本地靶场（Web 服务 + 7 个模拟服务，均只监听 127.0.0.1），并附带自动化的多轮攻防模拟脚本：

```bash
python lab/simulate.py
```

流程为「第 1 轮 红队扫描未加固靶场 → 第 2 轮 蓝队加固后复测 → 第 3 轮 红队绕过载荷复测 → 第 4 轮 复盘对照」，每轮结果与明细表写入 [docs/lab-attack-defense-log.md](docs/lab-attack-defense-log.md)。靶场说明见 [docs/lab.md](docs/lab.md)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 目录结构、执行流程、数据模型、规则编号约定、扩展方式 |
| [docs/usage.md](docs/usage.md) | 参数、退出码、报告格式、CI 接入、忽略规则、常见问题 |
| [docs/rules.md](docs/rules.md) | 173 条规则条目的分级清单 |
| [docs/lab.md](docs/lab.md) | 虚拟靶场组成、启动方式与安全边界 |
| [docs/lab-attack-defense-log.md](docs/lab-attack-defense-log.md) | 最近一次多轮攻防模拟的完整日志 |

## 示例

```bash
# 故意留漏洞的源码项目
python -m secguard audit examples/vulnerable-app

# 故意留漏洞的 Web 服务（标准库实现，可直接运行）
python examples/vulnerable-web/server.py 8080
python -m secguard audit . --url "http://127.0.0.1:8080/?id=1&q=1&file=1&next=1&cmd=1" --pentest --authorized --format html -o reports/web.html
```

## 开发

```bash
python -m unittest discover -s tests      # 62 个用例
```
