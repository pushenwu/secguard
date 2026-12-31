# 虚拟靶场说明

`lab/` 目录提供了一个可实时切换“未加固 / 已加固”状态的本地靶场，用来验证 secguard 的 Web 基线、参数注入探针和未授权服务探测是否真正有效，并演练「红队扫描 → 蓝队修复 → 红队复测」的闭环。

## 组成

| 文件 | 作用 |
| --- | --- |
| `lab/target.py` | 靶场实现：`Lab` 类启动一个 Web 服务（随机端口）和 7 个模拟服务（固定端口），`state["hardened"]` 控制所有目标的“未加固 / 已加固”行为 |
| `lab/simulate.py` | 自动执行 4 轮攻防模拟并生成日志 `docs/lab-attack-defense-log.md` |

### 模拟的弱点（未加固模式）

**Web 服务**
- 参数 `id` 含引号时返回数据库报错 → 报错型 SQL 注入
- 参数 `q` / `name` 等原样反射 → 反射型 XSS
- 参数 `file` 含 `..` 时返回 `root:x:0:0:...` → 路径穿越
- 参数 `cmd` 含 `id` 时返回 `uid=0(...)` → 命令注入
- 参数 `next` 为外部地址时 302 跳转 → 开放重定向
- 参数 `next` 含 CR/LF 时原样写入 `Location` 响应头 → CRLF 响应头注入
- 参数 `url` 为 `http://127.0.0.1/...` 时服务端代为请求 → SSRF
- 参数 `name` 含 `7*7` 时输出求值结果 `49` → 服务端模板注入（SSTI）
- `POST` 带 `<!ENTITY ... SYSTEM "http://...">` 的 XML 时解析外部实体 → XXE
- 暴露 `/.env`、`/actuator/env`、`/backup.sql`
- CORS 反射任意 Origin 且允许携带凭据
- `Set-Cookie` 缺少 HttpOnly / SameSite；缺少全部安全响应头
- `OPTIONS` 暴露 `PUT, DELETE, TRACE`；响应头泄露服务版本

**模拟服务**

| 端口 | 服务 | 未加固行为 | 已加固行为 |
| --- | --- | --- | --- |
| 6379 | Redis（行协议） | `PING` 返回 `+PONG` | 返回 `-NOAUTH` |
| 11211 | Memcached | 返回版本号 | 返回 `ERROR` |
| 21 | FTP | `USER anonymous` + `PASS ...` 返回 `230` | 返回 `530` |
| 9200 | Elasticsearch | `GET /` 返回 `cluster_name` | 401 |
| 2375 | Docker Remote API | `GET /version` 返回 `ApiVersion` | 401 |
| 2379 | etcd | `GET /version` 返回 `etcdserver` | 401 |
| 8500 | Consul | `GET /v1/agent/self` 返回 `Config` | 401 |

### 已加固模式

所有漏洞点逐一修复：补齐安全响应头（CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Permissions-Policy）、Cookie 加 `HttpOnly; SameSite=Lax`、CORS 不再反射来源、参数输出 `html.escape`、引号触发 SQL 错误的分支改为返回错误页、路径含 `..` 返回 400、命令分隔符不再执行、重定向只允许站内相对路径、不再替用户请求外部 URL（SSRF 关闭）、模板表达式不做求值、含 CRLF 的值被清洗、拒绝 `<!ENTITY` 的 XML、敏感文件 404、`OPTIONS` 只返回 `GET, HEAD, POST, OPTIONS`、所有模拟服务要求认证；同时加上 `X-WAF: secguard-lab-waf` 响应头、对含 `secguard_probe` 的注入特征串返回 403，并对同一 URL 1.5 秒内超过 5 次的请求返回 429（用于演示 `protection` 模块的防护识别）。

## 使用

```bash
# 一键跑多轮攻防模拟并刷新日志
python lab/simulate.py

# 自定义日志路径
python lab/simulate.py --log reports/my-lab-log.md
```

模拟流程：

1. **第 1 轮 · 红队**：对未加固靶场运行 `websec + pentest + services` 完整审查。
2. **第 2 轮 · 蓝队**：把靶场切到已加固状态，用同一命令复测。
3. **第 3 轮 · 红队**：用 URL 编码、注释、双写 `....//`、协议相对地址、模板表达式、CRLF 载荷等 15 个绕过型载荷逐项复测，对比加固前后的拦截率。
4. **第 4 轮 · 复盘**：输出加固前后评分、级别数量与规则差异对照。

结果会写入 `docs/lab-attack-defense-log.md`，包含每轮的发现明细表、绕过用例结果表和结论。

## 也可以手动当靶子用

```bash
python - <<'PY'
import time, sys
sys.path.insert(0, ".")
from lab.target import Lab
lab = Lab(hardened=False).start()
print("web:", f"http://127.0.0.1:{lab.web_port}/?id=1&q=1&file=1&next=1&cmd=1")
print("services:", lab.service_ports)
time.sleep(3600)
PY
```

然后另开一个终端执行：

```bash
python -m secguard audit . --url "http://127.0.0.1:<web端口>/?id=1&q=1" --host 127.0.0.1 --pentest --authorized
```

## 安全边界

- 靶场所有服务只绑定 `127.0.0.1`，不会监听对外网卡。
- 模拟服务是极简实现，没有真实数据库或文件系统访问，命令注入只返回固定字符串 `uid=0(lab)`，不会执行任何系统命令。
- 固定端口（6379、11211、21 等）若被本机其他服务占用，靶场会跳过该端口，模拟仍可继续。
