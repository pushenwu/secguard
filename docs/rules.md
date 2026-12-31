# 规则清单

本文件由 `python -m secguard rules --format json` 的同一份数据生成，共 173 条规则条目。

| 模块 | 条目数 |
| --- | --- |
| 凭据与密钥（secrets） | 6 |
| 危险代码（code） | 21 |
| 依赖漏洞（deps） | 3 |
| 部署配置（config） | 10 |
| 基础设施配置（iac） | 23 |
| Web 安全基线（websec） | 31 |
| 防护识别（protection） | 6 |
| 渗透验证（pentest） | 10 |
| 未授权服务（services） | 7 |
| 本机防护（posture） | 7 |
| 网络暴露面（network） | 39 |
| 日志识别（logscan） | 10 |

## 凭据与密钥（secrets）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-SECRET-001` | 高危 | 疑似 AWS 访问密钥 |
| `SG-SECRET-002` | 严重 | 私钥材料出现在源码中 |
| `SG-SECRET-003` | 严重 | GitHub 访问令牌 |
| `SG-SECRET-004` | 高危 | Slack 令牌 |
| `SG-SECRET-005` | 高危 | 硬编码凭据/密钥赋值 |
| `SG-SECRET-006` | 高危 | 明文连接串包含密码 |

## 危险代码（code）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-CODE-001` | 高危 | 动态代码执行（eval/exec） |
| `SG-CODE-002` | 高危 | Python exec 执行字符串代码 |
| `SG-CODE-003` | 高危 | 不安全的反序列化（pickle） |
| `SG-CODE-004` | 高危 | yaml.load 未指定 SafeLoader |
| `SG-CODE-005` | 中危 | subprocess 使用 shell=True |
| `SG-CODE-006` | 中危 | os.system / os.popen 执行命令 |
| `SG-CODE-007` | 低危 | 使用弱哈希算法（MD5/SHA1） |
| `SG-CODE-008` | 高危 | 禁用 TLS 证书校验 |
| `SG-CODE-009` | 中危 | Web 框架调试模式开启 |
| `SG-CODE-010` | 中危 | Flask 关闭 CSRF 或使用宽泛 CORS |
| `SG-CODE-011` | 高危 | new Function 动态构造代码 |
| `SG-CODE-012` | 中危 | child_process 执行外部命令 |
| `SG-CODE-013` | 中危 | innerHTML / dangerouslySetInnerHTML 注入点 |
| `SG-CODE-014` | 高危 | Node 关闭 TLS 证书校验 |
| `SG-CODE-015` | 低危 | 前端代码写入硬编码 http 接口地址 |
| `SG-CODE-020` | 高危 | SQL 语句通过字符串拼接/格式化构造 |
| `SG-CODE-021` | 高危 | Java/PHP 不安全反序列化或命令执行 |
| `SG-CODE-022` | 中危 | 硬编码关闭 HTTPS 校验或使用 http:// 明文地址 |
| `SG-CODE-023` | 中危 | C 语言危险函数（缓冲区溢出风险） |
| `SG-CODE-024` | 低危 | 通过管道直接执行远程脚本（curl\|wget … \| sh） |
| `SG-CODE-025` | 中危 | 配置文件开启调试 / 关闭认证 |

## 依赖漏洞（deps）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-DEP-001` | 高危 | 依赖命中 OSV 已知漏洞（--online） |
| `SG-DEP-002` | 提示 | OSV 查询失败（提示） |
| `SG-DEP-003` | 低危 | 依赖未锁定版本 |

## 部署配置（config）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-CFG-001` | 中危 | 环境变量文件未加入 .gitignore |
| `SG-CFG-002` | 低危 | 项目缺少 .gitignore |
| `SG-CFG-003` | 低危 | .gitignore 未排除私钥文件 |
| `SG-CFG-004` | 中危 | 项目内包含密钥/证书文件 |
| `SG-CFG-010` | 低危 | Dockerfile 以 root 用户运行容器 |
| `SG-CFG-011` | 低危 | 基础镜像使用 :latest 标签 |
| `SG-CFG-012` | 低危 | Dockerfile 未声明运行用户 |
| `SG-CFG-013` | 中危 | Dockerfile 通过管道直接执行远程脚本 |
| `SG-CFG-014` | 高危 | 容器以 privileged 特权模式运行 |
| `SG-CFG-015` | 中危 | 容器挂载 Docker 守护进程套接字 |

## 基础设施配置（iac）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-IAC-001` | 高危 | Kubernetes 容器以 privileged 特权模式运行 |
| `SG-IAC-002` | 中危 | Kubernetes 容器使用宿主机网络（hostNetwork） |
| `SG-IAC-003` | 中危 | Kubernetes 容器使用宿主机 PID（hostPID） |
| `SG-IAC-004` | 中危 | Kubernetes 挂载宿主机路径（hostPath） |
| `SG-IAC-005` | 中危 | Kubernetes 容器以 root 用户运行（runAsUser: 0） |
| `SG-IAC-006` | 中危 | Kubernetes 容器允许权限提升 |
| `SG-IAC-007` | 低危 | Kubernetes 自动挂载服务账户令牌 |
| `SG-IAC-008` | 高危 | Kubernetes 容器授予了 ALL 能力 |
| `SG-IAC-009` | 低危 | Kubernetes 镜像使用 :latest 标签 |
| `SG-IAC-010` | 低危 | Kubernetes 容器可写根文件系统 |
| `SG-IAC-011` | 高危 | Kubernetes RBAC 使用通配权限（*） |
| `SG-IAC-020` | 中危 | Terraform 资源允许公网访问（0.0.0.0/0） |
| `SG-IAC-021` | 高危 | Terraform 数据库实例可被公网访问 |
| `SG-IAC-022` | 高危 | Terraform 存储桶 ACL 为公网可读 |
| `SG-IAC-023` | 中危 | Terraform 资源未开启加密 |
| `SG-IAC-024` | 中危 | Terraform 资源忽略 TLS 校验 |
| `SG-IAC-025` | 高危 | Terraform 资源使用通配权限（*） |
| `SG-IAC-026` | 高危 | Terraform 管理端口对公网开放 |
| `SG-IAC-030` | 中危 | Nginx 开启目录列举 |
| `SG-IAC-031` | 高危 | Nginx 启用过期 TLS 协议 |
| `SG-IAC-032` | 低危 | Nginx 暴露服务器版本 |
| `SG-IAC-033` | 低危 | Nginx 后端使用明文 http 代理 |
| `SG-IAC-034` | 低危 | Nginx 使用 if 条件做访问控制 |

## Web 安全基线（websec）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-WEB-006` | 高危 | 敏感路径暴露：/.git/HEAD（Git 仓库元数据可被公开读取） |
| `SG-WEB-006` | 高危 | 敏感路径暴露：/.git/config（Git 仓库配置文件可被公开读取） |
| `SG-WEB-006` | 严重 | 敏感路径暴露：/.env（环境变量文件可被公开下载） |
| `SG-WEB-006` | 高危 | 敏感路径暴露：/.svn/entries（SVN 元数据可被公开读取） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/.DS_Store（macOS 目录索引文件泄露） |
| `SG-WEB-006` | 中危 | 敏感路径暴露：/phpinfo.php（phpinfo 调试页面暴露） |
| `SG-WEB-006` | 中危 | 敏感路径暴露：/server-status（Apache 运行状态页暴露） |
| `SG-WEB-006` | 中危 | 敏感路径暴露：/actuator（Spring Boot Actuator 端点暴露） |
| `SG-WEB-006` | 高危 | 敏感路径暴露：/actuator/env（Actuator env 端点泄露配置与凭据） |
| `SG-WEB-006` | 严重 | 敏感路径暴露：/actuator/heapdump（Actuator heapdump 可下载（含内存中的密钥与口令）） |
| `SG-WEB-006` | 中危 | 敏感路径暴露：/actuator/mappings（Actuator 接口映射暴露） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/swagger-ui.html（Swagger UI 文档暴露） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/swagger-ui/index.html（Swagger UI 文档暴露） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/v2/api-docs（API 文档接口暴露） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/v3/api-docs（OpenAPI 文档接口暴露） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/openapi.json（OpenAPI 文档文件暴露） |
| `SG-WEB-006` | 严重 | 敏感路径暴露：/wp-config.php.bak（WordPress 配置备份泄露数据库口令） |
| `SG-WEB-006` | 高危 | 敏感路径暴露：/backup.zip（站点备份压缩包可下载） |
| `SG-WEB-006` | 严重 | 敏感路径暴露：/backup.sql（数据库备份可下载） |
| `SG-WEB-006` | 严重 | 敏感路径暴露：/dump.sql（数据库备份可下载） |
| `SG-WEB-006` | 高危 | 敏感路径暴露：/.htpasswd（Apache 口令文件暴露） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/package.json（Node 项目依赖清单暴露） |
| `SG-WEB-006` | 低危 | 敏感路径暴露：/composer.json（PHP 依赖清单暴露） |
| `SG-WEB-006` | 中危 | 敏感路径暴露：/server-info（Apache 服务器配置详情暴露） |
| `SG-WEB-001` | 中危 | 缺少 Web 安全响应头 |
| `SG-WEB-002` | 低危 | 响应头泄露服务器与框架版本 |
| `SG-WEB-003` | 中危 | Cookie 属性不完整 |
| `SG-WEB-004` | 高危 | CORS 配置允许任意来源读取 |
| `SG-WEB-005` | 中危 | HTTP 未强制跳转到 HTTPS |
| `SG-WEB-007` | 中危 | Web 目录允许列举 |
| `SG-WEB-008` | 中危 | 服务端启用了不推荐的 HTTP 方法 |

## 防护识别（protection）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-PROT-001` | 提示 | 检测到 Web 防护 / CDN 层 |
| `SG-PROT-002` | 低危 | 未识别到 WAF / CDN 防护指纹 |
| `SG-PROT-003` | 提示 | WAF 能拦截常见注入探测 |
| `SG-PROT-004` | 低危 | 未观察到 WAF 对注入特征串的拦截 |
| `SG-PROT-005` | 提示 | 检测到速率限制 |
| `SG-PROT-006` | 低危 | 未观察到速率限制 |

## 渗透验证（pentest）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-PENTEST-001` | 严重 | 疑似 SQL 注入（报错型） |
| `SG-PENTEST-002` | 高危 | 疑似反射型 XSS |
| `SG-PENTEST-003` | 高危 | 疑似路径穿越/任意文件读取 |
| `SG-PENTEST-004` | 严重 | 疑似命令注入 |
| `SG-PENTEST-005` | 中危 | 开放重定向 |
| `SG-PENTEST-006` | 提示 | 参数注入探测未发现明显问题（提示） |
| `SG-PENTEST-007` | 高危 | 疑似 SSRF 服务端请求伪造 |
| `SG-PENTEST-008` | 高危 | 疑似 XXE 外部实体注入 |
| `SG-PENTEST-009` | 高危 | 疑似服务端模板注入 SSTI |
| `SG-PENTEST-010` | 中危 | CRLF 注入 / HTTP 响应头注入 |

## 未授权服务（services）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-SVC-001` | 高危 | Redis 未授权访问 |
| `SG-SVC-002` | 中危 | Memcached 未授权访问 |
| `SG-SVC-003` | 高危 | FTP 允许匿名登录 |
| `SG-SVC-004` | 高危 | Elasticsearch 未授权访问 |
| `SG-SVC-005` | 严重 | Docker Remote API 未授权访问 |
| `SG-SVC-006` | 高危 | etcd 未授权访问 |
| `SG-SVC-007` | 高危 | Consul 未授权访问 |

## 本机防护（posture）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-HOST-001` | 高危 | Windows 防火墙配置未启用 |
| `SG-HOST-002` | 高危 | Microsoft Defender 实时防护未启用 |
| `SG-HOST-003` | 中危 | SMBv1 协议仍处于启用状态 |
| `SG-HOST-004` | 高危 | 用户账户控制（UAC）已关闭 |
| `SG-HOST-010` | 中危 | 未检测到启用的主机防火墙（Linux） |
| `SG-HOST-011` | 中危 | SSH 允许 root 直接登录（Linux） |
| `SG-HOST-012` | 低危 | SSH 允许口令登录（Linux） |

## 网络暴露面（network）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-NET-001/21` | 高危 | 开放端口 21（FTP） |
| `SG-NET-001/23` | 严重 | 开放端口 23（Telnet） |
| `SG-NET-001/25` | 提示 | 开放端口 25（SMTP） |
| `SG-NET-001/135` | 中危 | 开放端口 135（MSRPC） |
| `SG-NET-001/139` | 中危 | 开放端口 139（NetBIOS） |
| `SG-NET-001/445` | 高危 | 开放端口 445（SMB） |
| `SG-NET-001/1433` | 高危 | 开放端口 1433（MSSQL） |
| `SG-NET-001/1521` | 高危 | 开放端口 1521（Oracle） |
| `SG-NET-001/2049` | 高危 | 开放端口 2049（NFS） |
| `SG-NET-001/3000` | 低危 | 开放端口 3000（常见的开发/Web 端口） |
| `SG-NET-001/3306` | 高危 | 开放端口 3306（MySQL） |
| `SG-NET-001/3389` | 中危 | 开放端口 3389（RDP） |
| `SG-NET-001/5432` | 高危 | 开放端口 5432（PostgreSQL） |
| `SG-NET-001/5900` | 高危 | 开放端口 5900（VNC） |
| `SG-NET-001/6379` | 高危 | 开放端口 6379（Redis） |
| `SG-NET-001/8080` | 低危 | 开放端口 8080（HTTP 备用端口） |
| `SG-NET-001/8443` | 低危 | 开放端口 8443（HTTPS 备用端口） |
| `SG-NET-001/9200` | 高危 | 开放端口 9200（Elasticsearch） |
| `SG-NET-001/11211` | 高危 | 开放端口 11211（Memcached） |
| `SG-NET-001/2375` | 严重 | 开放端口 2375（Docker Remote API） |
| `SG-NET-001/2379` | 高危 | 开放端口 2379（etcd） |
| `SG-NET-001/2181` | 中危 | 开放端口 2181（ZooKeeper） |
| `SG-NET-001/5000` | 低危 | 开放端口 5000（常见的开发/Web 端口） |
| `SG-NET-001/5984` | 高危 | 开放端口 5984（CouchDB） |
| `SG-NET-001/7001` | 中危 | 开放端口 7001（WebLogic） |
| `SG-NET-001/8161` | 高危 | 开放端口 8161（ActiveMQ 管理台） |
| `SG-NET-001/8500` | 高危 | 开放端口 8500（Consul） |
| `SG-NET-001/9042` | 高危 | 开放端口 9042（Cassandra） |
| `SG-NET-001/9092` | 中危 | 开放端口 9092（Kafka） |
| `SG-NET-001/10250` | 高危 | 开放端口 10250（Kubelet API） |
| `SG-NET-001/15672` | 中危 | 开放端口 15672（RabbitMQ 管理台） |
| `SG-NET-001/27017` | 高危 | 开放端口 27017（MongoDB） |
| `SG-NET-010` | 中危 | 目标地址未使用 HTTPS |
| `SG-NET-011` | 高危 | TLS 证书校验失败 |
| `SG-NET-012` | 提示 | TLS 连接失败（提示） |
| `SG-NET-013` | 高危 | 服务端只协商到过期的 TLS 协议版本 |
| `SG-NET-014` | 高危 | TLS 证书已过期 |
| `SG-NET-015` | 中危 | TLS 证书即将过期 |
| `SG-NET-016` | 提示 | HTTPS 配置检查通过（提示） |

## 日志识别（logscan）

| 规则编号 | 级别 | 说明 |
| --- | --- | --- |
| `SG-LOG-001` | 高危 | 疑似 SQL 注入请求 |
| `SG-LOG-002` | 高危 | 疑似 XSS 攻击请求 |
| `SG-LOG-003` | 高危 | 疑似路径穿越/文件读取请求 |
| `SG-LOG-004` | 高危 | 疑似命令注入请求 |
| `SG-LOG-005` | 中危 | 敏感路径探测 |
| `SG-LOG-006` | 中危 | 扫描器/自动化工具特征 |
| `SG-LOG-007` | 高危 | 疑似 Webshell / 代码执行特征 |
| `SG-LOG-008` | 高危 | 疑似暴力破解（大量 401/403） |
| `SG-LOG-009` | 中危 | 疑似目录/路径扫描（大量 404） |
| `SG-LOG-010` | 提示 | 日志分析摘要 |
