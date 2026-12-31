# secguard 文档

| 文档 | 内容 |
| --- | --- |
| [architecture.md](architecture.md) | 项目结构、执行流程、检查模块设计与扩展方式 |
| [usage.md](usage.md) | 命令行参数、退出码、报告格式、CI 接入与忽略规则 |
| [rules.md](rules.md) | 全部检查规则的编号、级别与说明（由 `python -m secguard rules` 生成） |
| [lab.md](lab.md) | 虚拟靶场的组成、启动方式与安全边界 |
| [lab-attack-defense-log.md](lab-attack-defense-log.md) | 多轮攻防模拟的运行日志（由 `python lab/simulate.py` 生成） |

## 一句话说明

secguard 是一个零第三方依赖的 Python 安全审查工具：静态扫描源码与配置找到凭据泄露、危险代码、依赖漏洞和部署错误，再通过可选的 Web 基线、参数注入验证与未授权服务探测确认风险是否真实可利用，最终输出统一格式的报告并可作为 CI 门禁。
