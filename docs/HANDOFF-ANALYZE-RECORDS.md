# analyze_records 项目交接

日期为 2026 年 11 月 29 日。分析和实现基于固定提交 `aa8c3be36115a90635d66e6c58d8f028831aa864`。本次交接覆盖环境与接口验收、原始基线、EXP-001 至 EXP-007 及 Phase 3。研发工作在隔离 Windows 环境中完成，使用 Python 3.12.16、uv 0.13.6、锁定依赖和离线 BM25 配置。公开入口为 `apt_agent.analyze_records`。

## 已完成的工作

- **接管与基线**。核对授权文档、入口数据契约、规则与评测边界，完成锁定依赖和本地检测环境部署。在隔离的官方 Starter 副本中将公开回调转发给 `apt_agent.analyze_records`，完成业务代码未改动的三场景原始黑盒基线。Starter 原件和评分逻辑经哈希核对。SYN-001 验证单遍流式输入与预测契约，SYN-002 通过 RSigma 原生正反例联调，SYN-003 固定六种诊断状态。
- **EXP-001 · 入口阶段诊断，已接入**。在 `src/apt_agent/pipeline.py` 增加默认关闭的结构化日志。将 `apt_agent.pipeline.diagnostics` 设为 DEBUG，可从 `pipeline_diagnostics` 读取归一化、覆盖、命中、调查和导出计数与耗时。保留外部接口。初始合成验收 18 项通过。完成受控官评，三场景安全可见分数与原始基线一致。
- **EXP-002 · Windows Event XML 单 BOM 修复，已接入**。仅为归一化构造去除前导 BOM 的解析视图，证据库仍存原始 payload。独立八条日志中目标漏检 1 → 0，误报为 0，独立 Security 留出通过。完成受控官评，基线、EXP-001、EXP-002 的三场景安全可见分数一致。官方平均分、Precision、Recall 和 F1 均未获取。
- **EXP-003 · Sigma 类别字段与 Sysmon 边界，已接入**。SYN-006-RCA 证实规则声明的类别在命中复核中丢失。保全类别并区分 Sysmon 进程创建、连接和映像事件，独立测试中的六个类别错配被排除，三个正例均保留。
- **Phase 3 · 引擎、类别与跨来源覆盖，已验收**。在独立面板中，RSigma、Chainsaw、Zircolite 分别命中 4/4、2/4、3/4。检查了 Hayabusa、Takajo 和 pySigma 的实际职责。有序跨来源复合案例保留证据，时间、端点、GUID、主机和歧义反例进入各自的预期路径。定位旁表注入未改变已测回查、关联或预测，暂不修改。
- **EXP-004 · Hayabusa RuleName 存在性，隔离验收通过**。全规则包单变量对照的目标规则误报 3 → 0，漏检维持为 0，13 项其他命中保持。待部署候选仍需独立采集验证合法标记的保留，并复核目标版本的 null 与缺失语义。
- **EXP-005 · 类别语义策略，已冻结原型**。冻结 18 条主面板、13 条独立留出和 19 条规则，比较联合来源判定的三种回退策略。验证者可从独立结果复核保留历史判定的选择。
- **EXP-006 · 类别语义接入，已纳入本交接分支**。在 `src/apt_agent/detection/routing.py` 使用 Windows Provider、Channel、Event ID 的联合语义及 Zeek 子类型。Product 与 Service 判定继续生效；身份不明时沿用历史判定。合成对照中 152 个已知错配降为 0，31 个已知正例保留，有序跨源证据和输出契约通过。
- **EXP-007 · Chainsaw 覆盖损失归因，隔离原型验收通过**。确认 Windows 4688 缺少 `NewProcessName` 映射，Zeek 平面点号键与嵌套查找不兼容。两项独立原型分别恢复 3 个目标正例，合计规则级漏检 6 → 0，已知目标误报 0 → 0。Zeek 增加 1 条最终预测。复跑原始 Phase 3 面板得到相同的 2/4。隔离原型使用 16 条主样本、8 条留出和 6 条补充边界，共 27 条唯一记录。

## 发布内容与复现

本交接分支包含 `src/apt_agent/pipeline.py`、`src/apt_agent/detection/routing.py` 及本文。已发布代码涵盖 EXP-001、EXP-002、EXP-003 和 EXP-006。EXP-004、EXP-005 与 EXP-007 的实验结论已在本文交接，规则副本、实验数据、配置、运行日志和 Starter 保存在隔离实验存档。官评数据、标签、评分器、逐条结果、凭据及机器私有路径不属于发布内容。

发布前在相同代码与锁定离线环境中运行 `pytest`，31 项历史合成回归全部通过。独立归档中的复现入口如下，路径相对于实验工作区。历史产物复跑须使用新输出目录。

- `experiments/SYN-001/test_public_contract.py`、`experiments/EXP-001/test_pipeline_diagnostics.py`、`experiments/EXP-002/test_phase2.py`、`experiments/EXP-003/test_routing_category.py` 构成 31 项回归。
- `experiments/EXP-004` 保存冻结的正反例、留出、针对单条规则的 A/B 及完整性收据。`experiments/EXP-005` 与 `experiments/EXP-006` 分别保存语义原型及接入回归。
- `experiments/EXP-007` 保存字段传递链、原生与集成回放、留出和审计。详细说明见本地 `reports/EXP-007_REPORT.md`、`reports/DETECTION_FAILURE_ANALYSIS.md` 和 `reports/SCOPE_AUDIT.md`。原始官评与三版本对照的安全摘要保存在隔离实验归档。

## 未完成与接手边界

1. Windows Chainsaw 候选需验证完整规则包中的兼容性。Zeek 候选需验证实际采集格式及已有 `id` 对象的冲突语义，再决定接入；不要以其他别名代替规范端口。
2. EXP-004 需完成独立采集和完整部署前验证。EXP-003 至 EXP-007 的结果来自合成或独立隔离验证，真实官评影响和泛化均未测量。
3. 整体官评分数成因、Zircolite 的剩余字段兼容性、外部 LLM 对照、自动 Repair、并行调度、规则发布与快照扩展尚待后续授权和验证。定位旁表保留现有实现。
4. 官评复跑需独立授权与安全汇总方式。任何后续工作继续隔离官方答案、真实标签和逐条匹配结果。
