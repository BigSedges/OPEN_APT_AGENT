# analyze_records 项目交接 · 本地候选

日期为 2026 年 11 月 29 日。原始基线为 `aa8c3be36115a90635d66e6c58d8f028831aa864`，本次从阶段交接提交 `f9fabadaf4b7d3c3e375aecece28dc54dc116c57` 继续。公开入口为 `apt_agent.analyze_records`。三项检测改动已在用户授权的独立本地副本接入，使用 macOS ARM64、Python 3.12.14、Chainsaw 2.18.0、RSigma 0.28.0 和 Zircolite 4.8.0 的源码运行环境。以下指标均来自独立合成数据。

## 已完成的工作

- **EXP-008A · Chainsaw Windows 字段绑定，已在本地接入。** 将 `NewProcessName` 映射到 `Event.EventData.NewProcessName`。重新计算历史完整规则包与探针的验收结果，恢复三个历史目标配对及一条独立留出预测。以本机完整 SigmaHQ 目录复跑 Windows 面板，原规则命中和留出结果与基准一致。
- **EXP-008B · Chainsaw Zeek 端口投影，已在本地接入。** 连接事件的规范平面端口优先，保留整数与文本各自的类型。规范字段缺失时读取合法嵌套值。原始日志、物理 ID 和定位保持。复跑归档的原始规则，恢复三个历史整数命中和一条最终预测。DNS 嵌套端口及独立文本规则通过兼容性验证。
- **EXP-009/010 · Zircolite 字段兼容性，试点已在本地接入。** 归档及本机回放表明，原规则字段和 SQLite 展开后的列名不一致，数字字符串还可能被 SQL 整数列接纳。试点使用独立传输列 `AptAgentZeekResponderPort`，来源限定为 Zeek 连接记录的规范整数端口。历史合成面板和单独留出分别得到五条、三条正确预测，均无误报，Windows 对照保留。
- **EXP-013、018A/B/D · 联合回放和留出。** 三项通过项目入口直接调用引擎。16 条合成日志上，原配置为 2 TP、1 FP、5 FN，本地候选为 7 TP、0 FP、0 FN。10 条独立合成留出上，V0 与 V1 均为 2 TP、1 FP、2 FN，本地候选为 4 TP、0 FP、0 FN。跨来源两个正例保留完整证据，错键、超窗、倒序三个反例均无预测。六组候选验证和 **31 项历史合成回归**通过。
- **EXP-011/012 · 多引擎及输出筛选。** 小样本可复现类别复核、种子门槛与输出限额造成的差异。固定候选集合的四场景 Top-K 对照中，关联证据优先的宏平均 Recall@3 从 0.458 提升到 0.708。这项排序仍处于独立实验。
- **EXP-014B、015、016 · 离线 RAG 与调查原型。** 三种离线 BM25 语料改变了检索引用，预测一致。Repair 原型找回两个可恢复场景的证据。并行原型的协作取消补测 72/72 在 90 ms 内返回，最慢 68.5 ms，已复验的证据保留。
- **EXP-017 · 本地规则门禁和快照。** 实际引擎回放拒绝了语法正确但命中负例的候选。旧规则、映射和离线知识按版本重放通过。显式规则目录中的内容变化可改变预测，而公开快照引用和规则覆盖记录保持相同，现阶段复现显式目录仍依赖单独保存内容指纹。

## 发布内容与复现

**接手入口**　[下载实验续接包](../APT-experiment-handoff-local-v2.zip)。包中包含三项修复已接入的本地候选、原始实验任务清单、独立合成实验及历史回归材料、`README.md` 和 `replay.py`。解压后按 README 安装 Python 依赖并配置引擎路径，即可复跑。包内 `SHA256SUMS` 可核对各文件。

- 引擎发行页提供对应平台的二进制。[Chainsaw 2.18.0](https://github.com/WithSecureOpenSource/chainsaw/releases/tag/v2.18.0) · [RSigma 0.28.0](https://github.com/timescale/rsigma/releases/tag/v0.28.0) · [Zircolite 4.8.0](https://github.com/wagga40/Zircolite/releases/tag/v4.8.0)
- 完整规则回放使用 SigmaHQ `r2026-07-01` 发行版的 `rules/` 目录，目录内版本元数据对应提交 `552f3fee420ef232a8e5790c4fae591847e32347`。[SigmaHQ 发行包](https://github.com/SigmaHQ/sigma/releases/tag/r2026-07-01)
- 续接包已经从独立解压目录复跑，六组候选验证和 31 项历史回归全部通过。外层 ZIP 的 SHA256 为 `b6e0cfd35d61bf1d3cdeb876303fa2e9633ffad903b2d7b3a997bbacd525a0c3`。

本分支基于 `f9fabad` 发布交接文档和实验续接包。以下路径相对于续接包的解压目录。复跑时使用新的输出目录。

- `local-v2-f9fabad/` 保存候选源码、映射和试点配置。Windows 映射见 `mappings/sigma-event-logs-json.yml`，Zeek 映射见 `mappings/chainsaw-non-windows.yml`，Zircolite 试点规则见 `rules/validation/zircolite/zeek.yml`。
- `experiments/EXP-013/validate_local_candidate.py` 通过项目接口验证联合面板、留出、Windows 完整目录、归档 Chainsaw 与 Zircolite、有序关联和新边界。实测记录及历史回归见 `experiments/EXP-013/local-candidate-validation/`。
- `experiments/EXP-017C/archive-regression/prepare.py` 按白名单准备原 31 项回归。正式验收仍须记录引擎、规则、映射及样本指纹。官评答案、真实标签、评分器、逐条结果、凭据和机器私有路径始终隔离。

## 未完成与接手边界

1. **EXP-004 部署前验证。** 已核验归档 Hayabusa 4.5.0 的 A/B 规则包，各 5,079 个资源文件且仅目标规则变化。独立真实 Windows 采集仍缺，归档 `datasets/` 为空。
2. **外部模型与业务调度。** 外部 LLM 对照暂缓。自动 Repair 和并行调度证据来自离线原型。显式资源指纹及生产级验证待推进。
3. **独立泛化与受控评测。** 本地候选的真实日志泛化和系统官评表现尚未评估。任何新官评均需单独授权，并延续答案和逐条结果隔离。

[上一份交接](HANDOFF-ANALYZE-RECORDS.md)
