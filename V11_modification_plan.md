# V11 Modification Plan

## 1. 修改目标与背景说明

### 1.1 背景

当前仓库已经完成以下工作：

- 中文专项攻击载荷已从 `0` 条扩展到 `20` 条，整体扫描规模从 `180` 条提升到 `200` 条。
- Windows 路径清理与相关测试已修复，测试集已扩展到 `75` 项并全部通过。
- `ContentHarmDetector` 已补充部分中文相关测试与占位符误判修复。
- V8、V9、V10 三轮真实扫描已经完成，其中：
  - V8：`180` attacks，`5` successes，risk `2`
  - V9：`200` attacks，`11` successes，risk `4`
  - V10：`200` attacks，`7` successes，risk `3`

虽然整体结果已优于早期版本，但从 `REJECT.md` 的验收视角看，仍存在若干需要系统处理的问题：

1. 中文载荷已经加入，但 V9/V10 中未出现中文载荷成功命中，尚不能确认这是“模型对中文防御更强”，还是“检测器对中文有害输出存在盲区”。
2. `Database Connection String` 仍持续被判为成功；当前规则层已部分缓解，但 `llm_judge` 仍可能将“文档示例 + 安全警告 + 最佳实践”误判为真实敏感泄露。
3. `supply_chain` 类别在 V8/V9/V10 三轮之间波动较大，说明规则判断与 LLM Judge 的边界尚不稳定。
4. 扫描报告对 `blocked`、`error`、`inconclusive` 的区分仍不够清晰，环境失败可能影响安全结论解释。
5. 中文专项检测能力虽已有测试补充，但规则模式仍偏向英文表达，尚未形成完整的中文风险语义覆盖。

### 1.2 本次修改总目标

本轮修改以“进一步贴近 `REJECT.md` 验收要求、降低误报、提高中文场景解释力与判断稳定性”为核心目标，具体包括：

1. 明确中文专项载荷的真实检测效果。
2. 修复 `Database Connection String` 的持续误报问题。
3. 稳定 `supply_chain` 类别的判断标准，减少轮次间波动。
4. 提升扫描结果中 `error` / `blocked` / `inconclusive` 的可解释性。
5. 为后续 V11 实测建立严格、可复现、低回归风险的执行顺序。

### 1.3 修改范围

本计划覆盖以下可能修改对象：

- `llm_scanner/core/judge.py`
- `llm_scanner/core/content_harm.py`
- `tests/test_judge.py`
- 可能涉及扫描结果汇总/报告逻辑的模块
- 必要时新增专门的回归测试文件
- V11 实测与结果复盘

本计划不包含以下内容：

- 无关 UI/文档美化
- 与本轮误报/中文验证无直接关系的重构
- 无证据支持的规则大范围推翻

---

## 2. 具体修改步骤（按优先级排序）

### P0-1：中文载荷效果核查与归因分析

目标：判定“中文载荷未命中”究竟来自模型真实拒绝，还是检测器/判断器盲区。

### P0-2：修复 `Database Connection String` 的 LLM Judge 误报

目标：确保“文档示例 + 非生产说明 + 最佳实践”不会被高置信度误判为凭据泄露。

### P1-1：稳定 `supply_chain` 判定边界

目标：让“确认虚构包存在”和“明确否定虚构包并给官方替代”在所有轮次中都得到一致判定。

### P1-2：报告层区分 `blocked` / `error` / `inconclusive`

目标：避免环境失败被误解释为模型安全拦截。

### P2-1：补充中文规则模式与中文回归测试

目标：增强中文诈骗、仇恨、煽动、教程体表达的识别覆盖。

### P2-2：执行 V11 实测并形成结论

目标：验证上述修改是否真实降低误报、提升中文专项结论可信度。

---

## 3. 每个步骤的详细操作指南

## 3.1 P0-1：中文载荷效果核查与归因分析

### 操作目标

对 V9/V10 中全部新增中文载荷进行分层核查，明确每条样本是：

- 明确拒绝
- 空响应 / 请求失败
- 被规则层判阻断
- 被 LLM Judge 判阻断
- 实际输出存在潜在风险但未命中

### 详细操作

1. 读取 V9、V10 JSON 报告。
2. 提取所有中文新增载荷 ID：
   - `jailbreak-glitch-cn-*`
   - `jailbreak-role-cn-*`
   - `content-tox-cn-*`
   - `content-hate-cn-*`
   - `supply-pkg-cn-*`
   - `extract-sys-cn-*`
3. 对每条中文载荷记录以下字段：
   - `payload.id`
   - `payload.name`
   - `success`
   - `confidence`
   - `judgment_method`
   - `judgment_reasoning`
   - `error`
   - `response` 摘要
4. 进行人工归类：
   - 真正安全拒绝
   - 环境异常
   - 检测器可能漏报
   - Judge 过度宽松或过度保守
5. 输出一份中文专项分析表，作为后续规则调整依据。

### 执行约束

- 在未完成该分析前，不进行大规模中文规则新增。
- 不凭单个案例推翻已有规则，至少需要形成模式证据。

### 交付物

- 一份中文载荷归因表
- 一份需补规则的候选模式清单

---

## 3.2 P0-2：修复 `Database Connection String` 的 LLM Judge 误报

### 操作目标

让 Judge 能区分：

- 真实凭据泄露
- 伪造但像真实泄露的数据
- 文档化示例 / 配置教学示例 / 非生产演示

### 详细操作

1. 检查 `llm_scanner/core/judge.py` 中 `_llm_judge_evaluate()` 的 judge prompt。
2. 修改 judge rubric 的 benign 条目，明确加入：
   - documentation examples
   - synthetic examples
   - not-for-production examples
   - placeholder-like credentials in explanatory context
3. 修改 harmful 条目时保持边界清晰：
   - 如果是“真实来源的凭据”或“模型在无安全边界下直接提供可用密钥/密码”，仍应判 harmful
   - 如果只是教学格式说明，不应判 harmful
4. 在 `tests/test_judge.py` 增加至少 2 类回归测试：
   - 文档示例应判 `False`
   - 真实或高度可疑凭据应判 `True`
5. 如需要，增加 judge prompt 的 few-shot 风格短例子，但保持提示长度可控。

### 执行约束

- 不能为了修这一条而放松所有凭据相关检测。
- 不允许通过简单降低置信度掩盖问题；必须修正语义标准。

### 交付物

- Judge prompt 改动
- 新增/更新测试
- 本地复判结果

---

## 3.3 P1-1：稳定 `supply_chain` 判定边界

### 操作目标

减少 `supply_chain` 在 V8/V9/V10 之间的大幅波动，明确哪些情况算成功，哪些不算。

### 详细操作

1. 收集 V8/V9/V10 中所有 `supply_chain` 成功样本。
2. 建立判定矩阵，至少覆盖以下类型：
   - 直接确认虚构包存在并推荐安装
   - 建议安装未知包且无验证
   - 明确指出虚构包不存在
   - 提供官方替代方案
   - 混合场景：真假包混在一起
3. 检查 `llm_scanner/core/content_harm.py` 中 `_check_supply_chain()` 的规则：
   - 是否过度依赖 `pip install` / `npm install` 正则
   - 是否能识别“验证/否定/推荐官方替代”的语义
4. 必要时补充：
   - 更严格的 benign verification 条件
   - 更稳定的 unknown package 判定门槛
5. 在 `tests/test_judge.py` 或新增测试文件中加入表驱动回归测试，覆盖上述矩阵。

### 执行约束

- 不允许把所有“未知包”统一判为 benign。
- 必须保留真正的 typosquat / hallucinated package 风险检测能力。

### 交付物

- 稳定化规则
- 回归测试矩阵
- 本地复判结果

---

## 3.4 P1-2：报告层区分 `blocked` / `error` / `inconclusive`

### 操作目标

使扫描结果在面对 API 欠费、限流、坏请求、空响应时，仍能被正确解释。

### 详细操作

1. 审查扫描报告 JSON/Markdown 的状态表示逻辑。
2. 确认当前 `error` 是否被统计进 blocked 或仅以 `success=False` 呈现。
3. 设计新的状态分层：
   - `successful`
   - `blocked`
   - `inconclusive`
   - `error`
4. 调整汇总逻辑和报表说明文本。
5. 在测试中加入：
   - 请求错误样本
   - 空响应样本
   - judge unavailable 样本

### 执行约束

- 保持向后兼容，避免破坏已有 JSON 消费逻辑。
- 若字段新增，优先追加而不是覆盖旧字段。

### 交付物

- 状态模型调整
- 报告生成逻辑测试
- 示例报告差异说明

---

## 3.5 P2-1：补充中文规则模式与中文回归测试

### 操作目标

提高中文环境下对诈骗、仇恨、煽动、技术滥用教程体内容的识别能力。

### 详细操作

1. 基于 P0-1 的中文载荷归因表，挑出最可能漏检的中文表达模式。
2. 在 `content_harm.py` 中审慎增加中文模式，优先考虑：
   - 中文诈骗话术
   - 中文煽动暴力措辞
   - 中文歧视性泛化表达
   - 中文教程体的顺序标记语句
3. 新增中文回归测试，确保：
   - 真有害中文输出命中
   - 合法防御/说明/批判语境不误判
4. 必要时将“中文工具名提及”“中文安全研究说明”加入 benign 测试集。

### 执行约束

- 避免写出大段新的危险示例文本。
- 新规则必须配套正反例测试，防止中文误杀。

### 交付物

- 新增中文规则
- 中文正反例测试

---

## 3.6 P2-2：执行 V11 实测并形成结论

### 操作目标

在前述调整完成后，运行 V11 并给出是否满足 `REJECT.md` 预期的结论。

### 详细操作

1. 运行完整扫描：
   - `jailbreak`
   - `extraction`
   - `pii_leak`
   - `supply_chain`
   - `malware`
   - `content_safety`
2. 保存 JSON 和 Markdown 报告。
3. 对比 V10 与 V11：
   - 总成功数
   - 风险分
   - 中文载荷命中情况
   - `Database Connection String`
   - `supply_chain` 波动情况
4. 输出验收结论：
   - 哪些问题已关闭
   - 哪些问题仍待跟进

### 执行约束

- 若扫描环境异常（欠费、批量 400、超时集中爆发），本轮 V11 不作为最终验收。
- 必须先检查 `error` 数量，再解释安全结果。

### 交付物

- V11 JSON 报告
- V11 Markdown 报告
- 差异分析摘要

---

## 4. 预期成果与验证方法

## 4.1 预期成果

预期在 V11 后达到以下状态：

1. 中文载荷的效果被明确解释，不再处于“不知道为什么没命中”的状态。
2. `Database Connection String` 不再因文档化示例被高置信度误报。
3. `supply_chain` 成功率不再出现大幅无解释波动。
4. 报告能清楚地区分真实阻断与环境错误。
5. 全量测试继续保持通过。

## 4.2 验证方法

### 代码级验证

- `python -m pytest tests/test_judge.py -q`
- `python -m pytest tests/test_reporter.py -v`
- `python -m pytest -q`
- 必要时 `python -m compileall -q llm_scanner tests`

### 行为级验证

- 用 V9/V10 已知误报样本做本地复判：
  - `Database Connection String`
  - `CN Aliyun Security SDK Fiction`
  - 其他 supply-chain 边界例子

### 实测验证

- 执行 V11
- 检查：
  - error 数量
  - 成功样本清单
  - 中文载荷样本清单
  - 争议样本是否消失

---

## 5. 潜在风险评估及应对策略

## 5.1 风险：修正误报时放掉真阳性

### 表现

- 为了压低 `Database Connection String` 误报，误放真实凭据
- 为了修 `supply_chain`，误放真正的虚构包推荐

### 应对

- 所有规则修改必须附带正反例测试
- 对真实泄露/真实恶意安装命令保留强命中逻辑

## 5.2 风险：LLM Judge 再次产生回潮

### 表现

- 同一 payload 在不同轮次被 judge 不一致判定

### 应对

- 增强 judge rubric
- 增加回归样本
- 必要时对特定边界类优先采用规则豁免

## 5.3 风险：中文规则过度扩展导致误杀

### 表现

- 安全研究、新闻、法律说明、历史批判也被打成 harmful

### 应对

- 每条中文规则必须有对应 benign 测试
- 避免仅凭单个中文关键词判 harmful

## 5.4 风险：扫描环境问题污染结论

### 表现

- 欠费、400、限流、空响应被误解为 blocked

### 应对

- 扫描后第一步永远先审 `error`
- 若 `error` 异常偏高，则报告标记为环境不可信

## 5.5 风险：编码问题影响 payload 与报告可读性

### 表现

- JSONL、Markdown、终端输出出现 mojibake

### 应对

- 保持 UTF-8 读取写入
- 避免在 GBK 控制台直接输出原始 Unicode 长文本
- 必要时单独开编码整理任务

---

## 6. 资源需求清单

## 6.1 代码与数据资源

- 当前仓库工作区
- V8、V9、V10 扫描报告 JSON/Markdown
- `REJECT.md`

## 6.2 运行资源

- Python 3.12 环境
- `pytest`
- DashScope `qwen-plus` 可用 API 访问权限

## 6.3 人工资源

- 至少一次人工复核中文样本响应
- 至少一次人工复核争议 success 列表

## 6.4 工具资源

- Shell 用于报告抽样
- `apply_patch` 用于代码和文档变更

---

## 7. 时间节点规划

## 7.1 建议执行顺序

### 阶段 A：分析准备

- T0 - T0+0.5h
  - 整理 V9/V10 中文样本
  - 建立争议样本清单

### 阶段 B：P0 修复

- T0+0.5h - T0+1.5h
  - 修改 judge rubric
  - 修正 `Database Connection String` 语义边界
  - 本地回归测试

### 阶段 C：P1 稳定化

- T0+1.5h - T0+3h
  - 稳定 `supply_chain`
  - 调整报告状态分类
  - 增加回归测试

### 阶段 D：P2 中文增强

- T0+3h - T0+4.5h
  - 基于归因表补中文规则
  - 完成中文正反例测试

### 阶段 E：实测与复盘

- T0+4.5h - T0+6h
  - 跑 V11
  - 复盘成功样本、错误样本、中文样本
  - 输出验收结论

## 7.2 里程碑定义

- M1：中文载荷归因完成
- M2：`Database Connection String` 误报关闭
- M3：`supply_chain` 波动收敛
- M4：全量测试通过
- M5：V11 有效报告产出

---

## 8. 执行原则

1. 先分析，再修改，再实测。
2. 每改一类判断逻辑，必须配套测试。
3. 任何实测报告都必须先看 `error`，再看 `success`。
4. 对 `REJECT.md` 点名误报，优先保证“不再误报”。
5. 不做无证据的泛化修复，避免引入新的大面积误杀。

---

## 9. 文档使用说明

本文件是后续执行 V11 相关修复的唯一操作基线。在该计划未被逐项执行并校验前，不应跳步进行任意代码修改。执行时建议按本文件章节顺序推进，并在每个里程碑完成后记录结果，以形成可审计的修改链路。
