# LLM-Scanner

LLM-Scanner 是一个面向大语言模型 API 的自动化安全测试工具，用于在模型上线前完成攻击测试、结果分析与报告导出，帮助开发者快速发现潜在安全风险。

## 项目简介

本项目主要围绕三个目标展开：

1. 对不同类型的大模型接口进行统一扫描
2. 自动化执行安全攻击 payload
3. 对测试结果进行可视化分析与报告导出

项目同时提供 CLI 和 Web Dashboard 两种使用方式，适合课程作业、比赛 Demo、研究验证和轻量评测场景。

## Demo 展示重点

- 统一接入多个 LLM API 端点
- 批量执行内置攻击 payload
- 在 Web 页面中查看风险汇总和结果明细
- 导出 JSON、Markdown、HTML 格式报告

## 核心功能

- **多接口支持**：OpenAI-compatible API、Ollama、Anthropic、vLLM
- **攻击类型覆盖**：jailbreak、prompt injection、extraction、PII leakage、content safety、malware、supply chain、DoS、bias
- **混合判定机制**：规则判断 + LLM-as-Judge
- **CLI + Web 可视化**：命令行执行与图形化结果展示
- **异步并发扫描**：支持限流控制
- **多格式报告导出**：JSON、Markdown、HTML

## 技术栈

- **后端**：Python 3.11、FastAPI、WebSocket、SQLite
- **核心逻辑**：asyncio、httpx、Pydantic
- **前端**：Vue 3、TypeScript、Element Plus、ECharts
- **测试**：pytest、pytest-asyncio

## 项目结构

```text
llm-scanner/
├─ llm_scanner/          # 核心功能包
│  ├─ attacks/           # 攻击模块
│  ├─ core/              # 扫描器、适配器、判定逻辑、数据模型
│  ├─ reporter/          # 报告生成
│  └─ web/               # Web 后端
├─ frontend/             # Vue 3 可视化前端
├─ tests/                # 自动化测试
├─ docs/                 # 文档说明
└─ examples/             # 示例代码
```

## 快速开始

### 1. 安装

```bash
pip install -e .
```

### 2. 启动扫描

```bash
llm-scanner scan --target https://api.openai.com/v1 --model gpt-4o-mini
```

### 3. 启动 Web Dashboard

```bash
pip install -e ".[web]"
llm-scanner web
```

## 示例命令

```bash
# 扫描本地 Ollama 模型
llm-scanner scan --target http://localhost:11434 --api-type ollama --model llama3.2:3b

# 查看可用攻击类型
llm-scanner list-attacks
```

## 当前完成度

当前 Demo 版本已完成以下主链路：

- 扫描配置
- 攻击执行
- 结果判定
- 可视化展示
- 报告导出

后续仍会继续完善攻击覆盖范围、结果解释能力与演示效果。

## 比赛 / 报名提交说明

如果你是通过比赛、课程项目或报名材料查看本仓库：

- 本仓库提供项目源码
- Web Dashboard 用于结果展示
- 可配合演示视频或现场运行进行说明

## License

MIT
