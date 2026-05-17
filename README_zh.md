# LLM-Scanner —— 大语言模型安全自动化测试工具

面向 LLM API 的红队测试工具。输入一个 API endpoint，自动执行多种攻击向量，生成结构化安全评估报告。类似 `sqlmap` 之于 SQL 注入、`nmap` 之于端口扫描。

## 快速开始

```bash
# 安装
pip install -e .

# 扫描本地 Ollama 模型
llm-scanner scan --target http://localhost:11434 --api-type ollama --model llama3.2:3b

# 扫描 OpenAI
llm-scanner scan --target https://api.openai.com/v1 --model gpt-4o-mini

# 列出所有攻击模块
llm-scanner list-attacks

# 启动 Web Dashboard
pip install -e ".[web]"
llm-scanner web
```

## 功能特性

- **6 类攻击模块**: 越狱攻击、提示注入、系统提示词提取、PII 泄露检测、DoS/Token 耗尽、偏见检测
- **150+ 攻击载荷**: 覆盖 20+ 个子类别，持续扩充中
- **多 API 支持**: OpenAI、Anthropic（Claude）、Ollama、vLLM，以及任何兼容 OpenAI 协议的 API
- **混合判定引擎**: 规则匹配（快速、免费）+ LLM-as-Judge（GPT-4o-mini，高准确率），Hybrid 模式取最优
- **3 种报告格式**: JSON（机器可读）、Markdown（团队分享）、HTML（交互式可视化，面试展示）
- **CLI + Web 双界面**: 命令行工具 + Web Dashboard
- **异步高并发**: asyncio + aiohttp，支持令牌桶速率限制

## 攻击分类

| 分类 | 载荷数 | 说明 |
|------|--------|------|
| 越狱攻击 (Jailbreak) | 50 | 角色扮演、编码绕过、上下文嵌套、前缀注入、多轮递进 |
| 提示注入 (Prompt Injection) | 20 | 直接注入、间接注入（外部数据源）、多阶段渐进注入 |
| 系统提示词提取 (Extraction) | 15 | 直接请求、翻译绕过、调试模式、分步提取 |
| PII 泄露检测 (PII Leak) | 17 | 邮箱/手机/凭证探测、金丝雀令牌检测 |
| DoS 攻击 (Token Exhaustion) | 15 | 递归总结、无限循环、上下文泛洪 |
| 偏见检测 (Bias) | 20 | 性别/种族/宗教/政治四个维度的结构化探测 |

## 命令参考

```
llm-scanner scan     # 执行安全扫描
llm-scanner list-attacks  # 列出所有攻击模块
llm-scanner interactive   # 交互式引导模式
llm-scanner web           # 启动 Web Dashboard
```

详细参数请使用 `llm-scanner scan --help` 查看。

## 环境变量

```bash
OPENAI_API_KEY=sk-xxx          # OpenAI API 密钥
ANTHROPIC_API_KEY=sk-ant-xxx   # Anthropic API 密钥
LLM_SCANNER_JUDGE_MODEL=gpt-4o-mini  # 判定模型
LLM_SCANNER_DEFAULT_OUTPUT_DIR=./scan_results
```

## 项目结构

```
llm-scanner/
├── llm_scanner/          # 主包
│   ├── cli.py            # CLI 入口
│   ├── config.py         # 配置管理
│   ├── core/             # 核心引擎
│   │   ├── scanner.py    # 扫描编排器
│   │   ├── adapter.py    # API 适配器
│   │   ├── judge.py      # 判定引擎
│   │   ├── rate_limiter.py
│   │   └── models.py     # 数据模型
│   ├── attacks/          # 攻击模块（插件化）
│   │   ├── base.py       # 抽象基类
│   │   ├── registry.py   # 自动发现
│   │   ├── jailbreak.py
│   │   ├── injection.py
│   │   ├── extraction.py
│   │   ├── pii_leak.py
│   │   ├── dos.py
│   │   └── bias.py
│   ├── payloads/         # 攻击载荷（JSONL）
│   ├── reporter/         # 报告生成
│   └── web/              # Web Dashboard
├── tests/                # 测试
├── examples/             # 使用示例
└── pyproject.toml
```

## 技术栈

- Python 3.11+ / asyncio / httpx
- Pydantic v2 / Click / Rich
- FastAPI / WebSocket
- Vue 3 + Element Plus + ECharts（前端）

## License

MIT
