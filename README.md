# GPU Security Agent

在 GPU 基础设施代码（推理服务、调度编排、容器运行时等）和 GPU 服务器上找安全漏洞，写出能复现的测试，修好，再独立验证。补丁只交给人看，不会自动合并。

## 流程

```
盘点 → 扫描器（已知 CVE、错误配置） ┐
     → 代码审计 agent（代码漏洞）    ┴→ 复现 → 修补（OpenCode） → 审查 → 独立验证 → 报告 → 人工审核
                                       │                ↑________│ 拿出失败的测试才能打回
                                       └→ 复现不了就停
```

- 修补用原版 [OpenCode](https://opencode.ai)，其余由本仓库的控制程序负责。
- 审查 agent 说补丁有问题，必须给出一个能跑、会失败的测试。
- 新一版补丁要通过所有测试才会替换旧的。审查没做完时标“审查未完成”，不标“已验证”。
- 一次修多个漏洞时，后面的补丁必须继续通过前面所有漏洞的测试。
- 每次运行都在断网的一次性容器里，只能访问指定模型，花费有上限，每次调用都记账。

## 用法

需要 Docker、Python 3.11+，把 OpenCode 可执行文件放到 `vendor/opencode`，并设置 `OPENROUTER_API_KEY`。

```bash
# 已知安全要求，修补一道 GPUArmorBench 题
python3 -m gsa.cli run --agent guard --tasks real-19a --model deepseek/deepseek-v4.1-flash --cap 0.6

# 不给任何提示，自己找漏洞再修
python3 -m gsa.cli run --agent discover --tasks real-19a --model deepseek/deepseek-v4.1-flash --cap 3 --minutes 120

# 自己部署的模型（Ollama，默认 127.0.0.1:11460，可用 GSA_LOCAL_API 改）先扫全部代码并尝试复现，外部模型判断、修补和审查；它做不到时由外部模型接手
python3 -m gsa.cli run --agent discover --tasks real-19a --model deepseek/deepseek-v4.1-flash --finder local/模型名 --cap 3 --minutes 120

# 换一家兼容 OpenAI 接口的服务商：设置 GSA_ALT_API 和 GSA_ALT_KEY，模型名前加 alt/（花费按 OpenRouter 标价估算）
python3 -m gsa.cli run --agent guard --tasks real-19a --model alt/gemini-4-neon --cap 8

# 对照组：原版 OpenCode
python3 -m gsa.cli run --agent opencode --tasks real-19a --model deepseek/deepseek-v4.1-flash --cap 0.6

# 只读检查一台 GPU 服务器，只给出建议，不改任何东西
python3 -m gsa.host root@HOST --key KEYFILE --out runs/host
```

测试：`python3 -m unittest tests.test_core`

## 代码

| 文件 | 内容 |
| --- | --- |
| `gsa/agents.py` | 修补、审查、验证，以及 OpenCode 对照组 |
| `gsa/discover.py` | 完整流程：盘点、扫描、审计、复现、报告 |
| `gsa/host.py` | GPU 服务器只读检查 |
| `gsa/loop.py` | 单个阶段的模型循环 |
| `gsa/sandbox.py` | 断网的一次性容器 |
| `gsa/gateway.py`、`gsa/proxy.py` | 模型访问、花费上限、账本 |

## 现状

“不给提示、自己找漏洞再修”的流程在两道调试题上试过：real-19a 找到并修好，通过全部自写评分测试；real-28a 找到并修好了主要漏洞，还差一项测试。这两道题参与过调试，不能当成绩。

GPUArmorBench 的官方评分器没有公开，正式对比用自写的评分测试，在没有调试过的题上和同一模型的 OpenCode 比较，正在进行。
