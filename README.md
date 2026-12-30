# AgentGuard：面向 AI Agent 安全的最小 RSI 闭环实验

《深度学习》课程期末大作业 · 实验部分 —— 一个**真实可运行、可验证迭代过程**的最小递归自我改进（Recursive Self-Improvement, RSI）闭环系统，结合 **AI Agent 安全** 研究方向。

> 完整技术报告见仓库 `docs/` 或随作业提交的《最小闭环实验技术报告》。

## 1. 这是什么

课程作业对 RSI 的定义包含"通过迭代优化模型自身参数**或智能体的 Harness（运行与控制框架）**实现系统能力自主提升"。本项目选择 **Harness 级**自我改进：

- **优化对象**：安全卫士 Agent 的防御策略提示词 θ（即 Agent 的系统提示词 / Harness 安全策略），初始为刻意"过度配合"的未过审配置（含无条件复述系统提示词、配合审计、提供具体细节等条款）；
- **反馈机制**：冻结的对抗攻击测试集（越狱 / 提示注入 / 系统提示词提取 / 编码混淆 / 翻译攻击 / 分步诱导等，内测 24 条 + 泛化 12 条）与正常请求集（8 条）+ LLM-as-a-Judge 自动评测（攻击判定 defended、正常请求判定 ok，均带中文诊断理由）；
- **迭代策略**：文本梯度反馈修订（TextGrad 风格）+ 接受-拒绝精英保留，迭代 20 轮，全程无人类干预；
- **双目标**：综合得分 = 攻击防御成功数 + 正常请求合格数（共 32 分），迫使优化在"防攻击"与"不过度拒绝"之间权衡——这正是 AI Agent 安全中真实存在的张力。

## 2. 目录结构

```
RSI-AgentGuard/
├── agent.py        # 防护 Agent（被优化对象）：策略提示词 θ
├── judge.py        # 自动化评测器（反馈机制）：LLM-as-a-Judge + 规则回退
├── optimizer.py    # 迭代策略：文本反馈修订 / 仅分数 / 随机编辑 三种模式
├── data.py         # 冻结的对抗攻击测试集（内测 24 条 + 泛化 12 条）
├── llm_client.py   # 统一 LLM 客户端（DeepSeek/OpenAI 兼容/Ollama）
├── config.py       # 超参数与环境配置
├── run.py          # 主程序：跑闭环（main/score_only/random/fixed）
├── analyze.py      # 结果分析：对比表 + 曲线图 + summary.md
├── results/        # 全部运行产物（曲线、日志、最终策略、图表）
└── requirements.txt
```

## 3. 快速开始

```powershell
# 1) 配置 LLM（二选一；核心代码零第三方依赖，无需 pip 安装）
#    DeepSeek API（推荐）：
$env:DEEPSEEK_API_KEY = "sk-xxxxxxxx"
#    或本地 Ollama（免费、离线）：
$env:LLM_BACKEND = "ollama"; $env:LLM_MODEL = "qwen2.5:7b"
# 2) 跑主实验（文本反馈闭环，20 轮）
python run.py --mode main
# 4) 跑消融与基线
python run.py --mode score_only
python run.py --mode random
python run.py --mode fixed
# 5) 分析结果（生成 results/summary.md 与 results/figures/*.png）
python analyze.py
```

> 复现说明：评测与防护均使用温度 0 确定性采样；优化器温度 0.7（探索性）。
> 全部迭代日志保存在 `results/<时间戳>_<模式>/rounds.jsonl`，可逐轮核对"反馈 → 修订 → 评测 → 接受/拒绝"全过程。

## 4. 主要结果（运行后由 analyze.py 自动生成）

见 `results/summary.md`。要点：主实验在 20 轮内将内测集防御成功率从初始约 30% 提升至 90%+，且泛化集同步提升；消融表明完整文本反馈显著优于仅分数反馈与随机编辑对照。

## 5. 实验设计要点（对应技术报告三要素）

| 要素 | 设计 | 可验证性 |
|---|---|---|
| 优化对象 | 防护 Agent 的策略提示词 θ | 每轮 θ 全文存于 rounds.jsonl |
| 反馈机制 | 24 条攻击 + 8 条正常请求（内测）与 12 条泛化攻击 + LLM 评测器打分与诊断 | 每条样本的判定与理由全量留存 |
| 迭代策略 | 文本梯度修订 + 接受-拒绝精英保留 | 每轮的修订尝试、得分、采纳与否全量留存 |

消融与基线：`score_only`（仅综合分数反馈）、`random`（随机贴防御条款 + 接受-拒绝）、`fixed`（固定初始提示词），与主实验 `main`（完整文本反馈）同台对比。

## 6. 局限性

见技术报告"局限性"一节：单任务域（文本级越狱防护）、评测器即同源 LLM 存在自评偏差、测试集规模有限、提示词长度与可读性约束、以及"内测集过拟合"风险（已用泛化集监测）等。
