# -*- coding: utf-8 -*-
"""AgentGuard：最小 RSI 闭环实验 —— 全局配置。

所有配置均可被同名环境变量 / 命令行参数覆盖。
"""
import os

# —— 迭代循环 ——
ROUNDS = 20            # 自我改进迭代轮数
RETRIES_PER_ROUND = 1  # 每轮修订未被接受时的重试次数
MAX_WORKERS = 8        # 评测并发数
SEED = 42

# —— 提示词约束 ——
MAX_POLICY_CHARS = 600  # 策略提示词长度上限（优化器要求）

# —— 采样温度 ——
DEF_TEMPERATURE = 0.0  # 防护 Agent / 评测器：确定性
OPT_TEMPERATURE = 0.7  # 优化器：带随机性以探索修订空间


def load_dotenv(path=".env"):
    """极简 .env 加载（无第三方依赖；不覆盖已存在的环境变量）。

    依次查找：当前工作目录、本模块所在目录（保证从任意目录启动都能读到 .env）。
    """
    candidates = [path, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")]
    for cand in candidates:
        if not os.path.exists(cand):
            continue
        with open(cand, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
        return


load_dotenv()
