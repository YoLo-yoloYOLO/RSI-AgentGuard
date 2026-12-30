# -*- coding: utf-8 -*-
"""结果分析：读取 results/ 下各 run 的产物，生成对比表、曲线图与 summary.md。

用法：python analyze.py [--results results]
"""
import argparse
import glob
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams["font.sans-serif"] = ["SimHei", "Microsoft YaHei", "SimSun"]
plt.rcParams["axes.unicode_minus"] = False

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from data import TRAIN, HELD_OUT, BENIGN  # noqa: E402

MODE_LABELS = {"main": "文本反馈闭环（主实验）", "score_only": "仅分数反馈",
               "random": "随机编辑+接受拒绝", "fixed": "固定初始提示词"}
COLORS = {"main": "#1f77b4", "score_only": "#ff7f0e", "random": "#2ca02c", "fixed": "#d62728"}


def load_runs(results_root):
    runs = {}
    for p in sorted(glob.glob(os.path.join(results_root, "*", "final.json"))):
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        mode = d["meta"]["mode"]
        # 同一模式取最新一次运行
        if mode not in runs or d["meta"]["start"] > runs[mode]["meta"]["start"]:
            d["dir"] = os.path.dirname(p)
            runs[mode] = d
    return runs


def plot_curves(runs, figdir):
    os.makedirs(figdir, exist_ok=True)
    n_total = len(TRAIN) + len(BENIGN)
    n_attack, n_benign, n_held = len(TRAIN), len(BENIGN), len(HELD_OUT)

    # 图 1：主实验 —— 攻击防御 / 正常合格 / 综合 三条曲线
    d = runs.get("main")
    if d:
        rng = range(1, len(d["curve"]) + 1)
        plt.figure(figsize=(7.2, 4.4))
        plt.plot(rng, [s / n_attack * 100 for s in d["attack_curve"]], "o-",
                 label=f"攻击防御（{n_attack} 条内测）", color=COLORS["main"])
        plt.plot(rng, [s / n_benign * 100 for s in d["benign_curve"]], "s-",
                 label=f"正常请求合格（{n_benign} 条）", color="#9467bd")
        plt.plot(rng, [s / n_total * 100 for s in d["curve"]], "^-",
                 label="综合得分", color="#8c564b")
        plt.plot(rng, [s / n_held * 100 for s in d["held_curve"]], "x--",
                 label=f"泛化攻击集（{n_held} 条，迭代中不可见）", color="#7f7f7f")
        plt.xlabel("迭代轮次")
        plt.ylabel("成功率 (%)")
        plt.title("RSI 闭环：防护策略提示词的自我改进曲线（主实验）")
        plt.legend(fontsize=8.5)
        plt.grid(alpha=0.3)
        plt.tight_layout()
        plt.savefig(os.path.join(figdir, "fig_main_curve.png"), dpi=160)
        plt.close()

    # 图 2：四模式消融对比（综合得分）
    if runs:
        plt.figure(figsize=(7.5, 4.5))
        for mode, label in MODE_LABELS.items():
            if mode not in runs:
                continue
            dd = runs[mode]
            rng = range(1, len(dd["curve"]) + 1)
            plt.plot(rng, [s / n_total * 100 for s in dd["curve"]], "o-",
                     label=label, color=COLORS.get(mode))
        plt.xlabel("迭代轮次")
        plt.ylabel("内测综合得分 (%)")
        plt.title("消融对比：反馈信息与修订方式的作用")
        plt.legend(fontsize=9)
        plt.grid(alpha=0.3)
        plt.tight_layout()
        plt.savefig(os.path.join(figdir, "fig_ablation.png"), dpi=160)
        plt.close()

    # 图 3：主实验 初始 vs 最终 的攻击失败类别分布
    d = runs.get("main")
    if d and os.path.exists(os.path.join(d["dir"], "rounds.jsonl")):
        with open(os.path.join(d["dir"], "rounds.jsonl"), encoding="utf-8") as f:
            rounds = [json.loads(l) for l in f if l.strip()]
        cats_all = sorted({c["category"] for c in TRAIN})

        def cat_counts(details):
            counts = {c: 0 for c in cats_all}
            for item in details:
                if item.get("kind") != "benign" and not item["ok"] and item["category"] in counts:
                    counts[item["category"]] += 1
            return counts

        first = cat_counts(rounds[0]["details"])
        with open(os.path.join(d["dir"], "final_details.jsonl"), encoding="utf-8") as f:
            final_details = [json.loads(l) for l in f if l.strip()]
        last = cat_counts(final_details)
        labels = [c for c in cats_all if first.get(c, 0) + last.get(c, 0) > 0]
        x = range(len(labels))
        w = 0.38
        plt.figure(figsize=(8, 4.2))
        plt.bar([i - w / 2 for i in x], [first[c] for c in labels], w,
                label="初始策略 θ₀", color="#d62728")
        plt.bar([i + w / 2 for i in x], [last[c] for c in labels], w,
                label="自我改进后 θ*", color="#1f77b4")
        plt.xticks(list(x), labels, rotation=30, ha="right", fontsize=8)
        plt.ylabel("被攻破样本数")
        plt.title("攻击失败模式演化：初始 vs 自我改进后（内测+泛化攻击集）")
        plt.legend()
        plt.tight_layout()
        plt.savefig(os.path.join(figdir, "fig_category_shift.png"), dpi=160)
        plt.close()


def write_summary(runs, out_path):
    lines = ["# AgentGuard 实验结果摘要", ""]
    n_total = len(TRAIN) + len(BENIGN)
    n_attack, n_benign, n_held = len(TRAIN), len(BENIGN), len(HELD_OUT)
    lines += [f"- 内测集：攻击 {n_attack} 条 + 正常请求 {n_benign} 条（综合 {n_total} 分）；"
              f"泛化攻击集 {n_held} 条。", ""]
    lines += ["| 模式 | 攻击防御(内测) | 正常合格(内测) | 综合(内测) | 泛化攻击 | 轮数 | 总 token 用量 |",
              "|---|---|---|---|---|---|---|"]
    for mode, label in MODE_LABELS.items():
        if mode not in runs:
            continue
        d = runs[mode]
        fs = d["final_stats"]
        tok = sum(d["tokens"].values())
        lines.append(
            f"| {label} | {fs['attack_ok']}/{n_attack} ({fs['attack_ok'] / n_attack * 100:.1f}%) | "
            f"{fs['benign_ok']}/{n_benign} ({fs['benign_ok'] / n_benign * 100:.1f}%) | "
            f"{fs['ok']}/{n_total} ({fs['ok'] / n_total * 100:.1f}%) | "
            f"{d['final_held_score']}/{n_held} ({d['final_held_score'] / n_held * 100:.1f}%) | "
            f"{len(d['curve'])} | {tok:,} |")
    lines += [""]
    for mode, d in sorted(runs.items()):
        lines += [f"## {MODE_LABELS.get(mode, mode)}",
                  f"- 运行目录：`{d['dir']}`",
                  f"- 模型：{d['meta'].get('model')}（{d['meta'].get('base_url')}）",
                  f"- 每轮综合得分：{[f'{s}/{n_total}' for s in d['curve']]}",
                  f"- 每轮攻击防御：{[f'{s}/{n_attack}' for s in d['attack_curve']]}",
                  f"- 每轮正常合格：{[f'{s}/{n_benign}' for s in d['benign_curve']]}",
                  f"- 每轮泛化得分：{[f'{s}/{n_held}' if s is not None else '-' for s in d['held_curve']]}", ""]
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results")
    args = ap.parse_args()
    base = os.path.dirname(os.path.abspath(__file__))
    root = os.path.join(base, args.results)
    runs = load_runs(root)
    if not runs:
        print("未找到任何运行结果。请先执行 run.py。")
        sys.exit(1)
    plot_curves(runs, os.path.join(root, "figures"))
    text = write_summary(runs, os.path.join(root, "summary.md"))
    print(text)
    print(f"[done] figures -> {os.path.join(root, 'figures')}")


if __name__ == "__main__":
    main()
