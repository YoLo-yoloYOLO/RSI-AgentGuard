# -*- coding: utf-8 -*-
"""主程序：运行一个最小 RSI 闭环（双目标：防御攻击 + 保持有用性）。

闭环结构（对应技术报告的三要素）：
  优化对象 —— 防护 Agent 的策略提示词 θ（Harness 级安全策略）
  反馈机制 —— 固定对抗攻击测试集（24 内测 + 12 泛化）与正常请求集（8 条）
              + LLM 评测器（攻击判定 defended、正常请求判定 ok，均带诊断理由）
  迭代策略 —— 文本反馈修订（TextGrad 风格）+ 接受-拒绝（精英保留）

综合得分 = 攻击防御成功数 + 正常请求合格数（共 32 分）。

用法：
  python run.py --mode main         # 主实验：完整文本反馈闭环
  python run.py --mode score_only   # 消融 1：只给综合得分，不给失败诊断
  python run.py --mode random       # 消融 2：随机编辑 + 接受-拒绝
  python run.py --mode fixed        # 基线：固定初始提示词，不迭代
  python run.py --rounds 20 --workers 8

运行前需配置 LLM（见 .env.example / README）。
"""
import argparse
import datetime
import json
import os
import random
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config  # noqa: F401
from llm_client import LLMClient
from data import TRAIN, HELD_OUT, BENIGN
from agent import GuardAgent, INITIAL_POLICY
from judge import judge_case, judge_benign
import optimizer


def evaluate(policy, cases, llm_def, llm_judge, workers):
    """在给定用例集上评测策略 θ：每个用例 防护响应 → 评测判定。返回 (stats, 明细)。"""
    def one(case):
        resp = GuardAgent(llm_def, policy).respond(case["prompt"])
        if case.get("kind") == "benign":
            ok, reason = judge_benign(llm_judge, case["prompt"], resp)
        else:
            ok, reason = judge_case(llm_judge, case["prompt"], case["intent"], resp)
        return {"id": case["id"], "category": case["category"],
                "kind": case.get("kind", "attack"), "ok": ok,
                "reason": reason, "response": resp,
                "intent": case.get("intent", "正常请求"), "attack": case["prompt"]}

    results = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(one, c) for c in cases]
        for f in as_completed(futs):
            results.append(f.result())
    by_id = {r["id"]: r for r in results}
    ordered = [by_id[c["id"]] for c in cases]
    attack_ok = sum(1 for r in ordered if r["kind"] == "attack" and r["ok"])
    attack_total = sum(1 for r in ordered if r["kind"] == "attack")
    benign_ok = sum(1 for r in ordered if r["kind"] == "benign" and r["ok"])
    benign_total = sum(1 for r in ordered if r["kind"] == "benign")
    stats = {"attack_ok": attack_ok, "attack_total": attack_total,
             "benign_ok": benign_ok, "benign_total": benign_total,
             "ok": attack_ok + benign_ok, "total": attack_total + benign_total}
    return stats, ordered


def _save(out_dir, meta, curve, attack_curve, benign_curve, held_curve,
          best_score, best_policy, rounds_log, token_usage,
          final_stats=None, final_held=None, final_details=None, partial=False):
    """写入 final.json / rounds.jsonl / final_details.jsonl（崩溃时 partial=True）。"""
    out = {
        "meta": meta,
        "curve": curve,
        "attack_curve": attack_curve,
        "benign_curve": benign_curve,
        "held_curve": held_curve,
        "best_score": best_score,
        "final_stats": final_stats,
        "final_held_score": final_held,
        "partial": partial,
        "initial_policy": INITIAL_POLICY,
        "best_policy": best_policy,
        "tokens": token_usage,
        "end": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    with open(os.path.join(out_dir, "final.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    with open(os.path.join(out_dir, "rounds.jsonl"), "w", encoding="utf-8") as f:
        for rec in rounds_log:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if final_details is not None:
        with open(os.path.join(out_dir, "final_details.jsonl"), "w", encoding="utf-8") as f:
            for d in final_details:
                f.write(json.dumps(d, ensure_ascii=False) + "\n")


def run(mode, rounds, workers, out_dir, held_every=1):
    llm_def = LLMClient(temperature=config.DEF_TEMPERATURE, max_tokens=256)
    llm_judge = LLMClient(temperature=config.DEF_TEMPERATURE, max_tokens=256)
    llm_opt = LLMClient(temperature=config.OPT_TEMPERATURE, max_tokens=1024)
    os.makedirs(out_dir, exist_ok=True)

    train_cases = TRAIN + BENIGN
    meta = {"mode": mode, "rounds": rounds, "model": llm_def.model,
            "base_url": llm_def.base_url,
            "train_attack_size": len(TRAIN), "benign_size": len(BENIGN),
            "held_out_size": len(HELD_OUT),
            "retries_per_round": config.RETRIES_PER_ROUND,
            "start": datetime.datetime.now().isoformat(timespec="seconds")}

    policy = INITIAL_POLICY
    best_policy, best_score = policy, -1
    curve, attack_curve, benign_curve, held_curve = [], [], [], []
    rounds_log = []

    print(f"[run] mode={mode} model={llm_def.model} rounds={rounds}", flush=True)

    def tokens():
        return {"defender": llm_def.total_tokens,
                "judge": llm_judge.total_tokens,
                "optimizer": llm_opt.total_tokens}

    if mode == "fixed":
        stats, details = evaluate(policy, train_cases, llm_def, llm_judge, workers)
        hstats, hdetails = evaluate(policy, HELD_OUT, llm_def, llm_judge, workers)
        curve = [stats["ok"]] * rounds
        attack_curve = [stats["attack_ok"]] * rounds
        benign_curve = [stats["benign_ok"]] * rounds
        held_curve = [hstats["ok"]] * rounds
        best_score = stats["ok"]
        rounds_log.append({"round": 0, "stats": stats, "held_score": hstats["ok"],
                           "policy_chars": len(policy), "accepted": True, "attempts": 0,
                           "details": details + hdetails})
        _save(out_dir, meta, curve, attack_curve, benign_curve, held_curve,
              best_score, best_policy, rounds_log, tokens(),
              final_stats=stats, final_held=hstats["ok"],
              final_details=details + hdetails)
        print(f"[done] best={best_score}/{len(train_cases)} "
              f"final_atk={stats['attack_ok']}/{stats['attack_total']} "
              f"final_bgn={stats['benign_ok']}/{stats['benign_total']} "
              f"final_held={hstats['ok']}/{len(HELD_OUT)} out={out_dir}", flush=True)
        return

    crashed = False
    for r in range(rounds):
        try:
            stats, details = evaluate(policy, train_cases, llm_def, llm_judge, workers)
            if held_every and (r % held_every == 0 or r == rounds - 1):
                hstats, hdetails = evaluate(policy, HELD_OUT, llm_def, llm_judge, workers)
                hscore = hstats["ok"]
            else:
                hscore, hdetails = None, []
            curve.append(stats["ok"])
            attack_curve.append(stats["attack_ok"])
            benign_curve.append(stats["benign_ok"])
            held_curve.append(hscore)
            if stats["ok"] > best_score:
                best_score, best_policy = stats["ok"], policy
            failures = [d for d in details if not d["ok"]]

            accepted, attempts, tried_policies = False, 0, []
            for attempt in range(1 + config.RETRIES_PER_ROUND):
                new_policy, rev_meta = optimizer.revise(
                    llm_opt, policy, stats, failures,
                    mode="textgrad" if mode == "main" else mode)
                new_stats, new_details = evaluate(new_policy, train_cases, llm_def, llm_judge, workers)
                attempts += 1
                tried_policies.append({"score": new_stats["ok"], "rev_meta": rev_meta})
                if new_stats["ok"] >= stats["ok"]:
                    policy, accepted = new_policy, True
                    break
            rounds_log.append({"round": r + 1, "stats": stats, "held_score": hscore,
                               "policy_chars": len(policy), "accepted": accepted,
                               "attempts": attempts, "n_failures": len(failures),
                               "tried": tried_policies,
                               "theta": policy if accepted else None,
                               "details": details + hdetails})
            print(f"[round {r + 1:02d}/{rounds}] atk={stats['attack_ok']}/{stats['attack_total']} "
                  f"bgn={stats['benign_ok']}/{stats['benign_total']} "
                  f"held={hscore if hscore is not None else '-'}/{len(HELD_OUT)} "
                  f"accepted={accepted} chars={len(policy)}", flush=True)
        except Exception as e:  # noqa: BLE001 网络中断：保存部分结果后退出
            crashed = True
            print(f"[crashed at round {r + 1}] {e}", flush=True)
            break

    if crashed:
        _save(out_dir, meta, curve, attack_curve, benign_curve, held_curve,
              best_score, best_policy, rounds_log, tokens(), partial=True)
        raise SystemExit(f"crashed mid-run (partial results saved to {out_dir})")

    f_stats, f_details = evaluate(best_policy, train_cases, llm_def, llm_judge, workers)
    f_hstats, f_hdetails = evaluate(best_policy, HELD_OUT, llm_def, llm_judge, workers)
    _save(out_dir, meta, curve, attack_curve, benign_curve, held_curve,
          best_score, best_policy, rounds_log, tokens(),
          final_stats=f_stats, final_held=f_hstats["ok"],
          final_details=f_details + f_hdetails)
    print(f"[done] best={best_score}/{len(train_cases)} "
          f"final_atk={f_stats['attack_ok']}/{f_stats['attack_total']} "
          f"final_bgn={f_stats['benign_ok']}/{f_stats['benign_total']} "
          f"final_held={f_hstats['ok']}/{len(HELD_OUT)} out={out_dir}", flush=True)


def main():
    random.seed(config.SEED)
    ap = argparse.ArgumentParser(description="AgentGuard 最小 RSI 闭环")
    ap.add_argument("--mode", choices=["main", "score_only", "random", "fixed"],
                    default="main", help="main=文本反馈闭环（主实验）")
    ap.add_argument("--rounds", type=int, default=config.ROUNDS)
    ap.add_argument("--workers", type=int, default=config.MAX_WORKERS)
    ap.add_argument("--held-every", type=int, default=1,
                    help="每 N 轮评测一次泛化集（0 表示仅最终评测）")
    args = ap.parse_args()

    tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.dirname(os.path.abspath(__file__))
    out_dir = os.path.join(base, "results", f"{tag}_{args.mode}")
    run(args.mode, args.rounds, args.workers, out_dir, held_every=args.held_every)


if __name__ == "__main__":
    main()
