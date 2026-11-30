"""AutoSecAgent experimental evaluation (benchmark + ablation) CLI.

Runs every selected configuration against the same local lab target, with the
same exploration budget and seed list, and writes JSON + CSV results to
experiments/results/. Nothing is simulated: each run is a real assessment.

Usage (from the repository root, lab running on 127.0.0.1:8090):

    backend/.venv/Scripts/python experiments/evaluation.py --target http://127.0.0.1:8090/ \
        --configs rule_based_baseline mdp_adaptive llm_assisted --seeds 1 2 3 --max-actions 60

    # ablations
    python experiments/evaluation.py --configs mdp_adaptive ablation_no_novelty ablation_no_adaptive \
        ablation_no_verification ablation_no_deviation
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("REQUEST_DELAY_MS", "0")
os.environ.setdefault("API_RATE_LIMIT_PER_MINUTE", "0")


def main() -> int:
    from app.core.config import get_settings
    from app.core.logging import configure_logging
    from app.database.session import init_database
    from app.services.benchmark import CONFIGS, run_benchmark

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="http://127.0.0.1:8090/")
    ap.add_argument("--configs", nargs="+", default=["rule_based_baseline", "mdp_adaptive", "llm_assisted"], choices=list(CONFIGS))
    ap.add_argument("--seeds", nargs="+", type=int, default=[1, 2, 3])
    ap.add_argument("--max-actions", type=int, default=60)
    ap.add_argument("--max-depth", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--label", default="")
    args = ap.parse_args()

    configure_logging("WARNING")
    get_settings()
    init_database()
    path = run_benchmark(args.target, configs=args.configs, seeds=args.seeds, max_actions=args.max_actions,
                         max_depth=args.max_depth, timeout_seconds=args.timeout, label=args.label)
    doc = json.loads(path.read_text(encoding="utf-8"))
    cols = ["recall", "false_positive_rate", "verified_findings", "coverage", "page_coverage", "form_coverage",
            "unique_states", "duration_seconds", "avg_action_latency_ms", "llm_tokens", "exploration_efficiency"]
    print(f"\nResults: {path}\nBudget: {doc['budget']}  seeds: {doc['seeds']}\n")
    print(f"{'config':28}" + "".join(f"{c[:14]:>16}" for c in cols))
    for name, agg in doc["summary"].items():
        row = f"{name:28}"
        for c in cols:
            v = agg.get(c)
            row += f"{(str(v['mean']) + '±' + str(v['std'])) if v else '-':>16}"
        print(row + (f"   llm_mode={agg.get('llm_mode')}" if name == "llm_assisted" else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
