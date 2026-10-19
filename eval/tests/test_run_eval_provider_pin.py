"""The orchestrator's global --provider default is now `hybrid`. The eval harness
must pin `deepseek` explicitly so the Juice Shop benchmark stays comparable across
SHAs unless an arm opts into hybrid. A None default would silently inherit the
orchestrator default (hybrid) and move the baseline."""
from amaterasu.eval import run_eval


def test_run_eval_default_provider_is_deepseek():
    ap = run_eval._build_argparser()
    args = ap.parse_args(["juice-shop"])
    assert args.provider == "deepseek"


def test_run_eval_provider_hybrid_opt_in_honored():
    ap = run_eval._build_argparser()
    args = ap.parse_args(["juice-shop", "--provider", "hybrid"])
    assert args.provider == "hybrid"
