"""CLI entrypoint for agent-egress-ssrf-policy-proxy."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import EgressPolicy, EgressPolicyError, evaluate_egress_url


def _demo_run() -> Dict[str, Any]:
    dns_map = {
        "api.github.com": ["140.82.114.6"],
        "rebind.attacker.example": ["93.184.216.34", "169.254.169.254"],
    }
    policy = EgressPolicy(
        allowed_domains=["api.github.com", "*.attacker.example"],
        dns_resolver=lambda h: dns_map.get(h, ["93.184.216.34"]),
    )
    urls = [
        "https://api.github.com/zen",
        "https://user:secret@api.github.com/zen",
        "https://[::ffff:127.0.0.1]/admin",
        "https://2130706433/admin",
        "https://rebind.attacker.example/hook",
    ]
    return {
        "demo": True,
        "decisions": [evaluate_egress_url(u, policy).to_dict() for u in urls],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-egress-ssrf-policy-proxy",
        description="Evaluate outbound agent URLs against SSRF and domain allowlist policies.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in SSRF policy evaluation demos")
    parser.add_argument("--input", type=str, help="Path to JSON file with 'policy' and 'urls'")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        result = _demo_run()
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            for d in result["decisions"]:
                print(f"[{d['code']}] allowed={d['allowed']} url={d['url']} -> {d['reason']}")
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        pol_cfg = payload.get("policy", {})
        policy = EgressPolicy(
            allowed_domains=pol_cfg.get("allowed_domains", []),
            allowed_ports=set(pol_cfg.get("allowed_ports", [443])),
            allow_http=bool(pol_cfg.get("allow_http", False)),
            allow_private_ips=bool(pol_cfg.get("allow_private_ips", False)),
            allow_ip_literals=bool(pol_cfg.get("allow_ip_literals", False)),
        )
        urls = payload.get("urls", [])
        decisions = [evaluate_egress_url(u, policy) for u in urls]
    except (OSError, json.JSONDecodeError, EgressPolicyError, TypeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    all_allowed = all(d.allowed for d in decisions)
    if args.json:
        print(json.dumps({"all_allowed": all_allowed, "decisions": [d.to_dict() for d in decisions]}, indent=2))
    else:
        for d in decisions:
            print(f"[{d.code}] allowed={d.allowed} url={d.url}")
    return 0 if all_allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
