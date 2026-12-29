"""Agent Egress SSRF Policy Proxy for sandboxing outbound agent HTTP requests."""
from .core import (
    EgressDecision,
    EgressPolicy,
    EgressPolicyError,
    decode_ip_literal,
    evaluate_egress_url,
    evaluate_redirect_chain,
    is_blocked_ip,
)

__version__ = "0.1.0"
__all__ = [
    "EgressDecision",
    "EgressPolicy",
    "EgressPolicyError",
    "decode_ip_literal",
    "evaluate_egress_url",
    "evaluate_redirect_chain",
    "is_blocked_ip",
]
