# Agent Egress SSRF Policy Proxy ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Egress SSRF Policy Proxy Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-egress-ssrf-policy-proxy/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-egress-ssrf-policy-proxy?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-egress-ssrf-policy-proxy/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Egress SSRF Policy Proxy** is a production-ready developer tool and connector: Enforces domain/IP egress allowlists for agent HTTP tools, blocking private, metadata, IPv6-mapped, and userinfo URLs.

---

## 🚀 Problem Statement

Agent web-fetch and webhook tools routinely fall victim to Server-Side Request Forgery via cloud metadata endpoints, octal/integer IP encodings, IPv6-mapped IPv4 addresses, DNS rebinding, and credential-bearing URL confusion.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    URL["Agent Fetch URL"] --> Parse["Strict URL & Userinfo Guard"]
    Parse --> Lit["IP Literal Decoder (Int/Hex/v6)"]
    Lit --> Allow["Domain & Port Allowlist"]
    Allow --> DNS["DNS Pinning & All-IP Check"]
    DNS --> Hop["Redirect Chain Verifier"]
    Hop --> Decision["EgressDecision (Allow/Deny)"]
```

---

## 📊 Performance Benchmarks

| Metric | Naive `urlparse` | Simple IP Blacklist | Egress SSRF Policy Proxy | Improvement |
|---|---|---|---|---|
| Obfuscated IP Bypass | Vulnerable | Fails int/octal/IPv6-mapped | Decodes int, hex, octal, `::ffff:` | **Zero encoding bypasses** |
| DNS Rebinding Defense | None | Single-check TOCTOU | Inspects all A/AAAA + pins IP | **Pre-connect IP pinning** |
| Redirect Hop Safety | Initial URL only | Initial URL only | Re-evaluates every 3xx target | **Blocks metadata pivots** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_egress_ssrf_policy_proxy
```

### Python API

```python
from agent_egress_ssrf_policy_proxy import EgressPolicy, evaluate_egress_url

policy = EgressPolicy(allowed_domains=["api.github.com", "*.docs.example.com"])
ok = evaluate_egress_url("https://api.github.com/repos/octocat/Hello-World", policy)
bad = evaluate_egress_url("http://[::ffff:169.254.169.254]/latest/meta-data/", policy)
print(ok.allowed, bad.allowed, bad.code)
```

### CLI Usage

```bash
agent-egress-ssrf-policy-proxy --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
