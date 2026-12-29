"""Core SSRF prevention, IP canonicalization, DNS pinning, and egress allowlist engine."""
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlparse


IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
DnsResolver = Callable[[str], Sequence[str]]

CLOUD_METADATA_IPS: Set[str] = {
    "169.254.169.254",
    "100.100.100.200",
    "169.254.170.2",
    "fd00:ec2::254",
}
DEFAULT_BLOCKED_DOMAINS: Tuple[str, ...] = (
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
)
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


class EgressPolicyError(ValueError):
    """Raised when an invalid egress policy or malformed input is provided."""


@dataclass
class EgressPolicy:
    """Configuration for outbound agent HTTP/HTTPS egress filtering."""

    allowed_domains: Sequence[str] = field(default_factory=list)
    allowed_ports: Set[int] = field(default_factory=lambda: {443})
    allow_http: bool = False
    allow_private_ips: bool = False
    allow_userinfo: bool = False
    allow_ip_literals: bool = False
    blocked_domains: Sequence[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_DOMAINS))
    dns_resolver: Optional[DnsResolver] = None
    require_dns_resolution: bool = False

    def __post_init__(self) -> None:
        if not self.allowed_ports:
            raise EgressPolicyError("allowed_ports cannot be empty.")
        for port in self.allowed_ports:
            if not isinstance(port, int) or not (1 <= port <= 65535):
                raise EgressPolicyError(f"Invalid port in allowed_ports: {port!r}")
        if self.allow_http and 80 not in self.allowed_ports:
            self.allowed_ports = set(self.allowed_ports) | {80}


@dataclass(frozen=True)
class EgressDecision:
    """Structured allow/deny decision for an outbound URL check."""

    url: str
    allowed: bool
    code: str
    reason: str
    scheme: str = ""
    normalized_host: str = ""
    port: Optional[int] = None
    resolved_ips: Tuple[str, ...] = ()
    pinned_ip: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "allowed": self.allowed,
            "code": self.code,
            "reason": self.reason,
            "scheme": self.scheme,
            "normalized_host": self.normalized_host,
            "port": self.port,
            "resolved_ips": list(self.resolved_ips),
            "pinned_ip": self.pinned_ip,
        }


def _parse_int_or_octal_octet(part: str) -> Optional[int]:
    if not part:
        return None
    try:
        if part.lower().startswith("0x"):
            val = int(part, 16)
        elif len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
            val = int(part, 8)
        elif part.isdigit():
            val = int(part, 10)
        else:
            return None
    except ValueError:
        return None
    return val if 0 <= val <= 0xFFFFFFFF else None


def decode_ip_literal(host: str) -> Optional[IPAddress]:
    """Decode standard, integer, hex, octal, shortened, or IPv6-mapped IP literals."""
    cleaned = host.strip().rstrip(".").strip("[]")
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    if not cleaned:
        return None

    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4:
        nums = [_parse_int_or_octal_octet(p) for p in parts]
        if all(n is not None for n in nums):
            if len(nums) == 1:
                val = nums[0]  # type: ignore[assignment]
                if 0 <= val <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(val)
            elif len(nums) == 2 and nums[0] <= 255 and nums[1] <= 0xFFFFFF:
                val = (nums[0] << 24) | nums[1]  # type: ignore[operator]
                return ipaddress.IPv4Address(val)
            elif len(nums) == 3 and nums[0] <= 255 and nums[1] <= 255 and nums[2] <= 0xFFFF:
                val = (nums[0] << 24) | (nums[1] << 16) | nums[2]  # type: ignore[operator]
                return ipaddress.IPv4Address(val)
            elif len(nums) == 4 and all(n <= 255 for n in nums):  # type: ignore[operator]
                val = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]  # type: ignore[operator]
                return ipaddress.IPv4Address(val)
    return None


def _unwrap_embedded_ips(ip: IPAddress) -> List[IPAddress]:
    """Extract embedded IPv4 addresses from IPv6-mapped, 6to4, Teredo, or NAT64."""
    result: List[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            result.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            result.append(ip.sixtofour)
        if ip.teredo is not None:
            result.extend(ip.teredo)
        if ip in NAT64_NET:
            low32 = int(ip) & 0xFFFFFFFF
            result.append(ipaddress.IPv4Address(low32))
    return result


def is_blocked_ip(ip: IPAddress, allow_private_ips: bool = False) -> Optional[str]:
    """Return a block reason string if IP or any embedded IP is unsafe, else None."""
    for candidate in _unwrap_embedded_ips(ip):
        if str(candidate) in CLOUD_METADATA_IPS:
            return f"Cloud metadata IP {candidate} is blocked."
        if candidate.is_loopback:
            return f"Loopback IP {candidate} is blocked."
        if candidate.is_link_local:
            return f"Link-local IP {candidate} is blocked."
        if candidate.is_multicast:
            return f"Multicast IP {candidate} is blocked."
        if candidate.is_unspecified:
            return f"Unspecified IP {candidate} is blocked."
        if candidate.is_reserved:
            return f"Reserved IP {candidate} is blocked."
        if isinstance(candidate, ipaddress.IPv4Address) and candidate in CGNAT_NET:
            return f"CGNAT IP {candidate} is blocked."
        if not allow_private_ips and (candidate.is_private or not candidate.is_global):
            return f"Private/non-global IP {candidate} is blocked."
    return None


def _domain_matches(host: str, pattern: str) -> bool:
    pat = pattern.strip().lower().rstrip(".")
    if not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[2:]
        return host.endswith("." + suffix) and len(host) > len(suffix) + 1
    return host == pat


def _resolve_host_ips(host: str, port: int, resolver: Optional[DnsResolver]) -> List[str]:
    if resolver is not None:
        return list(resolver(host))
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            addr = sockaddr[0].split("%", 1)[0]
            if addr not in ips:
                ips.append(addr)
    return ips


def evaluate_egress_url(url: str, policy: EgressPolicy) -> EgressDecision:
    """Validate an outbound URL against SSRF, scheme, allowlist, and DNS-pinning rules."""
    if not isinstance(url, str) or not url.strip():
        raise EgressPolicyError("URL must be a non-empty string.")
    if not isinstance(policy, EgressPolicy):
        raise EgressPolicyError("policy must be an EgressPolicy instance.")

    raw_url = url.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in raw_url):
        return EgressDecision(raw_url, False, "CONTROL_CHAR_URL", "URL contains control characters.")

    parsed = urlparse(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return EgressDecision(raw_url, False, "DISALLOWED_SCHEME", f"Scheme '{scheme}' is not permitted.", scheme=scheme)
    if scheme == "http" and not policy.allow_http:
        return EgressDecision(raw_url, False, "INSECURE_HTTP", "Plaintext HTTP is blocked by policy.", scheme=scheme)

    if "\\" in parsed.netloc:
        return EgressDecision(raw_url, False, "AUTHORITY_BACKSLASH", "Backslash in URL authority is blocked.", scheme=scheme)
    if not policy.allow_userinfo and (parsed.username is not None or parsed.password is not None or "@" in parsed.netloc):
        return EgressDecision(raw_url, False, "CREDENTIAL_URL", "Credential-bearing URLs are blocked.", scheme=scheme)

    raw_host = parsed.hostname
    if not raw_host:
        return EgressDecision(raw_url, False, "MISSING_HOST", "URL does not contain a hostname.", scheme=scheme)
    norm_host = raw_host.lower().rstrip(".")

    try:
        port = parsed.port
    except ValueError:
        return EgressDecision(raw_url, False, "INVALID_PORT", "Malformed port in URL.", scheme=scheme, normalized_host=norm_host)
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in policy.allowed_ports:
        return EgressDecision(
            raw_url, False, "DISALLOWED_PORT", f"Port {port} is outside allowed_ports.",
            scheme=scheme, normalized_host=norm_host, port=port,
        )

    for blocked in policy.blocked_domains:
        if _domain_matches(norm_host, blocked):
            return EgressDecision(
                raw_url, False, "BLOCKED_DOMAIN", f"Host '{norm_host}' matches blocked domain rule '{blocked}'.",
                scheme=scheme, normalized_host=norm_host, port=port,
            )

    literal_ip = decode_ip_literal(norm_host)
    if literal_ip is not None:
        block_reason = is_blocked_ip(literal_ip, allow_private_ips=policy.allow_private_ips)
        if block_reason:
            return EgressDecision(
                raw_url, False, "BLOCKED_IP_LITERAL", block_reason,
                scheme=scheme, normalized_host=str(literal_ip), port=port, resolved_ips=(str(literal_ip),),
            )
        if not policy.allow_ip_literals:
            return EgressDecision(
                raw_url, False, "DISALLOWED_IP_LITERAL", "Direct IP literal URLs are disabled by policy.",
                scheme=scheme, normalized_host=str(literal_ip), port=port, resolved_ips=(str(literal_ip),),
            )
        return EgressDecision(
            raw_url, True, "ALLOWED_IP_LITERAL", "Public IP literal allowed.",
            scheme=scheme, normalized_host=str(literal_ip), port=port,
            resolved_ips=(str(literal_ip),), pinned_ip=str(literal_ip),
        )

    if policy.allowed_domains:
        if not any(_domain_matches(norm_host, pat) for pat in policy.allowed_domains):
            return EgressDecision(
                raw_url, False, "DOMAIN_NOT_ALLOWLISTED", f"Host '{norm_host}' is not in allowed_domains.",
                scheme=scheme, normalized_host=norm_host, port=port,
            )

    resolved: List[str] = []
    if policy.dns_resolver is not None or policy.require_dns_resolution:
        try:
            resolved = _resolve_host_ips(norm_host, port, policy.dns_resolver)
        except OSError as exc:
            return EgressDecision(
                raw_url, False, "DNS_RESOLUTION_FAILED", f"DNS lookup failed for '{norm_host}': {exc}",
                scheme=scheme, normalized_host=norm_host, port=port,
            )
        if not resolved:
            return EgressDecision(
                raw_url, False, "DNS_EMPTY", f"No A/AAAA records resolved for '{norm_host}'.",
                scheme=scheme, normalized_host=norm_host, port=port,
            )
        for ip_text in resolved:
            ip_obj = decode_ip_literal(ip_text)
            if ip_obj is None:
                return EgressDecision(
                    raw_url, False, "INVALID_RESOLVED_IP", f"Invalid resolved IP '{ip_text}'.",
                    scheme=scheme, normalized_host=norm_host, port=port, resolved_ips=tuple(resolved),
                )
            reason = is_blocked_ip(ip_obj, allow_private_ips=policy.allow_private_ips)
            if reason:
                return EgressDecision(
                    raw_url, False, "DNS_REBINDING_BLOCKED", f"Resolved IP rejected: {reason}",
                    scheme=scheme, normalized_host=norm_host, port=port, resolved_ips=tuple(resolved),
                )

    pinned = resolved[0] if resolved else None
    return EgressDecision(
        raw_url, True, "ALLOWED", "Egress request passed all SSRF and allowlist checks.",
        scheme=scheme, normalized_host=norm_host, port=port,
        resolved_ips=tuple(resolved), pinned_ip=pinned,
    )


def evaluate_redirect_chain(urls: Sequence[str], policy: EgressPolicy) -> List[EgressDecision]:
    """Evaluate every URL hop in an HTTP redirect chain, stopping on first denial."""
    if not isinstance(urls, (list, tuple)) or not urls:
        raise EgressPolicyError("urls must be a non-empty sequence.")
    decisions: List[EgressDecision] = []
    for hop_url in urls:
        decision = evaluate_egress_url(hop_url, policy)
        decisions.append(decision)
        if not decision.allowed:
            break
    return decisions
