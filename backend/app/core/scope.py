"""Module A: Target and Scope Manager.

Every URL the platform touches -- the initial target, every navigation, every
sub-resource request and every redirect -- passes through ``ScopePolicy.check``.

Rules (deterministic, never decided by the LLM):

* Only ``http``/``https``; no userinfo (``user@host``) tricks.
* Non-canonical IP encodings (``127.1``, ``2130706433``, ``0x7f.0.0.1``) are rejected.
* The host must be on the *server-side* allowlist: ``LAB_HOSTS`` (local lab,
  defaults to localhost) or ``AUTHORIZED_REMOTE_HOSTS`` (explicitly authorized
  staging/remote). A user cannot widen scope beyond that list from the UI.
* Cloud metadata, link-local, unspecified, multicast and reserved addresses are
  always blocked.
* Loopback and private addresses are only allowed for hosts on ``LAB_HOSTS``.
  An authorized *remote* host that suddenly resolves to a private address is
  blocked (DNS rebinding / pivot protection). DNS is re-resolved on every check
  (short cache) so rebinding after validation is caught.
* The AutoSecAgent API port itself is never a valid target.
* Paths must stay under the allowed prefixes and outside excluded paths.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable
from urllib.parse import urlsplit

from app.core.config import Settings, get_settings
from app.core.errors import ScopeViolation


class TargetEnvironment(str, Enum):
    local_lab = "local_lab"
    staging = "staging"
    authorized_remote = "authorized_remote"


ALWAYS_BLOCKED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "169.254.0.0/16",  # link-local incl. 169.254.169.254 cloud metadata
        "100.100.100.200/32",  # Alibaba metadata
        "192.0.0.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "fe80::/10",
        "ff00::/8",
        "fd00:ec2::254/128",  # AWS IPv6 metadata
    )
]

_NUMERICISH_HOST = re.compile(r"^[0-9a-fx.]+$", re.IGNORECASE)
_CANONICAL_IPV4 = re.compile(r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")

Resolver = Callable[[str], list[str]]


def default_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ScopeViolation(f"DNS resolution failed for host '{host}'", details={"host": host, "reason": str(exc)}) from exc
    return sorted({info[4][0].split("%")[0] for info in infos})


@dataclass(frozen=True)
class NormalizedURL:
    scheme: str
    host: str
    port: int
    path: str
    query: str

    @property
    def origin(self) -> str:
        default = (self.scheme == "http" and self.port == 80) or (self.scheme == "https" and self.port == 443)
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" if default else f"{self.scheme}://{host}:{self.port}"

    @property
    def url(self) -> str:
        return self.origin + self.path + (f"?{self.query}" if self.query else "")


def normalize_url(raw: str) -> NormalizedURL:
    if not isinstance(raw, str) or not raw.strip():
        raise ScopeViolation("URL is empty")
    raw = raw.strip()
    if len(raw) > 2048:
        raise ScopeViolation("URL is too long")
    if any(c in raw for c in ("\x00", "\r", "\n", "\t", "\\")):
        raise ScopeViolation("URL contains forbidden characters")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ScopeViolation(f"Malformed URL: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ScopeViolation("Only http and https URLs are allowed", details={"scheme": scheme})
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ScopeViolation("URLs with embedded credentials are not allowed")
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ScopeViolation("URL has no host")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeViolation("Invalid port") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if ":" not in host and _NUMERICISH_HOST.match(host) and not _CANONICAL_IPV4.match(host):
        # e.g. 127.1, 2130706433, 0x7f000001, 0177.0.0.1 -> classic localhost/SSRF bypasses
        raise ScopeViolation("Non-canonical numeric host encodings are not allowed", details={"host": host})
    if ":" in host:
        try:
            host = str(ipaddress.IPv6Address(host))
        except ValueError as exc:
            raise ScopeViolation("Invalid IPv6 host") from exc
    else:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ScopeViolation("Invalid hostname") from exc
    path = parts.path or "/"
    return NormalizedURL(scheme=scheme, host=host, port=port, path=path, query=parts.query)


def _ip_class(ip: ipaddress._BaseAddress) -> str:
    for net in ALWAYS_BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            return "blocked"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_reserved or ip.is_unspecified:
        return "private"
    return "public"


def classify_ips(ips: Iterable[str]) -> dict[str, str]:
    out = {}
    for raw in ips:
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        out[raw] = _ip_class(ip)
    return out


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    url: str


@dataclass
class ScopePolicy:
    target: NormalizedURL
    environment: TargetEnvironment
    allowed_hosts: set[str]
    allowed_path_prefixes: list[str] = field(default_factory=lambda: ["/"])
    excluded_paths: list[str] = field(default_factory=list)
    allowed_ports: set[int] = field(default_factory=set)
    lab_hosts: set[str] = field(default_factory=set)
    blocked_ports: set[int] = field(default_factory=set)
    resolver: Resolver = default_resolver
    dns_cache_ttl: float = 30.0
    _dns_cache: dict[str, tuple[float, list[str]]] = field(default_factory=dict, repr=False)

    def resolve(self, host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        now = time.monotonic()
        hit = self._dns_cache.get(host)
        if hit and now - hit[0] < self.dns_cache_ttl:
            return hit[1]
        ips = self.resolver(host)
        if not ips:
            raise ScopeViolation(f"Host '{host}' did not resolve")
        self._dns_cache[host] = (now, ips)
        return ips

    def _check_ips(self, host: str) -> None:
        classes = classify_ips(self.resolve(host))
        for ip, cls in classes.items():
            if cls == "blocked":
                raise ScopeViolation("Target resolves to a blocked address range (metadata/link-local/reserved)", details={"host": host, "ip": ip})
            if cls in ("loopback", "private") and host not in self.lab_hosts:
                raise ScopeViolation(
                    "Host resolves to a loopback/private address but is not a configured lab host",
                    details={"host": host, "ip": ip},
                )

    def check(self, raw_url: str) -> ScopeDecision:
        """Return a decision; never raises for ordinary out-of-scope URLs."""
        try:
            self.require(raw_url)
        except ScopeViolation as exc:
            return ScopeDecision(False, exc.message, raw_url)
        return ScopeDecision(True, "in scope", raw_url)

    def require(self, raw_url: str) -> NormalizedURL:
        u = normalize_url(raw_url)
        if u.host not in self.allowed_hosts:
            raise ScopeViolation("Host is outside the assessment scope", details={"host": u.host})
        if u.port in self.blocked_ports:
            raise ScopeViolation("Port is blocked (AutoSecAgent itself or a configured blocked port)", details={"port": u.port})
        if self.allowed_ports and u.port not in self.allowed_ports:
            raise ScopeViolation("Port is outside the assessment scope", details={"port": u.port})
        if not any(u.path.startswith(p) for p in self.allowed_path_prefixes):
            raise ScopeViolation("Path is outside the allowed prefixes", details={"path": u.path})
        if any(u.path.startswith(p) for p in self.excluded_paths if p):
            raise ScopeViolation("Path is explicitly excluded", details={"path": u.path})
        self._check_ips(u.host)
        return u

    def to_dict(self) -> dict:
        return {
            "target": self.target.url,
            "environment": self.environment.value,
            "allowed_hosts": sorted(self.allowed_hosts),
            "allowed_path_prefixes": self.allowed_path_prefixes,
            "excluded_paths": self.excluded_paths,
            "allowed_ports": sorted(self.allowed_ports),
        }


def server_allowlist(settings: Settings, environment: TargetEnvironment) -> set[str]:
    lab = set(settings.lab_hosts)
    remote = set(settings.authorized_remote_hosts)
    if environment == TargetEnvironment.local_lab:
        return lab
    if environment == TargetEnvironment.staging:
        return lab | remote
    return remote


def build_scope_policy(
    target_url: str,
    environment: TargetEnvironment | str,
    *,
    extra_hosts: Iterable[str] = (),
    allowed_path_prefixes: Iterable[str] = ("/",),
    excluded_paths: Iterable[str] = (),
    settings: Settings | None = None,
    resolver: Resolver | None = None,
) -> ScopePolicy:
    settings = settings or get_settings()
    env = TargetEnvironment(environment)
    target = normalize_url(target_url)
    allowlist = server_allowlist(settings, env)
    if target.host not in allowlist:
        raise ScopeViolation(
            f"Host '{target.host}' is not an authorized target for environment '{env.value}'. "
            "Add it to LAB_HOSTS (local lab) or AUTHORIZED_REMOTE_HOSTS (authorized remote) on the server.",
            details={"host": target.host, "environment": env.value, "allowed": sorted(allowlist)},
        )
    hosts = {target.host}
    for h in extra_hosts:
        h = (h or "").strip().lower().rstrip(".")
        if not h:
            continue
        if h not in allowlist:
            raise ScopeViolation(f"Additional host '{h}' is not on the server allowlist", details={"host": h})
        hosts.add(h)
    prefixes = [p if p.startswith("/") else f"/{p}" for p in allowed_path_prefixes if p] or ["/"]
    excluded = [p if p.startswith("/") else f"/{p}" for p in excluded_paths if p]
    policy = ScopePolicy(
        target=target,
        environment=env,
        allowed_hosts=hosts,
        allowed_path_prefixes=prefixes,
        excluded_paths=excluded,
        allowed_ports={target.port},
        lab_hosts=set(settings.lab_hosts),
        blocked_ports=set(settings.blocked_ports),
        resolver=resolver or default_resolver,
    )
    policy.require(target.url)
    return policy
