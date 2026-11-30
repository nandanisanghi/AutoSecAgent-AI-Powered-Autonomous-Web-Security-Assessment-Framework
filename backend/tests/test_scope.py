import pytest

from app.core.config import Settings
from app.core.errors import ScopeViolation
from app.core.scope import build_scope_policy, normalize_url


def settings(**kw) -> Settings:
    base = {"LAB_HOSTS": "localhost,127.0.0.1,::1", "AUTHORIZED_REMOTE_HOSTS": "staging.example.test", "API_PORT": 8700}
    base.update(kw)
    return Settings(**base)


def resolver_map(mapping):
    def _r(host):
        return mapping[host]
    return _r


def test_normalizes_localhost_target():
    p = build_scope_policy("HTTP://LocalHost:8090/app?x=1#frag", "local_lab", settings=settings(), resolver=resolver_map({"localhost": ["127.0.0.1"]}))
    assert p.target.url == "http://localhost:8090/app?x=1"
    assert p.allowed_ports == {8090}


@pytest.mark.parametrize("url", [
    "ftp://127.0.0.1/", "file:///etc/passwd", "javascript:alert(1)", "http://user:pw@127.0.0.1/",
    "http://127.1/", "http://2130706433/", "http://0x7f.0.0.1/", "http://0177.0.0.1/", "http://127.0.0.1\\@evil/",
    "", "http:///nohost",
])
def test_rejects_malformed_and_bypass_urls(url):
    with pytest.raises(ScopeViolation):
        build_scope_policy(url, "local_lab", settings=settings(), resolver=resolver_map({}))


def test_rejects_unlisted_external_host():
    with pytest.raises(ScopeViolation) as e:
        build_scope_policy("https://example.com/", "local_lab", settings=settings(), resolver=resolver_map({"example.com": ["93.184.216.34"]}))
    assert "not an authorized target" in e.value.message


def test_metadata_is_blocked_even_if_listed():
    s = settings(LAB_HOSTS="169.254.169.254,localhost")
    with pytest.raises(ScopeViolation) as e:
        build_scope_policy("http://169.254.169.254/latest/meta-data/", "local_lab", settings=s, resolver=resolver_map({}))
    assert "blocked address" in e.value.message


def test_lab_hostname_resolving_to_metadata_is_blocked():
    s = settings(LAB_HOSTS="lab.internal")
    with pytest.raises(ScopeViolation):
        build_scope_policy("http://lab.internal/", "local_lab", settings=s, resolver=resolver_map({"lab.internal": ["169.254.169.254"]}))


def test_authorized_remote_resolving_to_private_is_blocked():
    with pytest.raises(ScopeViolation) as e:
        build_scope_policy("https://staging.example.test/", "authorized_remote", settings=settings(),
                           resolver=resolver_map({"staging.example.test": ["10.0.0.5"]}))
    assert "loopback/private" in e.value.message


def test_authorized_remote_public_ok_and_local_lab_env_rejects_it():
    r = resolver_map({"staging.example.test": ["93.184.216.34"]})
    p = build_scope_policy("https://staging.example.test/", "authorized_remote", settings=settings(), resolver=r)
    assert p.check("https://staging.example.test/login").allowed
    with pytest.raises(ScopeViolation):
        build_scope_policy("https://staging.example.test/", "local_lab", settings=settings(), resolver=r)


def test_dns_rebinding_detected_after_cache_expiry():
    answers = {"staging.example.test": ["93.184.216.34"]}
    p = build_scope_policy("https://staging.example.test/", "authorized_remote", settings=settings(),
                           resolver=lambda h: answers[h])
    p.dns_cache_ttl = 0  # force re-resolution
    assert p.check("https://staging.example.test/a").allowed
    answers["staging.example.test"] = ["127.0.0.1"]  # rebinding to loopback
    d = p.check("https://staging.example.test/a")
    assert not d.allowed and "loopback/private" in d.reason


def test_extra_hosts_must_be_on_server_allowlist():
    r = resolver_map({"localhost": ["127.0.0.1"]})
    with pytest.raises(ScopeViolation):
        build_scope_policy("http://localhost:8090/", "local_lab", extra_hosts=["evil.example"], settings=settings(), resolver=r)


def test_paths_ports_and_redirect_targets_enforced():
    r = resolver_map({"localhost": ["127.0.0.1"]})
    p = build_scope_policy("http://localhost:8090/app/", "local_lab", allowed_path_prefixes=["/app"], excluded_paths=["/app/logout"],
                           settings=settings(), resolver=r)
    assert p.check("http://localhost:8090/app/page").allowed
    assert not p.check("http://localhost:8090/other").allowed
    assert not p.check("http://localhost:8090/app/logout").allowed
    assert not p.check("http://localhost:9999/app/").allowed  # other port
    assert not p.check("http://example.org/app/").allowed  # out-of-scope redirect target
    assert not p.check("http://169.254.169.254/app/").allowed


def test_api_port_is_never_a_target():
    with pytest.raises(ScopeViolation) as e:
        build_scope_policy("http://127.0.0.1:8700/", "local_lab", settings=settings(), resolver=resolver_map({}))
    assert "Port is blocked" in e.value.message


def test_ipv6_loopback_normalized():
    u = normalize_url("http://[::1]:8090/")
    assert u.host == "::1" and u.origin == "http://[::1]:8090"
