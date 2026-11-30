"""TLS configuration indicators (Module F: weak transport configuration).

One handshake with full certificate verification (system trust store, hostname
check) and, if that fails, one unverified handshake to learn the negotiated
protocol. Only a handshake is performed; no application data is sent.
"""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass


@dataclass
class TLSInfo:
    host: str
    port: int
    verified: bool
    verify_error: str | None
    protocol: str | None
    cipher: str | None


def probe_tls(host: str, port: int, timeout: float = 5.0) -> TLSInfo:
    verify_error = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return TLSInfo(host, port, True, None, tls.version(), (tls.cipher() or (None,))[0])
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        verify_error = f"TLS handshake failed: {exc.reason or exc}"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return TLSInfo(host, port, False, verify_error, tls.version(), (tls.cipher() or (None,))[0])
    except (OSError, ssl.SSLError) as exc:
        return TLSInfo(host, port, False, verify_error or f"TLS handshake failed: {exc}", None, None)


def describe_verify_error(msg: str | None) -> str:
    m = (msg or "").lower()
    if "self-signed" in m or "self signed" in m:
        return "self-signed certificate"
    if "expired" in m:
        return "expired certificate"
    if "hostname" in m or "ip address mismatch" in m:
        return "certificate does not match the host name"
    if "unable to get local issuer" in m:
        return "certificate chain not trusted"
    return msg or "certificate could not be verified"
