"""TLS certificate inspection on port 443 with strict verification enabled."""
import socket
import ssl
from datetime import datetime, timezone
from typing import Any


def _classify_tls_verification_error(error: ssl.SSLCertVerificationError) -> tuple[str, str]:
    verify_code = getattr(error, "verify_code", None)
    verify_message = str(getattr(error, "verify_message", "") or str(error))
    lowered = verify_message.lower()
    if verify_code in (9, 10) or "expired" in lowered or "not yet valid" in lowered:
        status = "expired"
    elif verify_code in (18, 19) or "self-signed" in lowered or "self signed" in lowered:
        status = "self-signed"
    elif verify_code == 62 or "hostname mismatch" in lowered or "ip address mismatch" in lowered or "doesn't match" in lowered:
        status = "hostname mismatch"
    else:
        status = "untrusted chain"
    code_prefix = f"verify_code={verify_code}: " if verify_code is not None else ""
    return status, f"{code_prefix}{verify_message}"


def _check_tls_certificate(hostname: str, timeout: float = 3.0) -> dict[str, Any]:
    """Perform a TLS handshake on port 443 with strict certificate verification enabled."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
    except ssl.SSLCertVerificationError as error:
        status, detail = _classify_tls_verification_error(error)
        return {
            "status": status,
            "valid": False,
            "cert_invalid": True,
            "issuer": None,
            "expiry": None,
            "detail": detail,
            "risk_points": 25,
        }
    except socket.gaierror as error:
        return {
            "status": "unavailable",
            "valid": False,
            "cert_invalid": False,
            "issuer": None,
            "expiry": None,
            "detail": f"TLS check unavailable ({error.strerror or error.__class__.__name__}).",
            "risk_points": 0,
        }
    except (ssl.SSLError, TimeoutError, socket.timeout, ConnectionRefusedError, OSError) as error:
        return {
            "status": "no HTTPS",
            "valid": False,
            "cert_invalid": False,
            "issuer": None,
            "expiry": None,
            "detail": f"No TLS/HTTPS on port 443 ({error.__class__.__name__}).",
            "risk_points": 5,
        }

    issuer_parts = {
        key: value
        for rdn in cert.get("issuer", ())
        for key, value in rdn
    }
    org = issuer_parts.get("organizationName")
    cn = issuer_parts.get("commonName")
    if org and cn and org != cn:
        issuer_display = f"{org} ({cn})"
    else:
        issuer_display = org or cn or "Unknown"

    not_after = cert.get("notAfter")
    expiry_display = not_after or "Unknown"
    if not_after:
        try:
            expiry_ts = ssl.cert_time_to_seconds(not_after)
            expiry_display = datetime.fromtimestamp(expiry_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except (ValueError, OverflowError, OSError):
            expiry_display = not_after

    return {
        "status": "valid",
        "valid": True,
        "cert_invalid": False,
        "issuer": issuer_display,
        "expiry": expiry_display,
        "detail": f"Valid TLS certificate issued by {issuer_display}, expires {expiry_display}.",
        "risk_points": 0,
    }
