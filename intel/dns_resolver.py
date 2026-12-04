"""Threaded DNS resolution with timeout, NXDOMAIN distinction, and IP classification."""
import concurrent.futures
import ipaddress
import socket
from typing import Any


def _is_non_public_ip(ip_str: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return None
    flags = []
    if addr.is_loopback:
        flags.append("loopback")
    if addr.is_link_local:
        flags.append("link-local")
    if addr.is_reserved:
        flags.append("reserved")
    if addr.is_private and not addr.is_loopback and not addr.is_link_local and not addr.is_reserved:
        flags.append("private")
    if addr.is_multicast:
        flags.append("multicast")
    if addr.is_unspecified:
        flags.append("unspecified")
    return ", ".join(flags) if flags else None


def _resolve_dns(hostname: str, timeout: float = 3.0) -> dict[str, Any]:
    """Resolve hostname in a worker thread with timeout, distinguishing NXDOMAIN from timeouts/failures."""
    try:
        address = ipaddress.ip_address(hostname)
        ip_str = str(address)
        return {
            "resolved": True,
            "status": "resolved",
            "ips": [ip_str],
            "is_ip_literal": True,
            "detail": f"Target is an IP address ({ip_str}).",
        }
    except ValueError:
        pass

    noname_codes = {
        code
        for code in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None))
        if code is not None
    }
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(socket.getaddrinfo, hostname, None)
    try:
        addrinfo = future.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        executor.shutdown(wait=False)
        return {
            "resolved": False,
            "status": "timeout",
            "ips": [],
            "is_ip_literal": False,
            "detail": f"DNS lookup timed out/failed after {timeout:.0f}s.",
        }
    except socket.gaierror as error:
        executor.shutdown(wait=False)
        if error.errno in noname_codes:
            return {
                "resolved": False,
                "status": "nxdomain",
                "ips": [],
                "is_ip_literal": False,
                "detail": "Domain does not exist (NXDOMAIN).",
            }
        return {
            "resolved": False,
            "status": "failed",
            "ips": [],
            "is_ip_literal": False,
            "detail": f"DNS lookup timed out/failed ({error.strerror or error.__class__.__name__}).",
        }
    except OSError as error:
        executor.shutdown(wait=False)
        return {
            "resolved": False,
            "status": "failed",
            "ips": [],
            "is_ip_literal": False,
            "detail": f"DNS lookup timed out/failed ({error.__class__.__name__}).",
        }
    finally:
        executor.shutdown(wait=False)

    ips = list(dict.fromkeys(
        info[4][0].split("%", 1)[0]
        for info in addrinfo
        if info and len(info) >= 5 and info[4]
    ))
    if not ips:
        return {
            "resolved": False,
            "status": "nxdomain",
            "ips": [],
            "is_ip_literal": False,
            "detail": "Domain does not exist (NXDOMAIN).",
        }
    return {
        "resolved": True,
        "status": "resolved",
        "ips": ips,
        "is_ip_literal": False,
        "detail": f"Resolved to {', '.join(ips)}.",
    }
