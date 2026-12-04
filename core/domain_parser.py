"""Domain component parsing and website target normalization."""
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from core.constants import MULTI_LABEL_PUBLIC_SUFFIXES


def parse_domain_components(domain: str) -> dict[str, Any]:
    clean = re.sub(r"^https?://", "", domain.strip().lower()).split("/", 1)[0].rstrip(".")
    labels = [label for label in clean.split(".") if label]
    if len(labels) < 2:
        return {"clean_domain": clean, "subdomain": "", "sld": clean, "tld": "", "labels": labels}
    suffix_pair = ".".join(labels[-2:])
    if len(labels) >= 3 and suffix_pair in MULTI_LABEL_PUBLIC_SUFFIXES:
        sld = labels[-3]
        tld = suffix_pair
        subdomain = ".".join(labels[:-3])
    else:
        sld = labels[-2]
        tld = labels[-1]
        subdomain = ".".join(labels[:-2])
    return {"clean_domain": clean, "subdomain": subdomain, "sld": sld, "tld": tld, "labels": labels}


def normalize_website_target(value: str) -> str:
    """Return a validated hostname from a URL or bare domain without visiting it."""
    target = value.strip()
    if not target:
        raise ValueError("Enter a website URL or domain.")
    if "://" not in target:
        target = f"https://{target}"
    try:
        parsed = urlsplit(target)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as error:
        raise ValueError("Enter a valid website URL or domain.") from error
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise ValueError("Enter a valid http:// or https:// website URL or domain.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing username or password information are not supported.")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            hostname = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("The website hostname is not valid.") from error
        labels = hostname.split(".")
        if (
            len(labels) < 2
            or len(hostname) > 253
            or any(
                not label
                or len(label) > 63
                or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                for label in labels
            )
        ):
            raise ValueError("Enter a valid website hostname or IP address.")
        return hostname
    return str(address)
