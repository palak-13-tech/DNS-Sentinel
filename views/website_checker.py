"""Website Checker page view (UI only; delegates checks to services.website_checker)."""
import html

import streamlit as st

from services.website_checker import check_website


def _evidence_badge_html(status: str) -> str:
    lowered = status.lower()
    if lowered in {"clean", "valid", "resolved", "established"}:
        bg, fg, border_style = "rgba(85, 214, 190, 0.14)", "#55d6be", "1px solid rgba(85, 214, 190, 0.5)"
    elif lowered in {"flagged", "expired", "self-signed", "hostname mismatch", "untrusted chain", "nxdomain", "very new (<30d)"}:
        bg, fg, border_style = "rgba(239, 119, 119, 0.16)", "#ef7777", "1px solid rgba(239, 119, 119, 0.55)"
    elif lowered == "unavailable":
        bg, fg, border_style = "rgba(145, 163, 170, 0.12)", "#91a3aa", "1px dashed rgba(145, 163, 170, 0.55)"
    else:
        bg, fg, border_style = "rgba(231, 184, 102, 0.12)", "#e7b866", "1px solid rgba(231, 184, 102, 0.45)"
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;'
        f'font:600 0.72rem \'IBM Plex Mono\',Consolas,monospace;'
        f'background:{bg};color:{fg};border:{border_style};">'
        f"{html.escape(status.upper())}</span>"
    )


def _render_evidence_table(headers: list[str], rows: list[list[str]]) -> None:
    head_html = "".join(
        f'<th style="text-align:left;padding:7px 10px;border-bottom:1px solid #26353d;'
        f'color:#91a3aa;font-size:0.75rem;text-transform:uppercase;">{html.escape(h)}</th>'
        for h in headers
    )
    body_rows = []
    for row in rows:
        cells = "".join(
            f'<td style="padding:7px 10px;border-bottom:1px solid #1b2830;color:#e5edf0;font-size:0.84rem;">{cell}</td>'
            for cell in row
        )
        body_rows.append(f"<tr>{cells}</tr>")
    table_html = (
        '<table style="width:100%;border-collapse:collapse;background:rgba(17,27,33,0.75);'
        'border:1px solid #26353d;border-radius:6px;margin-bottom:0.75rem;">'
        f"<thead><tr>{head_html}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody></table>"
    )
    st.markdown(table_html, unsafe_allow_html=True)


def render_website_checker() -> None:
    st.markdown("## Website checker")
    st.caption(
        "Check a URL or domain before opening it. This checker analyzes DNS, TLS, RDAP, and reputation metadata without loading the website."
    )
    st.info(
        "Checks run without visiting website content: DNS resolution, TLS certificate inspection, RDAP domain age, "
        "and configured reputation lookups (VirusTotal, optional Google Safe Browsing and URLhaus)."
    )
    with st.form("website_checker_form"):
        target = st.text_input(
            "Website URL or domain",
            placeholder="https://example.com/login",
            help="Only hostname metadata is analyzed; the website page is not visited.",
        )
        submitted = st.form_submit_button("Check website", type="primary")
    if not submitted:
        return
    try:
        with st.spinner("Checking..."):
            result = check_website(target)
    except ValueError as error:
        st.error(str(error))
        return

    st.markdown(f"### `{html.escape(result['domain'])}`")
    classification = result["classification"]
    if classification == "HIGH RISK":
        st.error("HIGH RISK WEBSITE — strong threat or risk indicators were detected.")
    elif classification == "NOT RESOLVABLE":
        st.error("DOMAIN DOES NOT EXIST / NOT RESOLVABLE — DNS returned NXDOMAIN for this hostname.")
    elif classification == "SUSPICIOUS":
        st.warning("SUSPICIOUS WEBSITE — one or more risk indicators were detected.")
    elif classification == "UNVERIFIED":
        st.info("UNVERIFIED — no strong threat indicator was detected, but full verification could not be completed.")
    else:
        st.success("LOW RISK — no known threats found")

    verification_status = result["verification_status"]
    if verification_status == "DNS FAILED":
        st.error(f"Verification status: DNS FAILED — {result['dns_detail']}")
    elif verification_status == "LIMITED":
        st.warning(
            "Verification status: LIMITED — reputation, domain age, or TLS verification was unavailable. "
            "UNVERIFIED does not mean safe."
        )
    else:
        st.caption("Verification status: COMPLETE — DNS, TLS, domain age, and reputation checks completed.")
    st.caption("No tool can guarantee a website is safe.")

    metric_cols = st.columns(3)
    metric_cols[0].metric("Heuristic risk score", f"{result['risk_score']}/100")
    metric_cols[1].metric("Verification", verification_status)
    age_days = result.get("domain_age_days")
    metric_cols[2].metric("Domain age", f"{age_days} days" if age_days is not None else "Unavailable")

    st.markdown("### Evidence")
    dns_col, tls_col = st.columns(2)
    with dns_col:
        st.markdown("**DNS**")
        ips_display = ", ".join(result.get("resolved_ips", [])) if result.get("resolved_ips") else "None"
        _render_evidence_table(
            ["Check", "Status", "Details"],
            [[
                "Resolution",
                _evidence_badge_html(result.get("dns_status", "unavailable")),
                f"IPs: {html.escape(ips_display)} ({html.escape(result.get('dns_detail', ''))})",
            ]],
        )
    with tls_col:
        st.markdown("**TLS Certificate**")
        tls_info = result.get("tls", {})
        _render_evidence_table(
            ["Status", "Issuer", "Expiry"],
            [[
                _evidence_badge_html(str(tls_info.get("status", "unavailable"))),
                html.escape(tls_info.get("issuer") or "Unavailable"),
                html.escape(tls_info.get("expiry") or "Unavailable"),
            ]],
        )

    age_col, rep_col = st.columns([1, 1.6])
    with age_col:
        st.markdown("**Domain Age (RDAP)**")
        if age_days is None:
            age_badge = "unavailable"
        elif age_days < 30:
            age_badge = "very new (<30d)"
        elif age_days < 90:
            age_badge = "new (<90d)"
        else:
            age_badge = "established"
        _render_evidence_table(
            ["Status", "Age", "Details"],
            [[
                _evidence_badge_html(age_badge),
                html.escape(f"{age_days} days" if age_days is not None else "Unavailable"),
                html.escape(result.get("domain_age_detail", "Domain age unavailable.")),
            ]],
        )
    with rep_col:
        st.markdown("**Reputation Sources**")
        rep_rows = [
            [
                html.escape(src["name"]),
                _evidence_badge_html(src["status"]),
                html.escape(src["detail"]),
            ]
            for src in result.get("reputation_sources", [])
        ]
        if rep_rows:
            _render_evidence_table(["Source", "Status", "Detail"], rep_rows)

    st.markdown("**Risk signals & reasons**")
    for reason in result["reasons"]:
        st.markdown(f"- {html.escape(reason)}")
