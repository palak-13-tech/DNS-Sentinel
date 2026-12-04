"""Observed domain investigation view."""
import html

import streamlit as st

from core.domain_parser import parse_domain_components
from core.entropy import calculate_shannon_entropy
from database.queries_repo import get_domain_names, get_domain_profile, get_queries
from ui.components import event_table, render_empty_state
from ui.formatters import format_timestamp


def render_domain_analysis() -> None:
    st.markdown("## Domain analysis")
    st.caption("Investigate a domain that has been observed by this sensor.")
    domains = get_domain_names()
    if not domains:
        render_empty_state("No observed domains", "Browse websites while monitoring is active. Only captured domains can be analyzed here.")
        return
    selected_domain = st.selectbox("Observed domain", domains, key="domain_analysis_selection")
    profile = get_domain_profile(selected_domain)
    if not profile:
        render_empty_state("Domain record unavailable", "This domain has no stored observations.")
        return

    components = parse_domain_components(selected_domain)
    metrics = st.columns(4)
    metrics[0].metric("Classification", profile["status"])
    metrics[1].metric("Risk score", f"{profile['risk_score']}/100")
    metrics[2].metric("Observed queries", f"{profile['query_count']:,}")
    metrics[3].metric("Last minute", f"{profile['queries_last_minute'] or 0:,}")
    first_col, last_col, types_col = st.columns(3)
    first_col.metric("First observed", format_timestamp(profile["first_observed"]))
    last_col.metric("Last observed", format_timestamp(profile["last_observed"]))
    types_col.metric("Query types", ", ".join(profile["query_types"]) or "--")

    structure_col, reputation_col = st.columns(2)
    with structure_col:
        with st.container(border=True):
            st.markdown("### Domain characteristics")
            st.write(f"**Registered name:** `{components['sld']}`")
            st.write(f"**Suffix:** `{components['tld'] or 'none'}`")
            st.write(f"**Subdomain depth:** {len([part for part in components['subdomain'].split('.') if part])}")
            st.write(f"**Name length:** {len(components['clean_domain'])} characters")
            st.write(f"**Name-label entropy:** {calculate_shannon_entropy(components['sld'])} bits/character")
            st.write(f"**Resolver:** `{profile['destination_ip']}`")
    with reputation_col:
        with st.container(border=True):
            st.markdown("### Threat intelligence")
            intel_reasons = [reason for reason in profile["risk_reasons"] if "VirusTotal" in reason]
            if intel_reasons:
                for reason in intel_reasons:
                    st.write(reason)
            else:
                st.info("No threat-intelligence result was recorded with this observation.")
            st.caption("Unavailable reputation is not treated as a clean reputation.")

    with st.container(border=True):
        st.markdown("### Detection reasons")
        if profile["risk_reasons"]:
            for reason in profile["risk_reasons"]:
                st.markdown(f"- {html.escape(reason)}")
        else:
            st.write("No detection reasons were stored for the latest observation.")
    st.markdown("### Query history")
    event_table(get_queries(limit=1000, domain_filter=selected_domain), limit=100)
