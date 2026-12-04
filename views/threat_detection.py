"""Threat detection view showing flagged observed domains."""
import streamlit as st

from database.queries_repo import get_queries
from ui.components import event_table, render_empty_state
from ui.formatters import latest_domain_events


def render_threat_detection() -> None:
    st.markdown("## Threat detection")
    st.caption("Latest observed classification for each domain. Unusual appearance alone is not treated as malicious.")
    events = latest_domain_events(get_queries(limit=1000))
    flagged = [event for event in events if event["status"] != "SAFE"]
    if not flagged:
        render_empty_state("No flagged domains", "Threat detections will appear when real DNS observations trigger scoring rules.")
        return
    minimum_score = st.slider("Minimum risk score", min_value=0, max_value=100, value=0)
    filtered = [event for event in flagged if event["risk_score"] >= minimum_score]
    event_table(filtered)
