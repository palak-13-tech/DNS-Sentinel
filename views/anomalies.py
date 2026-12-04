"""DNS anomaly detection view for heuristic behavioral findings."""
import streamlit as st

from database.queries_repo import get_queries
from ui.components import event_table, render_empty_state


def render_anomalies() -> None:
    @st.fragment(run_every="2s")
    def anomaly_view() -> None:
        st.markdown("## DNS anomaly detection")
        st.caption("Heuristic behavior findings from real captured queries. These indicators do not confirm tunneling or compromise.")
        anomalies = get_queries(anomalies_only=True, limit=500)
        if not anomalies:
            render_empty_state("No potential DNS anomalies", "Long/high-entropy labels and abnormal query patterns are evaluated as traffic is observed.")
            return
        st.warning("Potential DNS Anomaly / Possible DNS Tunneling is a heuristic label, not a confirmed attack.")
        event_table(anomalies)

    anomaly_view()
