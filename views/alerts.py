"""Security alerts view with severity filtering."""
import streamlit as st

from database.alerts_repo import get_alerts
from ui.components import render_alert_list, render_empty_state


def render_alerts() -> None:
    @st.fragment(run_every="2s")
    def alerts_view() -> None:
        st.markdown("## Security alerts")
        alerts = get_alerts(limit=500)
        if not alerts:
            render_empty_state("No security alerts", "Alerts are created only from observed DNS events that trigger detections.")
            return
        severity = st.multiselect("Severity", ["HIGH", "MEDIUM"], default=["HIGH", "MEDIUM"])
        render_alert_list([alert for alert in alerts if alert["severity"] in severity], limit=500)

    alerts_view()
