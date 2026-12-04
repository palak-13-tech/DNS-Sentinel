"""Security Operations Center dashboard view."""
from datetime import datetime

import pandas as pd
import streamlit as st

from capture.monitor import DnsRealtimeMonitor
from database.alerts_repo import get_alerts
from database.queries_repo import get_dashboard_stats, get_queries
from ui.components import event_table, render_alert_list, render_empty_state
from ui.formatters import latest_domain_events, time_since


def render_dashboard(monitor: DnsRealtimeMonitor) -> None:
    @st.fragment(run_every="2s")
    def live_overview() -> None:
        stats = get_dashboard_stats()
        events = get_queries(limit=1000)
        last_event = events[0] if events else None
        sensor_class = "online" if monitor.is_running and not monitor.last_error else "offline"
        sensor_label = "LIVE MONITORING" if sensor_class == "online" else "SENSOR OFFLINE"
        header_left, header_right = st.columns([2.2, 1])
        with header_left:
            st.markdown("## Security Operations Center")
            st.caption("Host DNS telemetry, domain risk and behavioral anomaly monitoring")
        with header_right:
            st.markdown(
                f"""<div class="live-panel"><span class="live-dot {sensor_class}"></span>
                <strong>{sensor_label}</strong><span class="live-meta">Last event: {time_since(last_event['timestamp'] if last_event else None)}</span>
                <span class="live-meta">Updated {datetime.now().astimezone().strftime('%H:%M:%S')}</span></div>""",
                unsafe_allow_html=True,
            )

        metric_cols = st.columns(4)
        metric_cols[0].metric("DNS queries", f"{stats['total_queries']:,}", help="Captured query packets, after retransmission deduplication")
        metric_cols[1].metric("Safe domains", f"{stats['safe_domains']:,}")
        metric_cols[2].metric("Suspicious", f"{stats['suspicious_domains']:,}")
        metric_cols[3].metric("High risk", f"{stats['high_risk_domains']:,}")

        st.markdown('<div class="section-label">LIVE TELEMETRY</div>', unsafe_allow_html=True)
        chart_col, risk_col = st.columns([1.7, 1])
        with chart_col:
            with st.container(border=True):
                st.markdown("### Real-time DNS activity")
                st.caption("Captured queries per observed minute")
                if events:
                    frame = pd.DataFrame(events)
                    times = pd.to_datetime(frame["timestamp"], utc=True, errors="coerce").dropna()
                    if not times.empty:
                        series = times.dt.floor("min").value_counts().sort_index().rename("Queries")
                        st.line_chart(series, height=260, width="stretch")
                    else:
                        render_empty_state("Activity timeline unavailable", "Captured timestamps could not be parsed.")
                else:
                    render_empty_state("No DNS activity detected yet", "Start browsing to begin real-time monitoring.")
        with risk_col:
            with st.container(border=True):
                st.markdown("### Risk distribution")
                st.caption("Latest observed classification per domain")
                risk_data = pd.DataFrame(
                    {"Domains": [stats["safe_domains"], stats["suspicious_domains"], stats["high_risk_domains"]]},
                    index=["Low risk", "Suspicious", "High risk"],
                )
                if risk_data["Domains"].sum():
                    st.bar_chart(risk_data, height=260, color="#4cc9b0")
                else:
                    render_empty_state("No risk data", "Classifications appear after DNS queries are observed.")

        st.markdown('<div class="section-label">OBSERVED EVENTS</div>', unsafe_allow_html=True)
        with st.container(border=True):
            query_col, action_col = st.columns([4, 1])
            query_col.markdown("### Recent DNS queries")
            if action_col.button("Open live monitor", icon=":material/open_in_new:", width="stretch"):
                st.session_state.active_view = "Live DNS Monitor"
                st.rerun()
            event_table(events, limit=12)

        flagged = [event for event in latest_domain_events(events) if event["status"] != "SAFE"]
        alerts = get_alerts(limit=8)
        anomalies = get_queries(anomalies_only=True, limit=8)
        st.markdown('<div class="section-label">THREAT REVIEW</div>', unsafe_allow_html=True)
        overview_col, alerts_col, anomaly_col = st.columns([1.05, 1.2, 1.2])
        with overview_col:
            with st.container(border=True):
                st.markdown("### Threat overview")
                st.metric("Flagged domains", len(flagged))
                if flagged:
                    event_table(flagged, limit=4)
                else:
                    render_empty_state("No detections", "No observed domain currently exceeds the low-risk band.")
        with alerts_col:
            with st.container(border=True):
                st.markdown("### Recent alerts")
                render_alert_list(alerts, limit=3)
        with anomaly_col:
            with st.container(border=True):
                st.markdown("### DNS anomaly detection")
                if anomalies:
                    st.caption("Potential DNS Anomaly is heuristic evidence, not confirmation of tunneling.")
                    event_table(anomalies, limit=3)
                else:
                    render_empty_state("No potential anomalies", "Behavioral indicators are evaluated from captured queries.")
        if monitor.last_error:
            st.error(monitor.last_error)

    live_overview()
