"""Top status banner fragment displaying live sensor status and latest event timestamp."""
from datetime import datetime

import streamlit as st

from capture.monitor import DnsRealtimeMonitor
from database.queries_repo import get_queries
from ui.formatters import time_since


def render_top_status(monitor: DnsRealtimeMonitor) -> None:
    @st.fragment(run_every="2s")
    def top_status() -> None:
        latest = get_queries(limit=1)
        is_online = monitor.is_running and not monitor.last_error
        label = "LIVE MONITORING" if is_online else "SENSOR OFFLINE"
        status_class = "online" if is_online else "offline"
        left, right = st.columns([2, 1])
        with left:
            st.markdown("# DNS Security Operations")
            st.caption("Real-time host telemetry and defensive domain analysis")
        with right:
            st.markdown(
                f"""<div class="live-panel"><div><span class="live-dot {status_class}"></span>
                <strong>{label}</strong></div><span class="live-meta">Last event: {time_since(latest[0]['timestamp'] if latest else None)}</span>
                <span class="live-meta">Refreshed {datetime.now().astimezone().strftime('%H:%M:%S')}</span></div>""",
                unsafe_allow_html=True,
            )

    top_status()
