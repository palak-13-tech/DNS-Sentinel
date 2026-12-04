"""Settings view for threshold display, sensor info, and observation database clearing."""
import os

import streamlit as st

import config
from capture.monitor import DnsRealtimeMonitor
from database.queries_repo import clear_observations


def render_settings(monitor: DnsRealtimeMonitor) -> None:
    st.markdown("## Settings")
    st.caption("Sensor configuration and local data controls")
    settings_col, sensor_col = st.columns(2)
    with settings_col:
        with st.container(border=True):
            st.markdown("### Risk thresholds")
            st.code(
                f"SAFE < {os.getenv('DNS_RISK_SUSPICIOUS_THRESHOLD', '30')}\n"
                f"SUSPICIOUS < {os.getenv('DNS_RISK_HIGH_THRESHOLD', '70')}\n"
                "DNS_VIRUSTOTAL_API_KEY=<optional>"
            )
            st.caption("Set thresholds and optional threat-intelligence configuration in the environment before starting the app.")
    with sensor_col:
        with st.container(border=True):
            st.markdown("### Capture interface")
            st.write(f"`{monitor.interface or 'system default'}`")
            st.caption("Captures visible UDP/TCP port 53 traffic. DoH, DoT, VPN routes and cached answers may not be observable.")
            if monitor.last_error:
                st.error(monitor.last_error)

    with st.container(border=True):
        st.markdown("### Local observation database")
        st.write(f"Database path: `{config.DB_PATH}`")
        st.warning("Clearing permanently deletes captured DNS events and their alerts.")
        confirm_clear = st.checkbox("Confirm deletion of captured records", key="confirm_clear_records")
        if st.button("Clear captured data", type="primary", disabled=not confirm_clear, icon=":material/delete:"):
            deleted = clear_observations()
            monitor.clear_session_tracking()
            st.success(f"Removed {deleted} captured DNS events and their alerts.")
            st.rerun()
