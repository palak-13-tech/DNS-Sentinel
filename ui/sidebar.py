"""Sidebar navigation, user session controls, and sensor capture controls."""
import streamlit as st

from capture.monitor import DnsRealtimeMonitor


def render_sidebar(monitor: DnsRealtimeMonitor) -> str:
    with st.sidebar:
        st.markdown(
            '<div class="brand-block"><div class="brand-line"><span class="brand-icon">D</span> DNS / SENTINEL</div>'
            '<div class="brand-sub">LOCAL RESOLVER TELEMETRY</div></div>',
            unsafe_allow_html=True,
        )
        st.caption(f"Signed in as {st.session_state.authenticated_user}")
        if st.button("Log out", width="stretch"):
            del st.session_state["authenticated_user"]
            st.rerun()
        st.markdown('<div class="section-label">OPERATIONS</div>', unsafe_allow_html=True)
        pages = [
            "Dashboard", "Live DNS Monitor", "Website Checker", "Domain Analysis", "Threat Detection",
            "DNS Anomalies", "Alerts", "Logs", "Settings",
        ]
        if "active_view" not in st.session_state:
            st.session_state.active_view = "Dashboard"
        page = st.radio("Navigation", pages, key="active_view", label_visibility="collapsed")
        st.divider()
        st.markdown('<div class="section-label">SENSOR</div>', unsafe_allow_html=True)
        if monitor.is_running and not monitor.last_error:
            st.success("Capture active")
            capture_button = "Pause packet capture"
        elif monitor.last_error:
            st.error("Capture unavailable")
            st.caption(monitor.last_error)
            capture_button = "Retry packet capture"
        else:
            st.warning("Capture paused")
            capture_button = "Start packet capture"
        if st.button(capture_button, width="stretch"):
            if monitor.is_running:
                monitor.stop()
            else:
                monitor.start()
            st.rerun()
        st.caption(f"Interface: `{monitor.interface or 'system default'}`")
    return str(page)
