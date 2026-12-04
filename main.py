"""Thin Streamlit entry point for DNS / SENTINEL. Run with: streamlit run main.py."""
from typing import Callable

import streamlit as st

from auth.ui import render_auth_page
from capture.monitor import get_global_monitor
from database.schema import init_db
from ui.header import render_top_status
from ui.sidebar import render_sidebar
from ui.styles import inject_styles
from views.alerts import render_alerts
from views.anomalies import render_anomalies
from views.dashboard import render_dashboard
from views.domain_analysis import render_domain_analysis
from views.live_monitor import render_live_monitor
from views.logs import render_logs
from views.settings import render_settings
from views.threat_detection import render_threat_detection
from views.website_checker import render_website_checker


def run_dashboard() -> None:
    st.set_page_config(
        page_title="DNS Security Monitor",
        page_icon="DNS",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    legacy_rows_cleared = init_db()
    if not st.session_state.get("authenticated_user"):
        render_auth_page()
        return

    monitor = get_global_monitor()
    if not st.session_state.get("capture_initialized"):
        monitor.start()
        st.session_state.capture_initialized = True

    inject_styles()

    if legacy_rows_cleared:
        st.info(f"Removed {legacy_rows_cleared} unprovenanced legacy records. The event log now contains captured observations only.")

    page = render_sidebar(monitor)
    render_top_status(monitor)

    routes: dict[str, Callable[[], None]] = {
        "Dashboard": lambda: render_dashboard(monitor),
        "Live DNS Monitor": render_live_monitor,
        "Domain Analysis": render_domain_analysis,
        "Website Checker": render_website_checker,
        "Threat Detection": render_threat_detection,
        "DNS Anomalies": render_anomalies,
        "Alerts": render_alerts,
        "Logs": render_logs,
        "Settings": lambda: render_settings(monitor),
    }
    routes.get(page, lambda: render_settings(monitor))()


if __name__ == "__main__":
    run_dashboard()
