"""DNS logs view with status, search, and recency filters."""
import streamlit as st

from database.queries_repo import get_queries
from ui.components import event_table


def render_logs() -> None:
    @st.fragment(run_every="2s")
    def logs_view() -> None:
        st.markdown("## DNS logs")
        search_col, status_col, recent_col = st.columns([2, 1, 1])
        search = search_col.text_input("Search logs", key="logs_search", placeholder="Domain, address, query type")
        status = status_col.selectbox("Status", ["All", "SAFE", "SUSPICIOUS", "HIGH RISK"], key="logs_status")
        recent = recent_col.checkbox("Recently observed", key="logs_recent")
        events = get_queries(status=status, recent_only=recent, limit=1000, search=search)
        event_table(events)

    logs_view()
