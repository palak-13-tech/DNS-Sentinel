"""Live DNS monitor view with filtering and CSV export."""
import pandas as pd
import streamlit as st

from database.queries_repo import get_queries
from ui.components import event_table, render_empty_state


def render_live_monitor() -> None:
    @st.fragment(run_every="2s")
    def live_monitor_view() -> None:
        st.markdown("## Live DNS monitor")
        st.caption("Packet-level observations from the selected local network interface.")
        filter_col, search_col, recent_col = st.columns([1, 1.5, 1])
        status = filter_col.selectbox("Classification", ["All", "SAFE", "SUSPICIOUS", "HIGH RISK"])
        search = search_col.text_input("Search domain, source, or type", key="live_search")
        recent = recent_col.checkbox("Last 5 minutes", key="live_recent")
        events = get_queries(status=status, recent_only=recent, limit=1000, search=search)
        if events:
            event_table(events)
            frame = pd.DataFrame(events)
            export = frame.to_csv(index=False)
            st.download_button("Export observed events (CSV)", export, "dns_observations.csv", "text/csv", icon=":material/download:")
        else:
            render_empty_state("No matching DNS events", "Adjust filters or browse websites to observe new DNS activity.")

    live_monitor_view()
