"""Reusable Streamlit UI components for empty states, event tables, and alert lists."""
import html
from typing import Any

import pandas as pd
import streamlit as st

from ui.formatters import format_timestamp


def render_empty_state(title: str, message: str) -> None:
    st.markdown(
        f"""<div class="empty-state"><div class="empty-mark">&#9675;</div>
        <strong>{html.escape(title)}</strong><span>{html.escape(message)}</span></div>""",
        unsafe_allow_html=True,
    )


def event_table(events: list[dict[str, Any]], limit: int | None = None) -> None:
    if limit is not None:
        events = events[:limit]
    if not events:
        render_empty_state("No DNS events yet", "The monitoring engine is active. Browse websites to observe real DNS activity.")
        return
    frame = pd.DataFrame(events)
    frame["Time"] = frame["timestamp"].map(format_timestamp)
    frame["Risk score"] = frame["risk_score"].map(lambda score: f"{score}/100")
    frame.rename(
        columns={
            "domain": "Domain",
            "query_type": "Type",
            "status": "Status",
            "risk_reasons": "Detection reason",
            "source_ip": "Source",
            "destination_ip": "Resolver",
            "response": "Response",
            "observation_source": "Source type",
        },
        inplace=True,
    )
    preferred = ["Time", "Domain", "Type", "Status", "Risk score", "Detection reason"]
    st.dataframe(
        frame[[column for column in preferred if column in frame.columns]],
        hide_index=True,
        width="stretch",
        column_config={
            "Time": st.column_config.TextColumn(width="small"),
            "Domain": st.column_config.TextColumn(width="medium"),
            "Type": st.column_config.TextColumn(width="small"),
            "Status": st.column_config.TextColumn(width="small"),
            "Risk score": st.column_config.TextColumn(width="small"),
            "Detection reason": st.column_config.TextColumn(width="large"),
        },
    )


def render_alert_list(alerts: list[dict[str, Any]], limit: int = 5) -> None:
    if not alerts:
        render_empty_state("No security alerts", "Alerts appear only when captured DNS activity triggers a detection rule.")
        return
    for alert in alerts[:limit]:
        severity = "high" if alert["severity"] == "HIGH" else "medium"
        reasons = "<br>".join(html.escape(reason) for reason in alert["risk_reasons"])
        st.markdown(
            f"""<div class="alert-row alert-{severity}">
              <div class="alert-heading"><span class="severity-pill {severity}">{html.escape(alert['severity'])}</span>
              <span class="muted">{html.escape(format_timestamp(alert['timestamp']))}</span></div>
              <strong>{html.escape(alert['title'])}</strong>
              <div class="alert-domain">{html.escape(alert['domain'])} <span>{alert['risk_score']}/100</span></div>
              <div class="alert-reasons">{reasons}</div>
            </div>""",
            unsafe_allow_html=True,
        )
