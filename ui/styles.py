"""Application CSS theme and style injection helper."""
import streamlit as st

APP_CSS = """
        <style>
          @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap');
          :root { color-scheme: dark; --canvas: #0b1115; --panel: #111b21; --panel-raised: #152229;
            --border: #26353d; --text: #e5edf0; --muted: #91a3aa; --teal: #55d6be;
            --amber: #e7b866; --red: #ef7777; --blue: #79aef2; }
          .stApp { background: radial-gradient(ellipse at 82% 0%, rgba(42, 102, 103, .14), transparent 42%),
            linear-gradient(145deg, #0b1115 0%, #0d151a 55%, #10191e 100%); color: var(--text); }
          .stApp::before { content: ''; position: fixed; inset: 0; z-index: 0; pointer-events: none; opacity: .13;
            background-image: linear-gradient(rgba(112, 158, 165, .08) 1px, transparent 1px),
              linear-gradient(90deg, rgba(112, 158, 165, .08) 1px, transparent 1px);
            background-size: 44px 44px; mask-image: linear-gradient(to bottom, black, transparent 62%); }
          .block-container { position: relative; z-index: 1; max-width: 1640px; padding-top: 1.35rem; padding-bottom: 3rem; }
          [data-testid="stSidebar"] { background: linear-gradient(180deg, #101a20, #0e171c); border-right: 1px solid var(--border); }
          [data-testid="stSidebar"] > div:first-child { padding-top: 1.3rem; }
          [data-testid="stHeader"] { background: rgba(11, 17, 21, .72); }
          h1, h2, h3 { color: var(--text); letter-spacing: 0; }
          p, label, [data-testid="stCaptionContainer"] { color: var(--muted); }
          code, .stCode { font-family: 'IBM Plex Mono', Consolas, monospace; }
          div[data-testid="stMetric"] { background: linear-gradient(145deg, rgba(22, 34, 41, .96), rgba(17, 27, 33, .96));
            border: 1px solid var(--border); border-radius: 8px; padding: 16px 18px; box-shadow: 0 8px 22px rgba(0,0,0,.16); }
          div[data-testid="stMetricLabel"] { color: var(--muted); font-size: .76rem; }
          div[data-testid="stMetricValue"] { color: var(--text); font-weight: 650; }
          [data-testid="stVerticalBlockBorderWrapper"] { background: rgba(17, 27, 33, .88); border-color: var(--border); border-radius: 8px; }
          div[data-testid="stButton"] > button { border-radius: 6px; transition: border-color .16s ease, background .16s ease; }
          div[data-testid="stButton"] > button:hover { border-color: #4e7278; color: var(--text); }
          div[data-testid="stDataFrame"] { border: 1px solid var(--border); border-radius: 7px; overflow: hidden; }
          .brand-block { padding: 0 0 1.25rem; border-bottom: 1px solid var(--border); margin-bottom: 1.2rem; }
          .brand-line { display: flex; align-items: center; gap: 10px; color: var(--text); font-weight: 700; font-size: 1rem; }
          .brand-icon { width: 32px; height: 32px; display: grid; place-items: center; color: #10221f; background: var(--teal); border-radius: 7px; font-weight: 800; }
          .brand-sub { color: var(--muted); font-size: .67rem; margin: 5px 0 0 42px; letter-spacing: .08em; }
          .section-label { color: #80969e; font-size: .68rem; font-weight: 700; letter-spacing: .12em; margin: 1.1rem 0 .5rem; }
          .live-panel { display: flex; flex-direction: column; align-items: flex-end; gap: 5px; border: 1px solid var(--border);
            border-radius: 8px; background: rgba(17, 27, 33, .86); padding: 12px 15px; }
          .live-panel strong { color: var(--teal); font: 600 .75rem 'IBM Plex Mono', Consolas, monospace; letter-spacing: .06em; }
          .live-panel strong:has(+ .live-meta) { line-height: 1.3; }
          .live-dot { width: 8px; height: 8px; border-radius: 50%; position: relative; display: inline-block; margin-right: 7px; }
          .live-dot.online { background: var(--teal); box-shadow: 0 0 9px rgba(85,214,190,.45); }
          .live-dot.offline { background: var(--red); }
          .live-meta { color: var(--muted); font-size: .72rem; }
          .empty-state { min-height: 145px; display: flex; flex-direction: column; align-items: center; justify-content: center;
            gap: 8px; text-align: center; padding: 22px; border: 1px dashed #34464f; border-radius: 7px; color: var(--muted); background: rgba(11,17,21,.28); }
          .empty-state strong { color: #d5e0e3; font-size: .9rem; }
          .empty-state span { font-size: .78rem; max-width: 420px; }
          .empty-mark { color: #65818a; font-size: 1.5rem; }
          .alert-row { border: 1px solid var(--border); border-left-width: 3px; border-radius: 6px; padding: 12px; margin: 9px 0; background: rgba(11,17,21,.35); }
          .alert-high { border-left-color: var(--red); }
          .alert-medium { border-left-color: var(--amber); }
          .alert-heading { display: flex; justify-content: space-between; gap: 8px; align-items: center; margin-bottom: 8px; }
          .severity-pill { border-radius: 4px; padding: 3px 7px; font: 600 .65rem 'IBM Plex Mono', Consolas, monospace; }
          .severity-pill.high { background: rgba(239,119,119,.13); color: var(--red); }
          .severity-pill.medium { background: rgba(231,184,102,.13); color: var(--amber); }
          .alert-row strong { display: block; color: var(--text); font-size: .82rem; }
          .alert-domain { color: #b9c9cd; font: .72rem 'IBM Plex Mono', Consolas, monospace; margin-top: 7px; overflow-wrap: anywhere; }
          .alert-domain span { float: right; color: var(--amber); }
          .alert-reasons { color: var(--muted); font-size: .72rem; line-height: 1.55; margin-top: 7px; }
          .muted { color: var(--muted); font-size: .7rem; }
          @media (max-width: 760px) { .live-panel { align-items: flex-start; margin: 8px 0 14px; }
            .block-container { padding-left: 1rem; padding-right: 1rem; } }
          @media (prefers-reduced-motion: reduce) { *, *::before, *::after { transition: none !important; } }
        </style>
        """


def inject_styles() -> None:
    st.markdown(APP_CSS, unsafe_allow_html=True)
