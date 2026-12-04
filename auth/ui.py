"""Streamlit authentication gate UI (login and signup tabs)."""
import streamlit as st

from auth.service import authenticate_user, create_user


def render_auth_page() -> None:
    st.markdown("# DNS / SENTINEL")
    st.caption("Sign in or create an account to access system monitoring.")
    login_tab, signup_tab = st.tabs(["Log in", "Sign up"])

    with login_tab:
        with st.form("login_form"):
            username = st.text_input("Username", key="login_username", max_chars=32)
            password = st.text_input("Password", type="password", key="login_password", max_chars=128)
            submitted = st.form_submit_button("Log in", type="primary", width="stretch")
        if submitted:
            if authenticate_user(username, password):
                st.session_state.authenticated_user = username.strip()
                st.rerun()
            st.error("Invalid username or password.")

    with signup_tab:
        with st.form("signup_form"):
            username = st.text_input("Username", key="signup_username", max_chars=32)
            password = st.text_input("Password", type="password", key="signup_password", max_chars=128)
            confirm_password = st.text_input("Confirm password", type="password", max_chars=128)
            submitted = st.form_submit_button("Create account", type="primary", width="stretch")
        if submitted:
            if password != confirm_password:
                st.error("Passwords do not match.")
            else:
                try:
                    account_name = create_user(username, password)
                except ValueError as error:
                    st.error(str(error))
                else:
                    st.session_state.authenticated_user = account_name
                    st.rerun()
