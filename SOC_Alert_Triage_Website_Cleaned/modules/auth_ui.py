"""CYBER IMPACT authentication experience with existing role enforcement."""
from __future__ import annotations

import hmac
import streamlit as st

from config import BRAND_ICON_PATH
from modules.tenancy import (
    authenticate,
    bootstrap_key_details,
    create_user,
    get_active_user,
    register_company_user,
)

ORG_ROLE = "Organization (Company User)"
SOC_ROLE = "SOC Analyst"
ROLE_OPTIONS = [SOC_ROLE, ORG_ROLE]


def _activate_user(user: dict) -> None:
    st.session_state["authenticated_user"] = user
    st.session_state["active_page"] = "Dashboard" if user["role"] == SOC_ROLE else "Organization Dashboard"
    st.session_state.pop("active_company_id", None)
    st.rerun()


def _render_sign_in(role: str) -> None:
    username = st.text_input("Username", key="unified_login_username", placeholder="Enter your username")
    show_password = st.checkbox("Show password", key="unified_show_password")
    password = st.text_input(
        "Password",
        type="default" if show_password else "password",
        key="unified_login_password",
        placeholder="Enter your password",
    )
    submitted = st.button("Sign In", type="primary", use_container_width=True, key="unified_sign_in_button")
    if submitted:
        user = authenticate(username, password, expected_role=role)
        if not user:
            st.error("The username or password is incorrect, or the account does not match the selected workspace.")
        else:
            _activate_user(user)


def _render_organization_signup() -> None:
    with st.form("unified_organization_signup_form"):
        company_name = st.text_input("Organization name", key="unified_org_name")
        col_a, col_b = st.columns(2)
        with col_a:
            industry = st.text_input("Industry sector", key="unified_org_industry")
            currency = st.selectbox("Company currency", ["USD", "EGP", "EUR", "GBP"], key="unified_org_currency")
        with col_b:
            jurisdiction = st.text_input("Jurisdiction", key="unified_org_jurisdiction")
            role = st.selectbox("User role", [ORG_ROLE], key="unified_org_role")
        username = st.text_input("Username", key="unified_org_username")
        password = st.text_input("Password (12+ characters)", type="password", key="unified_org_password")
        confirm = st.text_input("Password confirmation", type="password", key="unified_org_confirm")
        submitted = st.form_submit_button("Create Organization Account", type="primary", use_container_width=True)
    if submitted:
        try:
            if role != ORG_ROLE:
                raise ValueError("Select the Organization role to create a company account.")
            user = register_company_user(company_name, username, password, confirm, industry, jurisdiction, currency)
            st.success("Organization account created. Your organization now has its own isolated workspace.")
            _activate_user(user)
        except ValueError as exc:
            st.error(str(exc))
        except Exception as exc:
            st.error(f"Organization registration failed: {exc}")


def _render_soc_signup() -> None:
    key, key_source, diagnostic = bootstrap_key_details()
    if not key:
        st.warning("A private bootstrap key is required before creating a SOC Analyst account.")
        st.error(f"Configuration check: {diagnostic}")
        st.markdown("For Streamlit Community Cloud, add this exact top-level entry under **Manage app → Settings → Secrets**:")
        st.code('soc_bootstrap_key = "YOUR_PRIVATE_RANDOM_KEY"', language="toml")
        st.caption("Keep the key at the TOML root level, save the Secrets editor, and reboot this app. The key value is never displayed by the application.")
        with st.expander("Other supported setup options"):
            st.code('SOC_BOOTSTRAP_KEY = "YOUR_PRIVATE_RANDOM_KEY"', language="toml")
            st.caption("The uppercase spelling is accepted as a top-level Streamlit Secret.")
            st.code('$env:SOC_BOOTSTRAP_KEY = "YOUR_PRIVATE_RANDOM_KEY"\nstreamlit run app.py', language="powershell")
            st.caption("Local Windows PowerShell option. Do not put the real key in GitHub or the project ZIP.")
            st.code('python -c "import secrets; print(secrets.token_urlsafe(32))"', language="powershell")
        return

    st.success(f"Private bootstrap key detected from {key_source}. The key value is hidden.")
    with st.form("unified_soc_signup_form"):
        entered_key = st.text_input("Private bootstrap key", type="password", key="unified_soc_bootstrap_key")
        username = st.text_input("Analyst username", key="unified_soc_username")
        role = st.selectbox("User role", [SOC_ROLE], key="unified_soc_role")
        password = st.text_input("Password (12+ characters)", type="password", key="unified_soc_password")
        confirm = st.text_input("Password confirmation", type="password", key="unified_soc_confirm")
        submitted = st.form_submit_button("Create SOC Analyst Account", type="primary", use_container_width=True)
    if submitted:
        if not hmac.compare_digest(entered_key or "", key):
            st.error("The private bootstrap key is incorrect.")
        elif password != confirm:
            st.error("The passwords do not match.")
        elif role != SOC_ROLE:
            st.error("Only the SOC Analyst role can be created through this bootstrap process.")
        else:
            try:
                create_user(username, password, role)
                st.success("SOC Analyst account created. Switch to Sign In to access the SOC workspace.")
            except ValueError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"SOC Analyst registration failed: {exc}")


AUTH_PAGE_CSS = r"""
:root { color-scheme: dark; }
html, body, [data-testid="stAppViewContainer"] {
  background: #0B0D12 !important; color: #F5F5F2 !important;
  font-family: Inter, "Segoe UI", Arial, sans-serif;
}
[data-testid="stMain"] {
  background:
    radial-gradient(ellipse at 16% 22%, rgba(212,175,90,.09), transparent 34%),
    radial-gradient(ellipse at 82% 84%, rgba(185,149,69,.07), transparent 32%),
    linear-gradient(135deg, #0B0D12 0%, #10131A 55%, #0B0D12 100%) !important;
}
[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stSidebar"] { visibility: hidden; height: 0; display:none; }
.block-container { max-width: 1420px !important; padding: 3rem clamp(1rem, 4vw, 4rem) 2rem !important; }
[data-testid="stMainBlockContainer"] { max-width: 1420px !important; }
.auth-brand-lockup { display:flex; flex-direction:column; gap:.32rem; margin:0 0 3.5rem; }
.auth-brand-name { color:#F5F5F2; font-size:1.05rem; font-weight:850; letter-spacing:.19em; }
.auth-brand-sub { color:#D4AF5A; font-size:.62rem; font-weight:750; letter-spacing:.16em; text-transform:uppercase; }
.auth-brand-rule { width:76px; height:2px; margin-top:.55rem; background:linear-gradient(90deg,#D4AF5A,rgba(212,175,90,0)); }
.auth-eyebrow { color:#D4AF5A; font-size:.66rem; font-weight:800; letter-spacing:.2em; text-transform:uppercase; margin:0 0 1.15rem; }
.auth-hero-title { color:#F5F5F2; font-family:Georgia, "Times New Roman", serif; font-size:clamp(2.55rem,4.5vw,4.35rem); line-height:1.08; letter-spacing:-.035em; font-weight:500; max-width:640px; margin:.1rem 0 1.35rem; }
.auth-hero-title span { color:#E0C47F; font-style:italic; }
.auth-hero-copy { color:#A5AAB4; font-size:.96rem; line-height:1.8; max-width:520px; margin:0 0 1.65rem; }
.auth-feature-list { display:grid; gap:1.05rem; margin:1.85rem 0 2.8rem; max-width:520px; }
.auth-feature { display:flex; align-items:center; gap:.9rem; color:#E4E5E1; font-size:.88rem; }
.auth-feature-mark { width:30px; height:30px; display:grid; place-items:center; flex:0 0 30px; border:1px solid rgba(212,175,90,.42); border-radius:9px; color:#E0C47F; background:rgba(212,175,90,.07); font-size:.9rem; }
.auth-hero-foot { border-top:1px solid rgba(212,175,90,.2); padding-top:1.05rem; color:#7F838D; font-size:.62rem; letter-spacing:.1em; text-transform:uppercase; max-width:530px; }
.auth-card-title { color:#F5F5F2; font-size:1.8rem; line-height:1.2; font-weight:750; letter-spacing:-.04em; margin:.1rem 0 .45rem; }
.auth-card-subtitle { color:#A5AAB4; font-size:.8rem; line-height:1.6; margin:0 0 1.45rem; }
.auth-section-label { color:#D4AF5A; font-size:.62rem; font-weight:800; letter-spacing:.15em; text-transform:uppercase; margin:.65rem 0 .55rem; }
.auth-security-note { color:#858A94; text-align:center; font-size:.68rem; line-height:1.65; margin:1.15rem .1rem .2rem; }
.auth-card-footline { height:1px; background:rgba(212,175,90,.18); margin:1.1rem 0; }
[data-testid="stVerticalBlockBorderWrapper"] {
  background:linear-gradient(145deg, rgba(25,29,37,.97), rgba(16,19,26,.98)) !important;
  border:1px solid rgba(212,175,90,.23) !important; border-radius:18px !important;
  padding:1.55rem 1.55rem 1.15rem !important;
  box-shadow:0 26px 75px rgba(0,0,0,.42), inset 0 1px 0 rgba(255,255,255,.025) !important;
}
[data-testid="stTextInput"] label, [data-testid="stSelectbox"] label, [data-testid="stCheckbox"] label { color:#D6D7D2 !important; font-size:.76rem !important; font-weight:620 !important; }
[data-testid="stTextInput"] input, [data-testid="stNumberInput"] input, [data-testid="stTextArea"] textarea {
  min-height:2.85rem !important; background:#10141B !important; color:#F5F5F2 !important;
  border:1px solid #34302A !important; border-radius:9px !important;
}
[data-testid="stTextInput"] input:focus, [data-testid="stNumberInput"] input:focus, [data-testid="stTextArea"] textarea:focus {
  border-color:#D4AF5A !important; box-shadow:0 0 0 1px rgba(212,175,90,.18) !important;
}
[data-testid="stTextInput"] input::placeholder { color:#777C85 !important; }
[data-testid="stRadio"] div[role="radiogroup"] { gap:.42rem !important; }
[data-testid="stRadio"] div[role="radiogroup"] label {
  background:#10141B !important; border:1px solid #34302A !important; border-radius:9px !important;
  padding:.52rem .72rem !important; color:#B6B8BC !important; transition:all .16s ease;
}
[data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked) {
  background:rgba(212,175,90,.11) !important; border-color:#B99545 !important; color:#F0DFAE !important;
  box-shadow:inset 0 0 0 1px rgba(212,175,90,.08);
}
[data-testid="stRadio"] div[role="radiogroup"] label p { color:inherit !important; font-size:.75rem !important; font-weight:680 !important; }
[data-testid="stRadio"] div[role="radiogroup"] label > div:first-child { display:none; }
[data-testid="stCheckbox"] { margin:.12rem 0 .4rem; }
[data-testid="stCheckbox"] label p { color:#A5AAB4 !important; font-size:.7rem !important; }
[data-testid="stForm"] { background:transparent !important; border:0 !important; padding:.35rem 0 0 !important; box-shadow:none !important; }
[data-testid="stFormSubmitButton"] button, [data-testid="stButton"] button[kind="primary"] {
  min-height:2.9rem; border-radius:9px !important; border:1px solid #D4AF5A !important;
  color:#17140D !important; background:linear-gradient(100deg,#E0C47F,#C39A47) !important;
  font-weight:820 !important; box-shadow:0 8px 24px rgba(212,175,90,.14) !important;
}
[data-testid="stFormSubmitButton"] button:hover, [data-testid="stButton"] button[kind="primary"]:hover {
  filter:brightness(1.07); border-color:#F0DFAE !important; transform:translateY(-1px);
}
[data-testid="stAlert"] { border-radius:9px !important; }
[data-testid="stExpander"] { background:#11151C !important; border:1px solid #34302A !important; border-radius:9px !important; }
[data-testid="stCaptionContainer"] { color:#898D95 !important; }
@media (max-width: 980px) {
  .block-container { padding:2rem 1.25rem 1.5rem !important; }
  .auth-brand-lockup { margin-bottom:1.7rem; }
  .auth-hero-title { font-size:clamp(2.25rem,6vw,3.2rem); }
}
@media (max-width: 760px) {
  .block-container { padding:1.15rem .85rem 1.25rem !important; }
  .auth-brand-lockup { margin-bottom:1.2rem; }
  .auth-hero-title { font-size:2.35rem; }
  .auth-hero-copy { font-size:.86rem; line-height:1.65; margin-bottom:.6rem; }
  .auth-feature-list, .auth-hero-foot { display:grid; gap:.7rem; margin:.95rem 0 1.2rem; }
  .auth-hero-foot { font-size:.54rem; }
  [data-testid="stVerticalBlockBorderWrapper"] { padding:1.1rem .95rem .9rem !important; }
}
"""


def render_auth_gate() -> bool:
    """Return True only for a valid active user; otherwise render the branded entry screen."""
    session_user = st.session_state.get("authenticated_user")
    if session_user and session_user.get("user_id"):
        active = get_active_user(session_user["user_id"])
        if active:
            if active.get("role") != session_user.get("role") or active.get("company_id") != session_user.get("company_id"):
                st.session_state.pop("authenticated_user", None)
            else:
                st.session_state["authenticated_user"] = active
                return True
        else:
            st.session_state.pop("authenticated_user", None)

    st.markdown(f"<style>{AUTH_PAGE_CSS}</style>", unsafe_allow_html=True)
    left, right = st.columns([1.12, .88], gap="large", vertical_alignment="center")

    with left:
        if BRAND_ICON_PATH.is_file():
            st.image(str(BRAND_ICON_PATH), width=270)
        else:
            st.markdown(
                "<div class='auth-brand-lockup'>"
                "<div class='auth-brand-name'>CYBER IMPACT</div>"
                "<div class='auth-brand-sub'>SOC TRIAGE &amp; FINANCIAL INCIDENT CASE MANAGER</div>"
                "<div class='auth-brand-rule'></div></div>",
                unsafe_allow_html=True,
            )
        st.markdown(
            "<div class='auth-eyebrow'>Intelligence-led security operations</div>"
            "<div class='auth-hero-title'>Clarity in every alert.<br><span>Confidence in every response.</span></div>"
            "<div class='auth-hero-copy'>A focused workspace for security teams to investigate alerts, connect incidents, and understand the financial impact of cyber risk.</div>"
            "<div class='auth-feature-list'>"
            "<div class='auth-feature'><span class='auth-feature-mark'>⌕</span><span>Investigate and prioritize security alerts.</span></div>"
            "<div class='auth-feature'><span class='auth-feature-mark'>↗</span><span>Correlate related activity into incident cases.</span></div>"
            "<div class='auth-feature'><span class='auth-feature-mark'>◈</span><span>Assess operational and financial exposure.</span></div>"
            "</div>"
            "<div class='auth-hero-foot'>ROLE-BASED ACCESS &nbsp; • &nbsp; ISOLATED WORKSPACES &nbsp; • &nbsp; SECURE OPERATIONS</div>",
            unsafe_allow_html=True,
        )

    with right:
        with st.container(border=True):
            st.markdown(
                "<div class='auth-card-title'>Welcome back</div>"
                "<div class='auth-card-subtitle'>Sign in or create an account to continue to your workspace.</div>",
                unsafe_allow_html=True,
            )
            st.markdown("<div class='auth-section-label'>Workspace</div>", unsafe_allow_html=True)
            role = st.radio(
                "Account role", ROLE_OPTIONS, horizontal=True, key="unified_auth_role",
                format_func=lambda value: "Organization" if value == ORG_ROLE else value,
                label_visibility="collapsed",
            )
            st.markdown("<div class='auth-card-footline'></div><div class='auth-section-label'>Access</div>", unsafe_allow_html=True)
            mode = st.radio(
                "Access mode", ["Sign In", "Create Account"], horizontal=True,
                key="unified_auth_mode", label_visibility="collapsed",
            )

            if mode == "Sign In":
                _render_sign_in(role)
            elif role == ORG_ROLE:
                st.caption("Create a company account and a private organization workspace.")
                _render_organization_signup()
            else:
                st.caption("SOC Analyst registration is protected by a private bootstrap key.")
                _render_soc_signup()
            st.markdown(
                "<div class='auth-card-footline'></div>"
                "<div class='auth-security-note'>Protected access for authorized users only.<br>Keep your account credentials private.</div>",
                unsafe_allow_html=True,
            )
    return False


def logout() -> None:
    user = st.session_state.get("authenticated_user") or {}
    for key in (
        "authenticated_user", "active_page", "investigating_alert_id", "active_case_id",
        "active_company_id", "org_selected_case_id",
    ):
        st.session_state.pop(key, None)
    st.success(f"Signed out {user.get('username', '')}.")
    st.rerun()
