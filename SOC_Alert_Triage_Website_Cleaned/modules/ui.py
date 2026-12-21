"""Shared CYBER IMPACT branding, visual components and layout helpers."""
from html import escape
from pathlib import Path

import streamlit as st

from config import APP_NAME, APP_SUBTITLE, BRAND_ICON_PATH, BRAND_FAVICON_PATH, CSS_PATH


def _brand_artwork() -> Path | None:
    """Use the official full logo when supplied, otherwise the shipped CI brand mark."""
    for candidate in (Path(BRAND_ICON_PATH), Path(BRAND_FAVICON_PATH)):
        if candidate.is_file():
            return candidate
    return None


def brand_lockup(size: str = "regular", compact: bool = False) -> None:
    """Render the CYBER IMPACT emblem and wordmark consistently across the app."""
    artwork = _brand_artwork()
    if size == "large":
        if artwork:
            logo_columns = st.columns([1, 2, 1], gap="small")
            with logo_columns[1]:
                st.image(str(artwork), width=92)
        st.markdown(
            "<div class='auth-brand-lockup'>"
            "<div class='auth-brand-name'>CYBER IMPACT</div>"
            f"<div class='auth-brand-sub'>{escape(APP_SUBTITLE)}</div>"
            "</div>",
            unsafe_allow_html=True,
        )
        return

    icon_width = 42 if compact else 48
    left, right = st.columns([0.22, 0.78], vertical_alignment="center", gap="small")
    with left:
        if artwork:
            st.image(str(artwork), width=icon_width)
    with right:
        name_class = "brand-name brand-name-large" if size == "large" else "brand-name"
        subtitle_class = "brand-subtitle brand-subtitle-compact" if compact else "brand-subtitle"
        st.markdown(
            f"<div class='brand-lockup-text'><div class='{name_class}'>CYBER IMPACT</div>"
            f"<div class='{subtitle_class}'>{escape(APP_SUBTITLE)}</div></div>",
            unsafe_allow_html=True,
        )


def apply_theme(theme: str = "dark") -> None:
    """Apply the application's permanent charcoal and metallic-gold theme."""
    try:
        css = Path(CSS_PATH).read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    except OSError:
        pass


def page_header(title: str, subtitle: str = "") -> None:
    brand_lockup()
    st.markdown(
        "<div class='page-heading'><div class='page-title'>" + escape(title) + "</div></div>",
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: int | str, helper: str = "", accent: str = "gold", icon: str = "◉") -> None:
    safe_accent = accent if accent in {"gold", "pink", "lime", "purple", "blue", "orange"} else "gold"
    st.markdown(
        f"<div class='metric-card accent-{safe_accent}'><div class='metric-top'><span>{escape(str(label))}</span><span class='metric-icon'>{escape(str(icon))}</span></div>"
        f"<div class='metric-value'>{escape(str(value))}</div><div class='metric-glow'></div></div>",
        unsafe_allow_html=True,
    )


def section_heading(title: str, hint: str | None = None) -> None:
    st.markdown(f"<div class='section-heading'><strong>{escape(title)}</strong></div>", unsafe_allow_html=True)
