"""Shared visual components and layout helpers."""
from html import escape
from pathlib import Path

import streamlit as st

from config import APP_DESCRIPTION, APP_NAME, APP_SUBTITLE, BRAND_ICON_PATH, CSS_PATH



def apply_theme(theme: str = "dark") -> None:
    """Apply the application's permanent dark SOC theme."""
    try:
        css = Path(CSS_PATH).read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    except OSError:
        pass


def page_header(title: str, subtitle: str = "") -> None:
    icon_col, brand_col = st.columns([0.78, 8], vertical_alignment="center")
    with icon_col:
        if Path(BRAND_ICON_PATH).is_file():
            st.image(str(BRAND_ICON_PATH), width=78)
    with brand_col:
        st.markdown(
            "<div class='product-brand-title'>" + escape(APP_NAME) + "</div>"
            "<div class='product-brand-tagline'>" + escape(APP_SUBTITLE) + "</div>"
            "<div class='product-brand-description'>" + escape(APP_DESCRIPTION) + "</div>",
            unsafe_allow_html=True,
        )
    st.markdown(
        "<div class='page-heading'><div class='page-title'>" + escape(title) + "</div>"
        "<div class='page-subtitle'>" + escape(subtitle) + "</div></div>",
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: int | str, helper: str, accent: str = "cyan", icon: str = "◉") -> None:
    safe_accent = accent if accent in {"cyan", "pink", "lime", "purple", "blue", "orange"} else "cyan"
    st.markdown(
        f"<div class='metric-card accent-{safe_accent}'><div class='metric-top'><span>{label}</span><span class='metric-icon'>{icon}</span></div>"
        f"<div class='metric-value'>{value}</div><div class='metric-helper'>{helper}</div><div class='metric-glow'></div></div>",
        unsafe_allow_html=True,
    )


def section_heading(title: str, hint: str | None = None) -> None:
    suffix = f"<span>{escape(hint)}</span>" if hint else ""
    st.markdown(f"<div class='section-heading'><strong>{escape(title)}</strong>{suffix}</div>", unsafe_allow_html=True)
