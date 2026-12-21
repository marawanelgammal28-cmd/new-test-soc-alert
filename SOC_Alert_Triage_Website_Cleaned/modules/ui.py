"""Shared CYBER IMPACT branding, visual components and layout helpers."""
from html import escape
from pathlib import Path

import streamlit as st

from config import APP_NAME, APP_SUBTITLE, BRAND_ICON_PATH, BRAND_FAVICON_PATH, CSS_PATH


def _brand_artwork() -> Path | None:
    """Return the transparent full CYBER IMPACT logo, with a favicon fallback."""
    for candidate in (Path(BRAND_ICON_PATH), Path(BRAND_FAVICON_PATH)):
        if candidate.is_file():
            return candidate
    return None


def brand_lockup(size: str = "regular", compact: bool = False) -> None:
    """Render the complete transparent official logo consistently across all app surfaces."""
    artwork = _brand_artwork()
    if artwork:
        # Streamlit preserves the supplied image's aspect ratio, including alpha.
        # The transparent artwork includes the shield, product name and subtitle.
        # Use responsive display sizes for login, page headers and the sidebar.
        image_width = 88 if compact else 285 if size == "large" else 180
        st.image(str(artwork), width=image_width)
        return

    # Accessible text fallback in case the packaged brand artwork is unavailable.
    st.markdown(
        f"<div class='brand-lockup-text'><div class='brand-name'>{escape(APP_NAME)}</div>"
        f"<div class='brand-subtitle'>{escape(APP_SUBTITLE)}</div></div>",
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
