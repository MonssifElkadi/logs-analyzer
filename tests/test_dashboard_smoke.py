"""Smoke tests verifying the Streamlit dashboard renders all pages cleanly."""

from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parent.parent / "app.py"


def test_dashboard_loads_sample_logs_and_navigates_all_pages() -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=15)
    at.run()
    assert not at.exception

    # Click "Load Sample Logs" button in sidebar
    load_btn = next(b for b in at.sidebar.button if b.label == "Load Sample Logs")
    load_btn.click().run()
    assert not at.exception

    # Navigate through all 5 pages
    pages = [
        "A. Investigation Overview",
        "B. Evidence Explorer",
        "C. Incident Timeline",
        "D. Findings & Detection",
        "E. Investigation Report",
    ]
    for page_name in pages:
        at.sidebar.radio[0].set_value(page_name).run()
        assert not at.exception, f"Exception on page {page_name}: {at.exception}"
