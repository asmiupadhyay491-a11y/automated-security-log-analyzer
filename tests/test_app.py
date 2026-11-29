"""
test_app.py - Integration tests for the Streamlit web dashboard.
"""

from pathlib import Path
from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


def test_app_loads_default_sample_cleanly():
    """Verify that app.py runs with the default sample dataset without exceptions."""
    at = AppTest.from_file(APP_PATH, default_timeout=25).run()

    # Ensure no unhandled exceptions were raised
    assert len(at.exception) == 0, f"App raised exceptions: {at.exception}"

    # Verify key UI components rendered
    assert at.title[0].value == "🛡️ Automated Security Log Analyzer"


def test_app_detects_threats_in_ip_bruteforce_sample():
    """Verify that selecting the IP brute-force sample renders detected alerts."""
    at = AppTest.from_file(APP_PATH, default_timeout=25).run()
    assert len(at.exception) == 0

    # Select the IP Brute-Force sample from the selectbox
    selectbox = at.sidebar.selectbox[0]
    bf_option = next(
        opt for opt in selectbox.options if "IP Brute-Force" in opt
    )
    selectbox.select(bf_option).run()

    assert len(at.exception) == 0
    # Alerts header should indicate detected threats
    subheaders = [s.value for s in at.subheader]
    alert_headers = [s for s in subheaders if "Security Alerts" in s]
    assert len(alert_headers) == 1
    # Check that at least 1 alert was reported
    assert "0 Detected" not in alert_headers[0]


def test_app_handles_malformed_sample_without_crashing():
    """Verify that selecting the malformed sample displays warnings without crashing."""
    at = AppTest.from_file(APP_PATH, default_timeout=25).run()
    assert len(at.exception) == 0

    selectbox = at.sidebar.selectbox[0]
    malformed_option = next(
        opt for opt in selectbox.options if "Malformed" in opt
    )
    selectbox.select(malformed_option).run()

    assert len(at.exception) == 0


def test_app_uses_configured_auth_gateway_url_in_guest_mode(monkeypatch):
    """Verify Guest sidebar login link uses AUTH_GATEWAY_URL instead of hardcoded localhost."""
    monkeypatch.setenv("AUTH_GATEWAY_URL", "https://analyzer-gw.onrender.com")
    at = AppTest.from_file(APP_PATH, default_timeout=25).run()

    assert len(at.exception) == 0
    assert "https://analyzer-gw.onrender.com/login" in at.sidebar.info[0].value


def test_app_exchanges_auth_code_query_param_and_clears_url(monkeypatch):
    """Verify app exchanges ?auth_code via back-channel, stores session_token in session_state, and cleans URL."""
    from unittest.mock import patch

    monkeypatch.setenv("AUTH_GATEWAY_URL", "https://analyzer-gw.onrender.com")
    monkeypatch.setenv("AUTH_HANDOFF_SECRET", "handoff-secret-xyz")

    mock_user = {
        "id": 1,
        "username": "cloud_analyst",
        "email": "cloud@soc.test",
        "role": "analyst",
        "expires_at": 9999999999,
    }

    with patch("src.auth.exchange_authorization_code", return_value=("exchanged_raw_token", None)) as mock_ex, \
         patch("src.auth.validate_session", return_value=mock_user):
        at = AppTest.from_file(APP_PATH, default_timeout=25)
        at.query_params["auth_code"] = "one_time_code_123"
        at.run()

        assert len(at.exception) == 0
        mock_ex.assert_called_once()
        assert mock_ex.call_args.kwargs["auth_code"] == "one_time_code_123"
        assert mock_ex.call_args.kwargs["auth_gateway_url"] == "https://analyzer-gw.onrender.com"
        assert mock_ex.call_args.kwargs["handoff_secret"] == "handoff-secret-xyz"
        assert "auth_code" not in at.query_params
        assert at.session_state["session_token"] == "exchanged_raw_token"
        assert "Authenticated as **cloud_analyst**" in at.sidebar.success[0].value

