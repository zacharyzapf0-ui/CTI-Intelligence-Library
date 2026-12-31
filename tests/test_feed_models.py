from cti_mcp.feeds.models import indicator


def test_indicator_is_stable_and_normalized():
    first = indicator("example.com", "domain", "unit-test", confidence=120)
    second = indicator("example.com", "domain", "unit-test", confidence=90)
    assert first["id"] == second["id"]
    assert first["confidence"] == 100
    assert first["source"] == "unit-test"
    assert first["tlp"] == "TLP:CLEAR"


def test_feed_status_does_not_disclose_key(monkeypatch):
    from cti_mcp.feeds.sources import feed_status
    monkeypatch.setenv("THREATFOX_AUTH_KEY", "never-return-this")
    assert "never-return-this" not in str(feed_status())
