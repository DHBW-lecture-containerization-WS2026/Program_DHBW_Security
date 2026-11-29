import httpx

from backend.ratelimit import SlidingWindow, email_limit, url_limit


def test_sliding_window_blocks_and_recovers():
    window = SlidingWindow(limit=2, window_seconds=60)

    assert window.hit("a", now=0) is None
    assert window.hit("a", now=1) is None
    # Dritter Aufruf im Fenster wird abgelehnt, mit Wartezeit bis der erste ausläuft
    assert window.hit("a", now=2) == 58
    # Andere Clients sind davon nicht betroffen
    assert window.hit("b", now=2) is None
    # Nach Ablauf des Fensters ist wieder Platz
    assert window.hit("a", now=60) is None


def test_sliding_window_cleanup_removes_idle_clients():
    window = SlidingWindow(limit=2, window_seconds=60)
    window.hit("a", now=0)
    window.hit("b", now=50)

    window.cleanup(now=70)

    assert set(window._hits) == {"b"}


def test_url_check_rate_limited_per_client(monkeypatch, client):
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)

    for _ in range(url_limit.per_client.limit):
        response = client.post("/api/analyze/url", json={"url": "https://example.com"})
        assert response.status_code == 200

    response = client.post("/api/analyze/url", json={"url": "https://example.com"})

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1
    assert "Zu viele Anfragen" in response.json()["detail"]


def test_email_check_rate_limited_per_client(respx_mock, client):
    route = respx_mock.get(
        url__regex=r"https://api\.xposedornot\.com/v1/check-email/.*"
    ).mock(return_value=httpx.Response(404))

    for _ in range(email_limit.per_client.limit):
        response = client.post(
            "/api/analyze/email", json={"email": "test@example.com", "consent": True}
        )
        assert response.status_code == 200

    response = client.post(
        "/api/analyze/email", json={"email": "test@example.com", "consent": True}
    )

    assert response.status_code == 429
    # Die abgelehnte Anfrage darf XposedOrNot gar nicht erst erreichen
    assert route.call_count == email_limit.per_client.limit


def test_global_limit_applies_across_clients(monkeypatch, client):
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    # Globales Kontingent fast aufgebraucht, als kämen die Anfragen von vielen IPs
    monkeypatch.setattr(url_limit.total, "limit", 1)

    first = client.post("/api/analyze/url", json={"url": "https://example.com"})
    second = client.post("/api/analyze/url", json={"url": "https://example.com"})

    assert first.status_code == 200
    assert second.status_code == 429
    assert "ausgelastet" in second.json()["detail"]
