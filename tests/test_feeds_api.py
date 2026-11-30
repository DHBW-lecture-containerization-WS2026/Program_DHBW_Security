import psycopg


# TEST: Ohne Datenbank-Konfiguration kommt eine verständliche Fehlermeldung
def test_feeds_without_database_url(monkeypatch, client):
    monkeypatch.delenv("SECURITY_HUB_DATABASE_URL", raising=False)

    response = client.get("/api/feeds/summary")

    assert response.status_code == 503
    assert "SECURITY_HUB_DATABASE_URL" in response.json()["detail"]


# TEST: Datenbank nicht erreichbar
def test_feeds_database_unreachable(monkeypatch, client):
    monkeypatch.setenv("SECURITY_HUB_DATABASE_URL", "postgresql://x@localhost:1/x")

    def fail(*args, **kwargs):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr("backend.feeds.psycopg.connect", fail)

    response = client.get("/api/feeds/events")

    assert response.status_code == 503


# TEST: Ungültige Parameter werden abgelehnt
def test_feeds_invalid_parameters(client):
    assert client.get("/api/feeds/summary?days=90").status_code == 422
    assert client.get("/api/feeds/events?severity=egal").status_code == 422


# TEST: Suchtext mit Platzhalterzeichen wird wörtlich gesucht
def test_like_pattern_escapes_wildcards():
    from backend.feeds import like_pattern

    assert like_pattern("50%_a") == "%50\\%\\_a%"


# TEST: Ungültige Such- und Zeitraum-Parameter
def test_feeds_events_invalid_search(client):
    assert client.get("/api/feeds/events?days=0").status_code == 422
    assert client.get("/api/feeds/events?days=31").status_code == 422
    assert client.get("/api/feeds/events?q=" + "x" * 101).status_code == 422
    assert client.get("/api/feeds/events?vendor=" + "x" * 101).status_code == 422


# TEST: Updates ohne Hersteller geht ganz ohne Datenbank (leeres Ergebnis)
def test_feeds_updates_without_vendors(monkeypatch, client):
    monkeypatch.delenv("SECURITY_HUB_DATABASE_URL", raising=False)

    response = client.get("/api/feeds/updates")

    assert response.status_code == 200
    assert response.json() == {"total": 0, "by_vendor": {}}


# TEST: Updates mit Hersteller braucht die Datenbank
def test_feeds_updates_needs_database(monkeypatch, client):
    monkeypatch.delenv("SECURITY_HUB_DATABASE_URL", raising=False)

    assert client.get("/api/feeds/updates?vendor=Microsoft").status_code == 503


# TEST: Hersteller-Liste braucht die Datenbank
def test_feeds_vendors_needs_database(monkeypatch, client):
    monkeypatch.delenv("SECURITY_HUB_DATABASE_URL", raising=False)

    assert client.get("/api/feeds/vendors").status_code == 503


# TEST: Ungültiger Zeitstempel bei Updates wird abgelehnt
def test_feeds_updates_invalid_since(client):
    response = client.get("/api/feeds/updates?vendor=Microsoft&since=gestern")

    assert response.status_code == 422
