def test_metrics_endpoint(client):
    # Erst eine normale Anfrage, damit es was zu zählen gibt
    client.get("/health")

    response = client.get("/metrics")

    assert response.status_code == 200
    body = response.text
    assert "security_hub_http_requests_total" in body
    assert "security_hub_http_request_duration_seconds" in body
    # Der /health-Aufruf von oben muss als Zeitreihe auftauchen
    assert 'path="/health"' in body


def test_metrics_counts_requests(client):
    def health_hits():
        line = next(
            (
                row
                for row in client.get("/metrics").text.splitlines()
                if row.startswith("security_hub_http_requests_total")
                and 'path="/health"' in row
                and 'status="200"' in row
            ),
            None,
        )
        return float(line.rsplit(" ", 1)[1]) if line else 0.0

    before = health_hits()
    client.get("/health")
    assert health_hits() == before + 1


def test_metrics_counts_server_errors(client):
    # Ein Handler, der wirklich abstürzt (kein HTTPException), muss als 500
    # gezählt werden, sonst fehlen genau die Fehler im Dashboard.
    from backend.main import app

    @app.get("/_boom")
    def _boom():
        raise RuntimeError("kaputt")

    try:
        client.get("/_boom")
    except RuntimeError:
        pass  # TestClient reicht die Exception durch, das ist ok

    body = client.get("/metrics").text
    assert any(
        row.startswith("security_hub_http_requests_total")
        and 'path="/_boom"' in row
        and 'status="500"' in row
        for row in body.splitlines()
    )
