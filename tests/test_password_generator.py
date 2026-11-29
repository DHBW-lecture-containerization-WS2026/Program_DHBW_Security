import math
import re

import httpx
import pytest

from backend.passwords import WORDLIST

# TEST: Generiert das Backend ein Passwort?
def test_password_generator(client):
    response = client.post(
        "/api/generate/password",
        json={"length": 20}
    )

    assert response.status_code == 200

    password = response.json()["password"]

    assert len(password) == 20
    assert re.search(r"[a-z]", password)
    assert re.search(r"[A-Z]", password)
    assert re.search(r"[0-9]", password)
    assert re.search(r"[!@#$%&*?\-_]", password)


# TEST: Ungültige Passwortlängen ablehnen
@pytest.mark.parametrize("length", [8, 65])
def test_invalid_password_length(length, client):
    response = client.post(
        "/api/generate/password",
        json={"length": length}
    )

    assert response.status_code == 422


# TEST: Zeichengruppen abwählen
def test_password_only_digits(client):
    response = client.post(
        "/api/generate/password",
        json={"length": 16, "lowercase": False, "uppercase": False, "symbols": False}
    )

    data = response.json()
    assert data["password"].isdigit()
    assert data["alphabet_size"] == 10
    assert data["entropy_bits"] == round(16 * math.log2(10), 1)


# TEST: Keine Zeichengruppe gewählt
def test_password_no_groups(client):
    response = client.post(
        "/api/generate/password",
        json={"lowercase": False, "uppercase": False, "digits": False, "symbols": False}
    )

    assert response.status_code == 422


# TEST: Verwechselbare Zeichen vermeiden
def test_password_avoid_ambiguous(client):
    for _ in range(20):
        password = client.post(
            "/api/generate/password",
            json={"length": 64, "avoid_ambiguous": True}
        ).json()["password"]

        assert not set(password) & set("0O1lI")


# TEST: Passphrase aus der EFF-Wortliste
def test_passphrase(client):
    response = client.post(
        "/api/generate/passphrase",
        json={"words": 6, "separator": ".", "capitalize": True, "add_number": False}
    )

    assert response.status_code == 200
    data = response.json()
    words = data["password"].split(".")
    assert len(words) == 6
    assert all(word[0].isupper() for word in words)
    assert all(word.lower() in WORDLIST for word in words)
    assert data["entropy_bits"] == round(6 * math.log2(7776), 1)


# TEST: Passphrase mit Ziffer
def test_passphrase_with_number(client):
    data = client.post(
        "/api/generate/passphrase",
        json={"words": 4, "separator": "-", "capitalize": False, "add_number": True}
    ).json()

    assert sum(c.isdigit() for c in data["password"]) == 1
    assert data["entropy_bits"] > round(4 * math.log2(7776), 1)


# TEST: Ungültige Passphrase-Optionen
@pytest.mark.parametrize("payload", [{"words": 3}, {"words": 11}, {"separator": "x"}])
def test_passphrase_invalid(payload, client):
    response = client.post("/api/generate/passphrase", json=payload)
    assert response.status_code == 422


# TEST: Leak-Check leitet nur den Hash-Präfix weiter, Padding fliegt raus
def test_pwned_range(respx_mock, client):
    route = respx_mock.get("https://api.pwnedpasswords.com/range/5BAA6").mock(
        return_value=httpx.Response(
            200,
            text="1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n"
                 "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n"
                 "011053FD0102E94D6AE2F8B83D76FAF94F6:3\r\n"
        )
    )

    response = client.get("/api/analyze/password/range/5baa6")

    assert response.status_code == 200
    assert route.calls.last.request.headers["Add-Padding"] == "true"
    assert response.json() == {
        "prefix": "5BAA6",
        "suffixes": [
            ["1E4C9B93F3F0682250B6CF8331B7EE68FD8", 9545824],
            ["011053FD0102E94D6AE2F8B83D76FAF94F6", 3],
        ],
    }


# TEST: Mehr als 5 Zeichen werden abgelehnt (sonst wäre es keine k-Anonymität)
@pytest.mark.parametrize("prefix", ["5BAA61", "5BAA", "XXXXX"])
def test_pwned_range_invalid_prefix(prefix, client):
    response = client.get(f"/api/analyze/password/range/{prefix}")
    assert response.status_code == 422


# TEST: HIBP nicht erreichbar
def test_pwned_range_unavailable(respx_mock, client):
    respx_mock.get("https://api.pwnedpasswords.com/range/5BAA6").mock(
        side_effect=httpx.ConnectError("offline")
    )

    response = client.get("/api/analyze/password/range/5BAA6")
    assert response.status_code == 502
