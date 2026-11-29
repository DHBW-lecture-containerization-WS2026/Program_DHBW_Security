import socketserver
import struct
import threading

import httpx
import pytest

import backend.files as files

# SHA-256 der EICAR-Testdatei (harmlose Testdatei, die jeder Virenscanner meldet)
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

CLEAN_SHA256 = "301c9ec7a9aadee4d745e8fd4fa659dafbbcc6b75b9ff491d14cbbdd840814e9"


def circl_url(sha256):
    return files.CIRCL_URL.format(sha256=sha256)


def fake_cymru(monkeypatch, txt=None, fail=False):
    """Team-Cymru-DNS ersetzen: txt=None heißt 'nicht gelistet'."""
    async def resolve(name):
        if fail:
            raise files.SourceUnavailable("kein DNS")
        return txt

    monkeypatch.setattr(files, "_resolve_txt", resolve)


# ----------------------------------
# Fake-clamd: spricht das echte INSTREAM-Protokoll
# ----------------------------------

class FakeClamd(socketserver.BaseRequestHandler):
    def handle(self):
        command = b""
        while not command.endswith(b"\0"):
            command += self.request.recv(1)

        if command == b"zVERSION\0":
            self.request.sendall(b"ClamAV 1.5.4/27834/Thu Nov 27 09:23:01 2026\0")
            return

        data = b""
        while True:
            length = struct.unpack("!I", self._recv_exact(4))[0]
            if length == 0:
                break
            data += self._recv_exact(length)

        if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
            self.request.sendall(b"stream: Eicar-Test-Signature FOUND\0")
        else:
            self.request.sendall(b"stream: OK\0")

    def _recv_exact(self, size):
        buffer = b""
        while len(buffer) < size:
            buffer += self.request.recv(size - len(buffer))
        return buffer


@pytest.fixture
def clamd(monkeypatch):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeClamd)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMAV_PORT", str(server.server_address[1]))
    yield
    server.shutdown()
    server.server_close()


@pytest.fixture
def no_clamd(monkeypatch):
    # Port 9 (discard) ist lokal praktisch nie offen
    monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMAV_PORT", "9")


# ----------------------------------
# Hash-Abgleich
# ----------------------------------

def test_hash_invalid(client):
    response = client.post("/api/analyze/file/hash", json={"sha256": "abc"})
    assert response.status_code == 422


def test_hash_malware(monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, txt="1795895067 87")
    respx_mock.get(circl_url(EICAR_SHA256)).mock(return_value=httpx.Response(404))

    # Großbuchstaben und Leerzeichen werden akzeptiert
    response = client.post(
        "/api/analyze/file/hash", json={"sha256": f" {EICAR_SHA256.upper()} "}
    )

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "malware_detected"
    assert data["sha256"] == EICAR_SHA256
    assert data["sources"]["cymru"]["detection_rate"] == 87
    assert data["sources"]["cymru"]["last_seen"].startswith("2026-")


def test_hash_known_file(monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, txt=None)
    respx_mock.get(circl_url(CLEAN_SHA256)).mock(
        return_value=httpx.Response(
            200,
            json={"FileName": "/usr/bin/openssl", "FileSize": "723944", "source": "snap"},
        )
    )

    response = client.post("/api/analyze/file/hash", json={"sha256": CLEAN_SHA256})

    data = response.json()
    assert data["status"] == "known_file"
    assert data["sources"]["circl"]["file_name"] == "/usr/bin/openssl"


def test_hash_circl_known_malicious(monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, txt=None)
    respx_mock.get(circl_url(CLEAN_SHA256)).mock(
        return_value=httpx.Response(
            200, json={"FileName": "evil.exe", "KnownMalicious": "malshare"}
        )
    )

    response = client.post("/api/analyze/file/hash", json={"sha256": CLEAN_SHA256})

    assert response.json()["status"] == "malware_detected"


def test_hash_unknown(monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, txt=None)
    respx_mock.get(circl_url(CLEAN_SHA256)).mock(return_value=httpx.Response(404))

    response = client.post("/api/analyze/file/hash", json={"sha256": CLEAN_SHA256})

    assert response.json()["status"] == "unknown"


def test_hash_empty_file(client):
    # Team Cymru listet den Hash der leeren Datei als Malware, deshalb wird
    # er gar nicht erst abgefragt (hier bewusst ohne Mocks)
    response = client.post(
        "/api/analyze/file/hash", json={"sha256": files.EMPTY_SHA256}
    )

    assert response.json()["status"] == "empty_file"


def test_hash_one_source_down(monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, fail=True)
    respx_mock.get(circl_url(CLEAN_SHA256)).mock(return_value=httpx.Response(404))

    response = client.post("/api/analyze/file/hash", json={"sha256": CLEAN_SHA256})

    assert response.status_code == 200
    assert response.json()["sources"]["cymru"]["available"] is False


def test_hash_all_sources_down(monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, fail=True)
    respx_mock.get(circl_url(CLEAN_SHA256)).mock(
        side_effect=httpx.ConnectError("offline")
    )

    response = client.post("/api/analyze/file/hash", json={"sha256": CLEAN_SHA256})

    assert response.status_code == 502


# ----------------------------------
# Upload und ClamAV-Scan
# ----------------------------------

def test_scan_eicar(clamd, monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, txt=None)
    respx_mock.get(circl_url(EICAR_SHA256)).mock(return_value=httpx.Response(404))

    response = client.post(
        "/api/analyze/file/scan", files={"file": ("eicar.com", EICAR)}
    )

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "malware_detected"
    assert data["sha256"] == EICAR_SHA256
    assert data["file_name"] == "eicar.com"
    assert data["sources"]["clamav"]["signature"] == "Eicar-Test-Signature"


def test_scan_clean_file(clamd, monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, txt=None)
    respx_mock.get(url__startswith="https://hashlookup.circl.lu/").mock(
        return_value=httpx.Response(404)
    )

    # Größer als ein clamd-Block, damit das Aufteilen mitgetestet wird
    content = b"harmlos " * 20_000

    response = client.post(
        "/api/analyze/file/scan", files={"file": ("notes.txt", content)}
    )

    data = response.json()
    assert data["status"] == "no_threat_found"
    assert data["file_size"] == len(content)
    assert data["sources"]["clamav"] == {"available": True, "infected": False}


def test_scan_clean_known_file(clamd, monkeypatch, respx_mock, client):
    # ClamAV sauber und CIRCL kennt die Datei: der Scan ist das stärkere Ergebnis
    fake_cymru(monkeypatch, txt=None)
    respx_mock.get(url__startswith="https://hashlookup.circl.lu/").mock(
        return_value=httpx.Response(200, json={"FileName": "/usr/bin/openssl"})
    )

    response = client.post(
        "/api/analyze/file/scan", files={"file": ("openssl", b"binary")}
    )

    data = response.json()
    assert data["status"] == "no_threat_found"
    assert data["sources"]["circl"]["known"] is True


def test_scan_empty_file(client):
    # Kein clamd nötig: bei 0 Byte kehrt der Endpunkt vorher zurück
    response = client.post(
        "/api/analyze/file/scan", files={"file": ("leer.txt", b"")}
    )

    data = response.json()
    assert data["status"] == "empty_file"
    assert data["file_size"] == 0


def test_scan_too_large(monkeypatch, client):
    monkeypatch.setenv("FILE_SCAN_MAX_MB", "1")

    response = client.post(
        "/api/analyze/file/scan",
        files={"file": ("big.bin", b"0" * (1024 * 1024 + 1))},
    )

    assert response.status_code == 413


def test_scan_without_clamav(no_clamd, monkeypatch, respx_mock, client):
    fake_cymru(monkeypatch, txt=None)
    respx_mock.get(url__startswith="https://hashlookup.circl.lu/").mock(
        return_value=httpx.Response(404)
    )

    response = client.post(
        "/api/analyze/file/scan", files={"file": ("notes.txt", b"hallo")}
    )

    data = response.json()
    assert data["status"] == "unknown"
    assert data["sources"]["clamav"]["available"] is False


# ----------------------------------
# Status
# ----------------------------------

def test_status_clamav_ready(clamd, client):
    data = client.get("/api/analyze/file/status").json()

    assert data["clamav"]["available"] is True
    assert data["clamav"]["engine"] == "ClamAV 1.5.4"
    assert data["clamav"]["signatures"] == "27834"


def test_status_clamav_down(no_clamd, client):
    data = client.get("/api/analyze/file/status").json()

    assert data["clamav"] == {"available": False}
    assert data["max_upload_mb"] == 25
