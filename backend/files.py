"""Datei-Checker: Hash-Abgleich mit Team Cymru und CIRCL, Scan mit ClamAV.

Zwei Wege:
- /api/analyze/file/hash: Der Browser berechnet den SHA-256 selbst, nur der
  Hash kommt hier an. Die Datei verlässt den Rechner nicht.
- /api/analyze/file/scan: Die Datei wird hochgeladen und vom ClamAV-Container
  gescannt. Zusätzlich läuft derselbe Hash-Abgleich.

Alle Dienste funktionieren ohne API-Key.
"""

import asyncio
import hashlib
import os
import re
import struct
from datetime import datetime, timezone

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, field_validator

from backend.ratelimit import file_hash_limit, file_scan_limit

router = APIRouter(prefix="/api/analyze/file", tags=["files"])

CIRCL_URL = "https://hashlookup.circl.lu/lookup/sha256/{sha256}"
CYMRU_ZONE = "hash.cymru.com"

SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

# Hash der leeren Datei. Team Cymru führt ihn als Malware, eine Datei ohne
# Inhalt kann aber nichts anrichten. Deshalb wird sie gar nicht erst abgefragt.
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

# clamd erwartet die Datei in Blöcken mit vorangestellter Länge (4 Byte)
CLAMAV_CHUNK_SIZE = 64 * 1024
UPLOAD_READ_SIZE = 1024 * 1024


class SourceUnavailable(Exception):
    """Ein externer Dienst war nicht erreichbar oder hat Unsinn geantwortet."""


def clamav_address() -> tuple[str, int]:
    return (
        os.getenv("CLAMAV_HOST", "clamav"),
        int(os.getenv("CLAMAV_PORT", "3310")),
    )


def max_upload_bytes() -> int:
    return int(os.getenv("FILE_SCAN_MAX_MB", "25")) * 1024 * 1024


# ----------------------------------
# Team Cymru Malware Hash Registry (DNS)
# ----------------------------------

async def _resolve_txt(name: str) -> str | None:
    """TXT-Eintrag abfragen. None, wenn es den Namen nicht gibt."""
    resolver = dns.asyncresolver.Resolver()
    try:
        answer = await resolver.resolve(name, "TXT", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except dns.exception.DNSException as error:
        raise SourceUnavailable(str(error)) from error

    return b"".join(answer[0].strings).decode("ascii", errors="replace")


async def lookup_cymru(sha256: str) -> dict:
    # DNS-Labels dürfen höchstens 63 Zeichen haben, deshalb zwei Hälften
    name = f"{sha256[:32]}.{sha256[32:]}.{CYMRU_ZONE}"

    try:
        txt = await _resolve_txt(name)
    except SourceUnavailable:
        return {"available": False, "listed": False}

    # Kein Eintrag: Hash ist dort nicht als Malware bekannt
    if txt is None:
        return {"available": True, "listed": False}

    # Format: "<Unix-Zeit der letzten Prüfung> <Erkennungsrate in %>"
    try:
        timestamp, rate = txt.split()
        last_seen = datetime.fromtimestamp(int(timestamp), tz=timezone.utc)
        detection_rate = int(rate)
    except ValueError:
        return {"available": False, "listed": False}

    return {
        "available": True,
        "listed": True,
        "detection_rate": detection_rate,
        "last_seen": last_seen.isoformat(),
    }


# ----------------------------------
# CIRCL hashlookup (Sammlung bekannter Dateien, keine geprüfte Gutliste)
# ----------------------------------

async def lookup_circl(sha256: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(
                CIRCL_URL.format(sha256=sha256),
                headers={"Accept": "application/json"},
            )

        if response.status_code == 404:
            return {"available": True, "known": False}

        response.raise_for_status()
        data = response.json()

    except (httpx.HTTPError, ValueError):
        return {"available": False, "known": False}

    if not isinstance(data, dict):
        return {"available": False, "known": False}

    # Einige Quellen in CIRCL markieren Dateien ausdrücklich als bösartig
    known_malicious = data.get("KnownMalicious")

    return {
        "available": True,
        "known": True,
        "file_name": data.get("FileName"),
        "file_size": data.get("FileSize"),
        "source": data.get("source"),
        "known_malicious": known_malicious or None,
    }


# ----------------------------------
# ClamAV (clamd über TCP)
# ----------------------------------

async def _clamd_command(command: bytes, payload: bytes | None = None) -> str:
    host, port = clamav_address()

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=5
        )
    except (OSError, asyncio.TimeoutError) as error:
        raise SourceUnavailable(f"ClamAV nicht erreichbar: {error}") from error

    try:
        # "z" vorne: Befehl und Antwort enden mit einem Null-Byte
        writer.write(b"z" + command + b"\0")

        if payload is not None:
            for start in range(0, len(payload), CLAMAV_CHUNK_SIZE):
                chunk = payload[start:start + CLAMAV_CHUNK_SIZE]
                writer.write(struct.pack("!I", len(chunk)) + chunk)
                await writer.drain()
            writer.write(struct.pack("!I", 0))

        await writer.drain()
        reply = await asyncio.wait_for(reader.readuntil(b"\0"), timeout=60)

    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as error:
        raise SourceUnavailable(f"ClamAV-Fehler: {error}") from error

    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    return reply.rstrip(b"\0").decode("utf-8", errors="replace").strip()


async def scan_clamav(data: bytes) -> dict:
    try:
        reply = await _clamd_command(b"INSTREAM", data)
    except SourceUnavailable:
        return {"available": False, "infected": False}

    # Antworten: "stream: OK", "stream: <Signatur> FOUND", "... ERROR"
    if reply.endswith("FOUND"):
        signature = reply.removeprefix("stream:").removesuffix("FOUND").strip()
        return {"available": True, "infected": True, "signature": signature}

    if reply.endswith("OK"):
        return {"available": True, "infected": False}

    return {"available": False, "infected": False, "error": reply}


async def clamav_version() -> dict:
    """Engine- und Signaturstand, z. B. 'ClamAV 1.5.4/27834/Thu Nov 27 ...'."""
    reply = await _clamd_command(b"VERSION")
    engine, _, rest = reply.partition("/")
    signatures, _, updated = rest.partition("/")
    return {
        "engine": engine.strip(),
        "signatures": signatures.strip() or None,
        "updated": updated.strip() or None,
    }


# ----------------------------------
# Gesamturteil
# ----------------------------------

def overall_status(cymru: dict, circl: dict, clamav: dict | None) -> str:
    if (
        cymru.get("listed")
        or circl.get("known_malicious")
        or (clamav and clamav.get("infected"))
    ):
        return "malware_detected"

    # Ein sauberer Scan sagt mehr aus als "Datei ist bekannt"
    if clamav and clamav.get("available"):
        return "no_threat_found"

    # CIRCL kennt die Datei. Das heißt nur, dass sie irgendwo verbreitet ist
    # (Betriebssysteme, Paketquellen, ...), nicht dass sie harmlos ist.
    # Dort stehen z. B. auch Admin- und Hacking-Tools.
    if circl.get("known"):
        return "known_file"

    return "unknown"


async def hash_lookups(sha256: str) -> tuple[dict, dict]:
    cymru, circl = await asyncio.gather(
        lookup_cymru(sha256), lookup_circl(sha256)
    )
    return cymru, circl


# ----------------------------------
# Endpunkte
# ----------------------------------

class HashRequest(BaseModel):
    sha256: str

    @field_validator("sha256")
    @classmethod
    def check_sha256(cls, value: str) -> str:
        value = value.strip().lower()
        if not SHA256_PATTERN.match(value):
            raise ValueError("Kein gültiger SHA-256-Hash (64 Hex-Zeichen).")
        return value


@router.post("/hash", dependencies=[Depends(file_hash_limit)])
async def analyze_file_hash(request: HashRequest):
    if request.sha256 == EMPTY_SHA256:
        return {"sha256": request.sha256, "status": "empty_file", "sources": {}}

    cymru, circl = await hash_lookups(request.sha256)

    if not cymru["available"] and not circl["available"]:
        raise HTTPException(
            status_code=502,
            detail="Weder Team Cymru noch CIRCL sind gerade erreichbar.",
        )

    return {
        "sha256": request.sha256,
        "status": overall_status(cymru, circl, None),
        "sources": {"cymru": cymru, "circl": circl},
    }


@router.post("/scan", dependencies=[Depends(file_scan_limit)])
async def scan_file(file: UploadFile = File(...)):
    limit = max_upload_bytes()

    # Stückweise lesen, damit eine zu große Datei nicht komplett im RAM landet
    parts = []
    size = 0
    while chunk := await file.read(UPLOAD_READ_SIZE):
        size += len(chunk)
        if size > limit:
            raise HTTPException(
                status_code=413,
                detail=f"Die Datei ist größer als {limit // (1024 * 1024)} MB.",
            )
        parts.append(chunk)

    if size == 0:
        return {
            "sha256": EMPTY_SHA256,
            "file_name": file.filename,
            "file_size": 0,
            "status": "empty_file",
            "sources": {},
        }

    data = b"".join(parts)
    sha256 = hashlib.sha256(data).hexdigest()

    clamav, (cymru, circl) = await asyncio.gather(
        scan_clamav(data), hash_lookups(sha256)
    )

    return {
        "sha256": sha256,
        "file_name": file.filename,
        "file_size": size,
        "status": overall_status(cymru, circl, clamav),
        "sources": {"clamav": clamav, "cymru": cymru, "circl": circl},
    }


@router.get("/status")
async def scanner_status():
    """Ist ClamAV bereit? Der Container braucht beim ersten Start ein paar Minuten."""
    try:
        clamav = {"available": True, **await clamav_version()}
    except SourceUnavailable:
        clamav = {"available": False}

    return {
        "clamav": clamav,
        "max_upload_mb": max_upload_bytes() // (1024 * 1024),
    }
