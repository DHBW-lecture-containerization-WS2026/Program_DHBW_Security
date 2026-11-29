"""Passwort-Werkzeuge: Generator, Passphrasen und Leak-Check per k-Anonymität.

Der Leak-Check ist so gebaut, dass weder unser Server noch Have I Been Pwned
das Passwort oder seinen vollständigen Hash sehen:
der Browser berechnet SHA-1, schickt nur die ersten 5 Zeichen und vergleicht
die zurückgelieferten Hash-Enden selbst.
"""

import math
import secrets
import string
from pathlib import Path
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Path as PathParam
from pydantic import BaseModel, Field, model_validator

from backend.ratelimit import password_range_limit

router = APIRouter(tags=["passwords"])

SYMBOLS = "!@#$%&*?-_"
# Zeichen, die man beim Abtippen leicht verwechselt
AMBIGUOUS = set("0O1lI")

# EFF Large Wordlist (7776 Wörter, CC BY 3.0 US, https://www.eff.org/dice)
WORDLIST = (
    Path(__file__).with_name("wordlist_eff_large.txt").read_text().split()
)

PWNED_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"

_random = secrets.SystemRandom()


def entropy_bits(choices: int, picks: int) -> float:
    return round(picks * math.log2(choices), 1)


# ----------------------------------
# Zufälliges Passwort
# ----------------------------------

class PasswordGenerateRequest(BaseModel):
    length: int = Field(default=20, ge=12, le=64)
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = False

    @model_validator(mode="after")
    def at_least_one_group(self):
        if not (self.lowercase or self.uppercase or self.digits or self.symbols):
            raise ValueError("Mindestens eine Zeichengruppe auswählen.")
        return self


@router.post("/api/generate/password")
def generate_password(request: PasswordGenerateRequest):
    groups = [
        group
        for group, enabled in (
            (string.ascii_lowercase, request.lowercase),
            (string.ascii_uppercase, request.uppercase),
            (string.digits, request.digits),
            (SYMBOLS, request.symbols),
        )
        if enabled
    ]

    if request.avoid_ambiguous:
        groups = ["".join(c for c in group if c not in AMBIGUOUS) for group in groups]

    alphabet = "".join(groups)

    # Aus jeder gewählten Gruppe mindestens ein Zeichen
    characters = [secrets.choice(group) for group in groups]
    for _ in range(request.length - len(characters)):
        characters.append(secrets.choice(alphabet))

    _random.shuffle(characters)

    return {
        "password": "".join(characters),
        "length": request.length,
        "alphabet_size": len(alphabet),
        "entropy_bits": entropy_bits(len(alphabet), request.length),
    }


# ----------------------------------
# Passphrase
# ----------------------------------

class PassphraseRequest(BaseModel):
    words: int = Field(default=5, ge=4, le=10)
    separator: Literal["-", ".", "_", " ", "+"] = "-"
    capitalize: bool = True
    add_number: bool = True


@router.post("/api/generate/passphrase")
def generate_passphrase(request: PassphraseRequest):
    words = [secrets.choice(WORDLIST) for _ in range(request.words)]

    if request.capitalize:
        words = [word.capitalize() for word in words]

    bits = entropy_bits(len(WORDLIST), request.words)

    if request.add_number:
        # Ziffer an ein zufälliges Wort hängen
        index = secrets.randbelow(len(words))
        words[index] += str(secrets.randbelow(10))
        bits = round(bits + math.log2(10 * request.words), 1)

    return {
        "password": request.separator.join(words),
        "words": request.words,
        "wordlist_size": len(WORDLIST),
        "entropy_bits": bits,
    }


# ----------------------------------
# Leak-Check (Have I Been Pwned, k-Anonymität)
# ----------------------------------

@router.get(
    "/api/analyze/password/range/{prefix}",
    dependencies=[Depends(password_range_limit)],
)
async def pwned_range(
    prefix: str = PathParam(pattern="^[0-9A-Fa-f]{5}$"),
):
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(
                PWNED_RANGE_URL.format(prefix=prefix.upper()),
                # Padding: Die Antwortgröße verrät nichts über den Präfix
                headers={"Add-Padding": "true", "User-Agent": "security-hub"},
            )
        response.raise_for_status()
    except httpx.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="Have I Been Pwned ist gerade nicht erreichbar.",
        )

    suffixes = []
    for line in response.text.splitlines():
        suffix, _, count = line.strip().partition(":")
        # Padding-Einträge haben den Zähler 0
        if count.isdigit() and int(count) > 0:
            suffixes.append([suffix.upper(), int(count)])

    return {"prefix": prefix.upper(), "suffixes": suffixes}
