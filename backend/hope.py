import random

import httpx
from fastapi import APIRouter, Depends, HTTPException

from backend.ratelimit import hope_limit

router = APIRouter()

BIBLE_API_URL = "https://api.getbible.net/v2/schlachter"

# Buchnummer, Kapitel, erster Vers, letzter Vers, Referenz
PASSAGES = [
    (6, 1, 9, 9, "Josua 1,9"),
    (19, 34, 19, 19, "Psalm 34,19"),
    (23, 41, 10, 10, "Jesaja 41,10"),
    (50, 4, 6, 6, "Philipper 4,6"),
    (43, 14, 27, 27, "Johannes 14,27"),
    (45, 15, 13, 13, "Römer 15,13"),
    (55, 1, 7, 7, "2. Timotheus 1,7"),
    (25, 3, 22, 23, "Klagelieder 3,22–23"),
    (19, 121, 7, 8, "Psalm 121,7–8"),
]


@router.get("/api/hope", dependencies=[Depends(hope_limit)])
async def get_hope():

    book, chapter, start, end, reference = random.choice(PASSAGES)

    url = f"{BIBLE_API_URL}/{book}/{chapter}.json"

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(url)
            response.raise_for_status()
            data = response.json()

        verses = [
            item["text"].strip()
            for item in data["verses"]
            if start <= int(item["verse"]) <= end
        ]

        if len(verses) != end - start + 1:
            raise ValueError("Bibelverse fehlen")

        return {
            "verse": " ".join(verses),
            "reference": reference,
            "translation": "Schlachter 1951"
        }

    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        raise HTTPException(
            status_code=503,
            detail="Bibelvers derzeit nicht verfügbar."
        )