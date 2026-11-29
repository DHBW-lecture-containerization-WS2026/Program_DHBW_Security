"""Einfaches Rate Limiting für die Checker-Endpunkte.

Sliding Window im Speicher: pro Endpunkt ein Limit je Client-IP und ein
globales Limit über alle Clients. Das globale Limit schützt die gemeinsamen
Kontingente der externen APIs (Google Safe Browsing, XposedOrNot, ...),
auch wenn die Anfragen von vielen verschiedenen IPs kommen.

Grenzen dieses Ansatzes:
- Der Zähler liegt im Speicher des Prozesses. Mit mehreren Replicas
  (k8s/backend.yaml) zählt jede Instanz für sich, das effektive Limit
  ist also Limit x Anzahl Replicas.
- Die Client-IP stammt aus der TCP-Verbindung. X-Forwarded-For wird
  bewusst nicht ausgewertet, weil der Header beliebig gefälscht werden kann.
"""

import math
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request


class SlidingWindow:
    """Zählt Zeitstempel pro Schlüssel innerhalb eines Zeitfensters."""

    def __init__(self, limit: int, window_seconds: float):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, now: float) -> float | None:
        """Zählt einen Aufruf. Gibt None zurück, wenn er erlaubt ist,
        sonst die Sekunden bis zum nächsten freien Platz."""
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= now - self.window:
                hits.popleft()

            if len(hits) >= self.limit:
                return hits[0] + self.window - now

            hits.append(now)
            return None

    def cleanup(self, now: float) -> None:
        """Entfernt Schlüssel ohne Aufrufe im aktuellen Fenster."""
        with self._lock:
            for key in [k for k, v in self._hits.items()
                        if not v or v[-1] <= now - self.window]:
                del self._hits[key]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class RateLimit:
    """FastAPI-Dependency: `dependencies=[Depends(RateLimit(...))]`."""

    instances: list["RateLimit"] = []

    def __init__(self, name: str, per_client: int, total: int,
                 window_seconds: float = 60):
        self.name = name
        self.per_client = SlidingWindow(per_client, window_seconds)
        self.total = SlidingWindow(total, window_seconds)
        self._calls = 0
        RateLimit.instances.append(self)

    async def __call__(self, request: Request) -> None:
        now = time.monotonic()
        client_ip = request.client.host if request.client else "unknown"

        # Gelegentlich aufräumen, damit der Speicher nicht mit IPs vollläuft
        self._calls += 1
        if self._calls % 500 == 0:
            self.per_client.cleanup(now)

        retry_after = self.per_client.hit(client_ip, now)
        if retry_after is not None:
            raise _too_many(
                retry_after,
                "Zu viele Anfragen. Bitte warte kurz und versuche es erneut.",
            )

        retry_after = self.total.hit("all", now)
        if retry_after is not None:
            raise _too_many(
                retry_after,
                "Der Dienst ist gerade stark ausgelastet. "
                "Bitte versuche es in einer Minute erneut.",
            )

    @classmethod
    def reset_all(cls) -> None:
        for limit in cls.instances:
            limit.per_client.reset()
            limit.total.reset()


def _too_many(retry_after: float, detail: str) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail=detail,
        headers={"Retry-After": str(max(1, math.ceil(retry_after)))},
    )


# Limits pro Minute. Großzügig genug für normale Nutzung im Browser,
# eng genug, dass niemand die Endpunkte als Proxy missbrauchen kann.
url_limit = RateLimit("url", per_client=10, total=200)          # Google Safe Browsing
email_limit = RateLimit("email", per_client=5, total=60)        # XposedOrNot
file_hash_limit = RateLimit("file_hash", per_client=20, total=300)  # Cymru, CIRCL
file_scan_limit = RateLimit("file_scan", per_client=5, total=60)    # ClamAV, Uploads bis 25 MB
password_range_limit = RateLimit("password_range", per_client=30, total=600)  # Pwned Passwords
hope_limit = RateLimit("hope", per_client=10, total=200)        # GetBible
