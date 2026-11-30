"""Prometheus-Metriken für das Backend.

`/metrics` liefert im Prometheus-Format:
- `security_hub_http_requests_total` / `_duration_seconds`: Anfragen pro Route
  und Status (ein abgelehnter Request vom Rate-Limit taucht hier als 429 auf)
- `security_hub_feed_events` / `_last_ingestion_age_seconds`: Stand des
  Lagebilds, bei jedem Scrape frisch aus der Datenbank gelesen

Im Vorlesungsstil über `prometheus_client`, als Sub-App unter `/metrics` gemountet.
Die Config für Prometheus und Grafana liegt in `monitoring/`.
"""

import time

from prometheus_client import Counter, Histogram, make_asgi_app
from prometheus_client.core import REGISTRY, GaugeMetricFamily

REQUESTS = Counter(
    "security_hub_http_requests_total",
    "HTTP-Anfragen ans Backend",
    ["method", "path", "status"],
)
REQUEST_DURATION = Histogram(
    "security_hub_http_request_duration_seconds",
    "Dauer der HTTP-Anfragen in Sekunden",
    ["method", "path"],
)

metrics_app = make_asgi_app()


async def metrics_middleware(request, call_next):
    # /metrics selbst nicht mitzählen
    if request.url.path == "/metrics":
        return await call_next(request)

    start = time.perf_counter()
    status = 500  # bleibt so, wenn der Handler mit einer Exception abbricht
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        # Die Route-Vorlage statt des rohen Pfads, sonst würde z.B. jeder
        # Passwort-Präfix eine eigene Zeitreihe erzeugen.
        route = request.scope.get("route")
        path = route.path if route is not None else "unmatched"

        REQUESTS.labels(request.method, path, str(status)).inc()
        REQUEST_DURATION.labels(request.method, path).observe(
            time.perf_counter() - start
        )


class FeedCollector:
    """Liest bei jedem Scrape den Stand des Lagebilds aus der Datenbank.

    Eigener Collector statt fester Gauges, damit die Werte immer aktuell sind
    und nichts im Hintergrund mitlaufen muss. Ist die DB weg, liefert er nichts,
    der Rest von /metrics funktioniert trotzdem.
    """

    def collect(self):
        from backend.feeds import database  # lokal gegen Import-Zyklen

        events = GaugeMetricFamily(
            "security_hub_feed_events",
            "Gespeicherte Einträge pro Quelle",
            labels=["source"],
        )
        age = GaugeMetricFamily(
            "security_hub_last_ingestion_age_seconds",
            "Sekunden seit dem letzten erfolgreichen Abruf pro Quelle",
            labels=["source"],
        )

        try:
            with database() as conn:
                for row in conn.execute(
                    "SELECT source, count(*) AS n "
                    "FROM security_events GROUP BY source"
                ).fetchall():
                    events.add_metric([row["source"]], row["n"])

                for row in conn.execute(
                    "SELECT source, "
                    "extract(epoch FROM now() - max(started_at)) AS age "
                    "FROM ingestion_runs WHERE status = 'success' "
                    "GROUP BY source"
                ).fetchall():
                    if row["age"] is not None:
                        age.add_metric([row["source"]], float(row["age"]))
        except Exception:
            # DB nicht erreichbar oder Tabellen fehlen noch
            return

        yield events
        yield age


def setup_metrics(app) -> None:
    app.mount("/metrics", metrics_app)
    app.middleware("http")(metrics_middleware)
    REGISTRY.register(FeedCollector())
