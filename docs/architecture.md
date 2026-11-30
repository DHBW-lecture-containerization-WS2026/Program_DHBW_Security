# Architektur – Security Hub

Die Architektur ist nach dem [C4-Modell](https://c4model.com/) dokumentiert.

## Level 1: Systemkontext

Wer nutzt den Security Hub, und mit welchen externen Systemen spricht er?

![C4 Systemkontext](c4/context.svg)

- **Nutzer** prüfen Links, Dateien und Passwörter, erstellen Passwörter, prüfen E-Mail-Adressen und lesen das Lagebild.
- **Betreiber / Entwickler** überwachen die tägliche Datensammlung in Airflow.
- **Google Safe Browsing**, **XposedOrNot**, **Team Cymru** (per DNS), **CIRCL hashlookup** und **Pwned Passwords** (Have I Been Pwned) werden live bei jeder Prüfung abgefragt.
- **GetBible API** liefert nach einem gefundenen E-Mail-Leak auf Wunsch einen zufälligen Vers aus der Schlachter-Bibel 1951 („Ein Wort der Hoffnung“).
- **Have I Been Pwned**, **CISA KEV** und **NIST NVD** werden einmal täglich abgerufen. Die Daten der letzten 30 Tage werden gespeichert.

## Level 2: Container

Aus welchen lauffähigen Teilen besteht der Security Hub?

![C4 Container](c4/container.svg)

| Container | Technologie | Aufgabe |
|---|---|---|
| Web-Frontend | HTML, CSS, JavaScript | Oberfläche im Browser, wird vom Backend ausgeliefert |
| Backend-API | Python, FastAPI | Checker-Endpunkte (`/api/analyze/*`, `/api/generate/*`), Bibelvers (`/api/hope`), Datei-Check (`/api/analyze/file/*`) und Lagebild-Endpunkte (`/api/feeds/*`) |
| Airflow | Apache Airflow 3 | DAG `security_feeds`: täglicher Abruf aller Quellen, Speichern, Löschen nach 30 Tagen |
| Virenscanner | ClamAV 1.5 | Scannt hochgeladene Dateien (clamd, TCP-Port 3310, nur intern). Aktualisiert seine Signaturen selbst |
| Security-Datenbank | PostgreSQL 17 | Tabellen `sources`, `security_events`, `ingestion_runs` |
| Airflow-Metadaten | PostgreSQL 17 | Interne Daten von Airflow (eigene Datenbank auf demselben Server) |
| Prometheus | Prometheus | Scrapt alle 15 s die Metriken des Backends (`/metrics`) |
| Grafana | Grafana | Zeigt die Metriken im Dashboard, Datenquelle und Dashboard vorkonfiguriert |

### Datenfluss Lagebild

1. Airflow startet täglich den DAG `security_feeds`.
2. Für jede Quelle in `pipeline/sources/` läuft ein eigener Task: Daten abrufen, in ein einheitliches Format (`SecurityEvent`) umwandeln, per Upsert in `security_events` speichern.
3. Der Task `cleanup` löscht Einträge, die älter als 30 Tage sind.
4. Das Backend liest die Daten über `/api/feeds/summary`, das Frontend zeigt sie im Tab „Lagebild“ und als Kennzahlen in der „Übersicht“.
5. Die Suche im Lagebild nutzt `/api/feeds/events` (Parameter `q`, `source`, `severity`, `days`, `limit`, `offset`, Antwort mit `total` für das Nachladen).

### Datenfluss Passwort-Check (k-Anonymität)

1. Die Stärke-Analyse läuft komplett im Browser, ohne Netzwerkzugriff.
2. Für den Leak-Check berechnet der Browser den SHA-1-Hash und schickt nur die ersten 5 Zeichen an `/api/analyze/password/range/{prefix}`.
3. Das Backend fragt `api.pwnedpasswords.com/range/{prefix}` mit `Add-Padding: true` ab, filtert die Padding-Einträge heraus und gibt alle passenden Hash-Enden (meist 800 bis 2.000) zurück.
4. Der Browser vergleicht selbst. Weder das Backend noch Have I Been Pwned erfahren das Passwort oder seinen vollständigen Hash.

### Datenfluss Datei-Check

- **Schnell und privat:** Der Browser berechnet den SHA-256 der Datei (`crypto.subtle`, ohne https ein JavaScript-Fallback). Nur der Hash geht an `/api/analyze/file/hash`. Das Backend fragt parallel Team Cymru (DNS-TXT-Abfrage auf `<hash>.hash.cymru.com`) und CIRCL hashlookup (REST) ab.
- **Gründlich:** Die Datei geht per Upload an `/api/analyze/file/scan` (max. 25 MB, `FILE_SCAN_MAX_MB`). Das Backend streamt sie per `INSTREAM`-Befehl an clamd und macht gleichzeitig den Hash-Abgleich. Die Datei wird nur im Speicher gehalten, nicht gespeichert.
- Ergebnis: `malware_detected`, `no_threat_found` (nur mit ClamAV), `known_file` oder `unknown`. `known_file` heißt nur, dass CIRCL die Datei kennt. CIRCL ist eine Sammlung verbreiteter Dateien, keine Gutliste, deshalb wird das neutral angezeigt und nicht als „harmlos“. Fällt eine Quelle aus, liefern die anderen trotzdem ein Ergebnis. Leere Dateien werden gar nicht erst abgefragt und liefern `empty_file`.

### Rate Limiting

Alle Endpunkte, die externe Dienste oder ClamAV ansprechen, sind begrenzt ([backend/ratelimit.py](../backend/ratelimit.py)). Es gibt jeweils ein Limit pro Client-IP und ein globales, das die gemeinsamen API-Kontingente auch gegen viele IPs schützt. Bei Überschreitung antwortet das Backend mit `429` und `Retry-After`.

| Endpunkt | pro IP / Minute | gesamt / Minute |
|---|---|---|
| `/api/analyze/url` (Google) | 10 | 200 |
| `/api/analyze/email` (XposedOrNot) | 5 | 60 |
| `/api/analyze/file/hash` (Cymru, CIRCL) | 20 | 300 |
| `/api/analyze/file/scan` (ClamAV) | 5 | 60 |
| `/api/analyze/password/range/*` (Pwned Passwords) | 30 | 600 |
| `/api/hope` (GetBible) | 10 | 200 |

Die Zähler liegen im Speicher jeder Instanz. Bei mehreren Replicas gilt das Limit also pro Pod. `X-Forwarded-For` wird nicht ausgewertet, weil der Header fälschbar ist.

### Monitoring

Das Backend zählt jede HTTP-Anfrage (Route, Status, Dauer) und liefert sie unter `/metrics` im Prometheus-Format. Der Stand des Lagebilds (Einträge pro Quelle, Alter des letzten Abrufs) wird bei jedem Scrape direkt aus der Datenbank gelesen, es läuft also kein zusätzlicher Hintergrundprozess. Prometheus sammelt die Werte, Grafana stellt sie dar (`monitoring/`). Das Monitoring läuft nur im Compose-Stack, die Kubernetes-Manifeste enthalten es bewusst nicht.

## Diagramme bearbeiten

Die Quellen liegen als [C4-PlantUML](https://github.com/plantuml-stdlib/C4-PlantUML) in `docs/c4/*.puml`.
Nach einer Änderung neu rendern (lokal per Docker, ohne externen Dienst):

```bash
docker run --rm -v "$PWD/docs/c4:/data" plantuml/plantuml -tsvg -charset UTF-8 /data/context.puml /data/container.puml
docker run --rm -v "$PWD/docs/c4:/data" plantuml/plantuml -tpng -charset UTF-8 /data/context.puml /data/container.puml
```
