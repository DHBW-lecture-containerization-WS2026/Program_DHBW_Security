# Security Hub

## Project Description

Security Hub ist eine Webanwendung, mit der Benutzer verschiedene Sicherheitsprüfungen an einem zentralen Ort durchführen können.

Die Daten für das Lagebild holt ein Airflow-DAG einmal täglich und speichert sie in PostgreSQL. Die Weboberfläche zeigt sie als Balkendiagramm pro Quelle.

![Lagebild](docs/lagebild.png)

## Features

- **Email Leak Checker:** Überprüft, ob eine E-Mail-Adresse in bekannten Datenlecks vorkommt.
- **Ein Wort der Hoffnung:** Bei einem erkannten E-Mail-Datenleck kann der Benutzer optional eine von neun ausgewählten Bibelstellen aus der Schlachter-Bibel 1951 abrufen. Die Auswahl erfolgt zufällig über die GetBible API.
- **Passwörter:** Generator für zufällige Passwörter (Zeichengruppen wählbar) und Passphrasen aus der EFF-Wortliste. Prüfung bestehender Passwörter: Stärke-Analyse im Browser (Muster, Jahreszahlen, häufige Passwörter, geschätzte Knackzeit) und Leak-Check per k-Anonymität, bei dem nur die ersten 5 Zeichen des SHA-1-Hashes den Browser verlassen.
- **URL Safety Checker:** Überprüft URLs auf bekannte Phishing- und Malware-Bedrohungen.
- **File Checker:** Prüft Dateien auf Schadsoftware. Schnell und privat per SHA-256-Abgleich (der Hash wird im Browser berechnet, die Datei bleibt lokal) oder gründlich per Upload und Scan mit ClamAV. Ganz ohne API-Key.
- **Lagebild:** Dashboard mit neuen Datenlecks und Sicherheitslücken der letzten 30 Tage, täglich per Airflow gesammelt. Mit Verteilung nach Schweregrad und Volltextsuche über alle Einträge (Filter nach Quelle, Schweregrad, Zeitraum).
- **Übersicht:** Startseite mit Kennzahlen aus dem Lagebild, der zuletzt aktiv ausgenutzten Lücke und einem Verlauf der eigenen Prüfungen (nur lokal im Browser).

## Verwendete APIs

- **XposedOrNot:** Überprüfung von E-Mail-Datenlecks
- **Have I Been Pwned:** Liste aller Datenlecks (Lagebild), Pwned Passwords per k-Anonymität (Passwort-Check)
- **EFF Diceware-Wortliste:** 7.776 Wörter für Passphrasen, liegt im Repo (CC BY 3.0 US)
- **Google Safe Browsing:** Erkennung gefährlicher URLs
- **CISA KEV:** Aktiv ausgenutzte Sicherheitslücken (Lagebild)
- **NIST NVD:** Neu veröffentlichte CVEs (Lagebild)
- **Team Cymru Malware Hash Registry:** Bekannte Schadsoftware per Hash, Abfrage über DNS (Datei-Check)
- **CIRCL hashlookup:** Bekannte, meist harmlose Dateien per Hash (Datei-Check)
- **ClamAV:** Open-Source-Virenscanner, läuft als eigener Container (Datei-Check)
- **GetBible API V2:** Zufälliger Abruf ausgewählter Bibelstellen aus der Schlachter-Bibel 1951 (Ein Wort der Hoffnung). Kein API-Key erforderlich.

## Teammitglieder
- Michael Kurz
- Bartolmay Can
- Schayan Goudarzi
- Maksym Mykhailych
- Tim Bornemann

## Status

### Branch to grade

**main**

### Status

*Bereit zur Bewertung*

## C4 Diagramme

Erklärung zu beiden Diagrammen in [docs/architecture.md](docs/architecture.md).

### Context Diagramm

![C4 Context](docs/c4/context.svg)

### Container Diagramm

![C4 Container](docs/c4/container.svg)

## Aufbau

| Ordner | Inhalt |
|---|---|
| `backend/` | FastAPI-App (Checker, `/api/analyze/file/*` für den Datei-Check, `/api/feeds/*` für das Lagebild, `/api/hope` für Bibelverse) |
| `frontend/` | Weboberfläche (eine HTML-Datei) |
| `pipeline/` | ETL-Code: Quellen abrufen, normalisieren, speichern. Unabhängig von Airflow |
| `airflow/` | Dockerfile und DAG `security_feeds` |
| `db/init/` | SQL, das beim ersten Start der Datenbank läuft |
| `monitoring/` | Prometheus-Config und Grafana-Dashboard |
| `k8s/` | Kubernetes-Manifeste (PostgreSQL, Backend, Airflow, ClamAV) |
| `tests/` | pytest-Tests |
| `docs/` | C4-Diagramme und Architektur-Beschreibung |
| `.devcontainer/` | Devcontainer für VS Code |
| `.github/workflows/` | CI: Tests und Image-Build |

## Lokal starten

```bash
cp .env.example .env      # optional, z. B. für den Google-API-Key
docker compose up --build
```

- Web-App: http://localhost:8000/app
- Airflow: http://localhost:8080 (DAG `security_feeds` läuft beim Start einmal automatisch)
- Grafana: http://localhost:3000 (Dashboard "Security Hub", ohne Login)
- Prometheus: http://localhost:9090

Der erste Abruf dauert ein paar Minuten, weil NVD ohne API-Key nur langsam abgefragt werden darf.

Ohne Google-API-Key prüft der Tab "Link prüfen" nur mit den eigenen Regeln, der Abgleich mit Google Safe Browsing fehlt dann.

ClamAV lädt beim ersten Start die Virensignaturen (ca. 300 MB, danach im Volume `clamav-db`) und braucht etwa 1 GB RAM. Bis er bereit ist, funktioniert im Tab "Datei prüfen" nur die schnelle Prüfung per Hash. Zum Ausprobieren eignet sich die [EICAR-Testdatei](https://www.eicar.org/download-anti-malware-testfile/), eine harmlose Datei, die jeder Virenscanner meldet.

## Monitoring

Das Backend stellt unter `/metrics` Prometheus-Metriken bereit: Anfragerate, Antwortzeiten, abgelehnte Rate-Limit-Anfragen und den Stand des Lagebilds.

Datenquelle und Dashboard sind in Grafana vorkonfiguriert und das Login ist lokal abgeschaltet: einfach http://localhost:3000 öffnen, das Dashboard "Security Hub" liegt schon da. Config in `monitoring/`.

Direkt nach dem Start sind die Panels leer. Die Anfrage-Panels füllen sich, sobald man die Web-App benutzt, die Lagebild-Panels, sobald der Airflow-DAG einmal durchgelaufen ist.

## Kubernetes Deployment Manifest

Die Manifeste liegen in [k8s/](k8s/), die Anleitung dazu in [k8s/README.md](k8s/README.md). Wenn die Images in der ghcr liegen und die beiden Secrets aus der Anleitung angelegt sind, reicht:

```bash
kubectl apply -f k8s/
```

## Image Liste

- `security-hub-backend`: FastAPI-App, liefert auch das Frontend aus. [Dockerfile](Dockerfile)
- `security-hub-airflow`: Airflow mit dem DAG und dem Pipeline-Code. [airflow/Dockerfile](airflow/Dockerfile)
- `postgres:17-alpine`: Datenbank, fertiges Image von Docker Hub
- `clamav/clamav:1.5.4-debian`: Virenscanner für den Datei-Check, fertiges Image von Docker Hub

Name in der ghcr: `ghcr.io/dhbw-lecture-containerization-ws2026/<image>:latest`

## Tests

Die Tests laufen bei jedem Push in GitHub Actions ([ci.yml](.github/workflows/ci.yml)). Lokal:

```bash
pip install -r requirements.txt
python -m pytest tests/
```

- [test_pipeline.py](tests/test_pipeline.py): Parser der drei Quellen (HIBP, CISA KEV, NVD) und das Abruf-Zeitfenster
- [test_url_checker.py](tests/test_url_checker.py): URL-Prüfung mit gemockter Google-API
- [test_email_checker.py](tests/test_email_checker.py): E-Mail-Prüfung
- [test_file_checker.py](tests/test_file_checker.py): Datei-Check mit gemocktem DNS/CIRCL und einem Fake-clamd, der das echte TCP-Protokoll spricht
- [test_feeds_api.py](tests/test_feeds_api.py): Fehlerfälle der Lagebild-Endpunkte (Datenbank fehlt, ungültige Parameter, Suche mit Platzhalterzeichen)
- [test_password_generator.py](tests/test_password_generator.py): Passwort-Generator, Passphrasen und Leak-Check-Proxy (Padding wird herausgefiltert, nur 5-stellige Präfixe erlaubt)
- [test_health.py](tests/test_health.py): Health-Endpunkt

## Devcontainer Konfiguration

Voraussetzung: Docker Desktop und VS Code mit der Erweiterung *Dev Containers*.

1. Projekt in VS Code öffnen und **„Reopen in Container“** wählen (oder `F1` → *Dev Containers: Reopen in Container*).
2. Beim ersten Mal werden Pakete installiert, Postgres, Airflow und ClamAV starten automatisch mit.
3. Im Terminal des Containers:

```bash
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000   # Backend mit Auto-Reload
pytest                                                          # Tests
python -m pipeline.runner hibp                                  # eine Quelle manuell abrufen
```

Enthalten: Python 3.12, alle Abhängigkeiten, Docker (nutzt den Docker des Hosts), kubectl, GitHub CLI und eine vorkonfigurierte Datenbankverbindung (SQLTools). Die Konfiguration liegt in `.devcontainer/`.

Läuft parallel schon `docker compose up`, vorher `docker compose down` ausführen, damit sich die Ports nicht überschneiden.

## Neue Datenquelle hinzufügen

1. Datei in `pipeline/sources/` anlegen und eine Klasse von `Source` ableiten (`fetch` holt die Rohdaten, `parse` wandelt sie in `SecurityEvent`s um).
2. Klasse in `pipeline/sources/__init__.py` in `SOURCES` eintragen.
3. Test in `tests/test_pipeline.py` ergänzen.

Airflow-Task, Datenbank und Dashboard übernehmen die neue Quelle automatisch.

## Projektziel

Ziel ist die Entwicklung einer benutzerfreundlichen Plattform, die verschiedene Security-Tools kombiniert und das Sicherheitsbewusstsein der Benutzer verbessert.

Das Projekt entsteht im Rahmen einer Hochschulprojektarbeit zum Thema Containerization.

https://xposedornot.com/api_doc

https://haveibeenpwned.com/API/v3

https://developers.google.com/safe-browsing
