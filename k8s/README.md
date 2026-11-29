# Kubernetes

Manifeste für PostgreSQL, Backend, Airflow und ClamAV, angelehnt an `compose.yaml`.

| Datei | Inhalt |
|---|---|
| `secret.yaml.example` | Vorlage für Zugangsdaten und API-Keys |
| `configmap.yaml` | Einstellungen, Init-Skript für PostgreSQL |
| `postgres.yaml` | PersistentVolumeClaim, Deployment, Service (intern) |
| `backend.yaml` | Deployment mit 2 Replicas, Service (LoadBalancer) |
| `airflow.yaml` | Deployment, Service (intern) |
| `clamav.yaml` | PersistentVolumeClaim für die Signaturen, Deployment, Service (intern) |

Getestet mit dem Kubernetes von Docker Desktop (v1.36).

## Images

Backend- und Airflow-Image müssen in der ghcr liegen, bevor man deployt. Die CI
baut sie bei jedem Push, hochgeladen werden sie von Hand (die Kurs-Org lässt den
CI-Token keine Packages schreiben):

```bash
docker login ghcr.io
docker build -t ghcr.io/dhbw-lecture-containerization-ws2026/security-hub-backend:latest .
docker build -f airflow/Dockerfile -t ghcr.io/dhbw-lecture-containerization-ws2026/security-hub-airflow:latest .
docker push ghcr.io/dhbw-lecture-containerization-ws2026/security-hub-backend:latest
docker push ghcr.io/dhbw-lecture-containerization-ws2026/security-hub-airflow:latest
```

Wer andere Namen nimmt, muss sie in `backend.yaml` und `airflow.yaml` anpassen.

## Deployen

1. Zugangsdaten anlegen:

   ```bash
   cp k8s/secret.yaml.example k8s/secret.yaml
   # Werte in k8s/secret.yaml eintragen
   ```

   Für das Datenbank-Passwort nur Buchstaben und Ziffern nehmen, z. B. `openssl rand -hex 16`. Nachträglich ändern bringt nichts, solange der PersistentVolumeClaim existiert: PostgreSQL legt den Benutzer nur beim ersten Start mit leerem Volume an.

2. Login für die ghcr hinterlegen, damit Kubernetes die Images ziehen darf.
   Der Token braucht das Recht `read:packages`.

   ```bash
   kubectl create secret docker-registry regcred \
     --docker-server=ghcr.io \
     --docker-username=<github-user> \
     --docker-password=<token>
   ```

3. Alles anwenden:

   ```bash
   kubectl apply -f k8s/
   ```

4. Prüfen, ob die Pods laufen:

   ```bash
   kubectl get pods
   ```

   Airflow steht schnell auf `Running`, braucht danach aber noch ein paar Minuten für die Datenbank-Migration. Im Test kamen die ersten Daten im Lagebild nach gut sechs Minuten an.

   ClamAV lädt beim ersten Start die Virensignaturen (ca. 300 MB) und wird erst danach `READY`. Bis dahin funktioniert im Tab „Datei prüfen“ nur die schnelle Prüfung per Hash. Der Pod braucht etwa 1 GiB RAM, beim Signatur-Update kurz bis zu 2,5 GiB.

## Zugriff

- Web-App: `kubectl get service backend` zeigt die externe Adresse, die App liegt dann unter `http://<EXTERNAL-IP>/app` (Port 80, nicht 8000 wie lokal).
  Bleibt die Adresse auf `<pending>` oder ist sie vom eigenen Rechner nicht erreichbar:

  ```bash
  kubectl port-forward service/backend 8000:80
  ```

  Danach http://localhost:8000/app
- Airflow: `kubectl port-forward service/airflow 8080:8080`, dann http://localhost:8080

## Skalieren

Mehr Backend-Pods:

```bash
kubectl scale deployment backend --replicas=3
```

Mehr CPU oder RAM pro Pod: `resources` in `backend.yaml` ändern und neu anwenden.

## Aufräumen

```bash
kubectl delete -f k8s/
```

Das löscht auch die PersistentVolumeClaims und damit die Datenbank und die ClamAV-Signaturen. `regcred` bleibt stehen.
