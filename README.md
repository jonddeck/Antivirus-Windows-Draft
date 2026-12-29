# MiniAV — Docker Package (Python / Linux container)

This package wraps `MiniAV.py` (a Python antivirus scanner) in a **Linux Docker
container**. It replaces the previous PowerShell (`.ps1`) / Windows-container
version.

## What it scans

| Check | Description |
|-------|-------------|
| Malware hashes | Known-bad SHA-256 hashes from the [MalwareBazaar / abuse.ch](https://mb-api.abuse.ch/) feed (requires an API key) |
| Double extensions | Disguised files like `invoice.pdf.exe` |
| Known malware | Files whose SHA-256 matches the abuse.ch hash cache |
| Suspicious binaries | Writable/setuid executables in user-writable areas |
| Persistence | Suspicious cron jobs, systemd units, and startup files |
| Hosts file | Non-comment entries in `/etc/hosts` |
| Network | Listening sockets (best-effort from `/proc/net/tcp`) |

## Prerequisites

* Docker Desktop (Linux container mode is the default — no switch needed)
* To scan host files, mount the host directory as a volume (see "Run" below)

## Build

```powershell
cd c:\Users\Jonasdd\source\repos\jonddeck\Antivirus-Windows-Draft
docker build -t miniav .
```

## Run

Run a scan once and remove the container when done:

```powershell
docker run --rm miniav
```

Pass arguments to `MiniAV.py`:

```powershell
docker run --rm miniav --scan-dir /data
docker run --rm miniav --install-key <abuse.ch key>
docker run --rm miniav --uninstall-key
```

Scan a host directory by mounting it:

```powershell
docker run --rm -v C:\HostPath:/data miniav --scan-dir /data
```

Persist reports outside the container:

```powershell
docker run --rm -v C:\MiniAVReports:/opt/miniav/data miniav
```

Or with Docker Compose:

```powershell
docker compose run --rm miniav
docker compose run --rm miniav --scan-dir /data
docker compose run --rm miniav --install-key <key>
```

## Important limitations

| Issue | Explanation |
|-------|-------------|
| **Container isolation** | By default the container scans *its own* filesystem (`/home`, `/etc`, `/proc`), not your host. Mount host volumes with `-v` to scan host paths. |
| **Network** | The MalwareBazaar hash feed requires outbound HTTPS access from the container. |
| **Root privileges** | Some checks (cron, systemd, `/proc/net`) work best when the container runs as root. |
| **No Windows Defender** | This is a Linux container; Windows Defender cmdlets are not available. The scanner relies on file hashes, heuristics, and persistence checks instead. |

## Files

* `MiniAV.py` — the Python scanner (replaces `MiniAV.ps1`)
* `requirements.txt` — Python dependencies (`requests`)
* `Dockerfile` — builds the Linux container image (`python:3.12-slim`)
* `.dockerignore` — keeps the build context small
* `docker-compose.yml` — optional Compose definition with a named volume for reports
* `README.md` — this file