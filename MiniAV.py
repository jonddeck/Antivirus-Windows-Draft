#!/usr/bin/env python3
import argparse, hashlib, os, re, sys, tempfile
from datetime import datetime, timedelta
from pathlib import Path
try: import requests
except ImportError: requests = None

SUSPICIOUS_EXTS = {".exe", ".dll", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".iso", ".img", ".zip", ".rar", ".7z", ".docm", ".xlsm", ".sh", ".py", ".rb", ".pl", ".csh", ".ksh"}
DOUBLE_EXT_RE = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|mov|avi|mp3|wav)\s*\.(exe|scr|com|bat|cmd|vbs|js|hta|sh|py|ps1|bin|run)\s*$", re.IGNORECASE)
SUSPICIOUS_CMD_RE = re.compile(r"(AppData|%APPDATA%|%TEMP%|/tmp|/var/tmp|Users/Public|-e(nc|ncodedcommand)?|DownloadString|FromBase64|mshta|regsvr32.*http)", re.IGNORECASE)
SCAN_AREAS = ["Downloads", "Desktop", "Documents", ".config", ".local", ".cache"]
MAX_FILE_SIZE = 100 * 1024 * 1024
REPORT_RETENTION_DAYS = 30

class Finding:
    __slots__ = ("level", "text")
    def __init__(self, level: str, text: str): self.level, self.text = level, text
    def __repr__(self): return f"[{self.level}] {self.text}"
    def __str__(self): return f"[{self.level}] {self.text}"

class Findings(list):
    def serious_count(self): return sum(1 for f in self if f.level in ("HIGH", "CRITICAL"))

def sha256_file(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""): h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError): return None

def load_hash_set(cache_path: Path) -> set[str]:
    bad = set()
    if cache_path.exists():
        try:
            for line in cache_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                h = line.strip().lower()
                if re.fullmatch(r"[a-f0-9]{64}", h): bad.add(h)
        except OSError: pass
    return bad

def save_hash_set(cache_path: Path, bad: set[str]) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text("\n".join(sorted(bad)) + "\n", encoding="utf-8")
    except OSError: pass

def download_hash_feed(auth_key: str, cache_path: Path, findings: Findings) -> set[str]:
    bad = load_hash_set(cache_path)
    if requests is None:
        findings.append(Finding("WARN", "requests module not installed"))
        return bad
    try:
        resp = requests.get(f"https://mb-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv", timeout=120)
        resp.raise_for_status()
        new_hashes = re.findall(r"\b[a-fA-F0-9]{64}\b", resp.content.decode("utf-8", errors="ignore"))
        for h in new_hashes: bad.add(h.lower())
        save_hash_set(cache_path, bad)
    except Exception as exc: findings.append(Finding("WARN", f"Hash feed failed: {exc}"))
    return bad


def is_suspicious_binary(path: Path) -> bool:
    try:
        st = path.stat()
        return bool(st.st_mode & 0o002) or bool(st.st_mode & 0o6000)
    except OSError: return False

def scan_user_files(findings: Findings, bad_hashes: set[str], home_root: Path = Path("/home")) -> int:
    scanned = 0
    if not home_root.exists(): home_root = Path(tempfile.gettempdir())
    for user_dir in home_root.iterdir():
        if not user_dir.is_dir(): continue
        for area in SCAN_AREAS:
            root = user_dir / area
            if not root.exists(): continue
            for path in root.rglob("*"):
                if not path.is_file(): continue
                scanned += 1
                if DOUBLE_EXT_RE.search(path.name): findings.append(Finding("HIGH", f"Double extension: {path}"))
                if bad_hashes and path.stat().st_size < MAX_FILE_SIZE:
                    digest = sha256_file(path)
                    if digest and digest in bad_hashes: findings.append(Finding("CRITICAL", f"Malware hash: {path}"))
                if area in (".config", ".local", ".cache") and path.suffix.lower() in {".sh", ".py", ".rb", ".pl", ".bin", ".run"} and is_suspicious_binary(path):
                    findings.append(Finding("CHECK", f"Suspicious exec: {path}"))
    return scanned

def scan_persistence(findings: Findings) -> None:
    for cron_dir in [Path("/etc/cron.d"), Path("/etc/cron.daily"), Path("/var/spool/cron")]:
        if not cron_dir.exists(): continue
        try:
            for entry in cron_dir.iterdir():
                if entry.is_file() and SUSPICIOUS_CMD_RE.search(entry.read_text(errors="ignore")):
                    findings.append(Finding("CHECK", f"Suspicious cron: {entry}"))
        except OSError: pass

    for rc_file in [Path("/etc/rc.local"), Path("/etc/profile"), Path("/etc/bashrc")]:
        if rc_file.exists():
            try:
                if SUSPICIOUS_CMD_RE.search(rc_file.read_text(errors="ignore")):
                    findings.append(Finding("CHECK", f"Suspicious startup: {rc_file}"))
            except OSError: pass

def scan_hosts(findings: Findings) -> None:
    hosts = Path("/etc/hosts")
    if hosts.exists():
        try:
            for line in hosts.read_text(errors="ignore").splitlines():
                if line.strip() and not line.strip().startswith("#"):
                    findings.append(Finding("CHECK", f"Hosts entry: {line.strip()}"))
        except OSError: pass

def write_report(findings: Findings, scanned: int, start: datetime, data_dir: Path) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    report_path = data_dir / f"report_{start.strftime('%Y-%m-%d_%H%M')}.txt"
    lines = [f"MiniAV {start.isoformat()} | files: {scanned} | findings: {len(findings)}", ""] + [str(f) for f in findings]
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for old in data_dir.glob("report_*.txt"):
        if datetime.fromtimestamp(old.stat().st_mtime) < datetime.now() - timedelta(days=REPORT_RETENTION_DAYS): old.unlink()
    return report_path

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--install-key", help="Store key")
    parser.add_argument("--uninstall-key", action="store_true")
    parser.add_argument("--scan-dir", default="/home")
    args = parser.parse_args()
    base_dir, data_dir = Path(os.environ.get("MINIAV_DIR", "/opt/miniav")), Path(os.environ.get("MINIAV_DATA", "/opt/miniav/data"))
    key_file = base_dir / "authkey.txt"
    if args.install_key:
        base_dir.mkdir(parents=True, exist_ok=True)
        key_file.write_text(args.install_key.strip())
        return 0
    if args.uninstall_key:
        if key_file.exists(): key_file.unlink()
        return 0
    auth_key = os.environ.get("MINIAV_AUTHKEY", key_file.read_text().strip() if key_file.exists() else "")
    findings = Findings()
    bad_hashes = download_hash_feed(auth_key, data_dir / "hashes.txt", findings) if auth_key else load_hash_set(data_dir / "hashes.txt")
    scanned = scan_user_files(findings, bad_hashes, home_root=Path(args.scan_dir))
    scan_persistence(findings)
    scan_hosts(findings)
    print(f"Report: {write_report(findings, scanned, datetime.now(), data_dir)}")
    return 1 if findings.serious_count() > 0 else 0

if __name__ == "__main__":
    sys.exit(main())