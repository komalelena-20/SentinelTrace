import hashlib
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

BASE_DIR = Path(__file__).resolve().parent
DB_PATH  = BASE_DIR / "sentineltrace.db"

# Built-in default folders — always present even on a fresh install.
_DEFAULT_DIRS = [
    BASE_DIR / "monitored_files",
    BASE_DIR / "monitored_files2",
]

app = Flask(__name__)
app.secret_key = os.environ.get("SENTINELTRACE_SECRET", "change-this-local-demo-key")

# Single Watchdog observer that runs for the lifetime of the process.
# Individual folder watches are added/removed without restarting it.
observer = None
observer_lock = threading.Lock()
# Maps absolute folder path string → watchdog Watch object
_active_watches: dict = {}


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def connect_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS baseline (
                file_path TEXT PRIMARY KEY,
                trusted_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                file_path TEXT NOT NULL,
                event_type TEXT NOT NULL,
                old_hash TEXT,
                new_hash TEXT,
                risk_score INTEGER NOT NULL,
                severity TEXT NOT NULL,
                explanation TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS watched_folders (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                folder    TEXT UNIQUE NOT NULL,
                label     TEXT NOT NULL DEFAULT '',
                added_at  TEXT NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0
            )
        """)
        conn.commit()
    # Seed default folders into the DB if not already present
    _seed_default_folders()


def _seed_default_folders():
    """Ensure the two built-in folders are always in watched_folders."""
    with connect_db() as conn:
        for d in _DEFAULT_DIRS:
            d.mkdir(exist_ok=True)
            conn.execute("""
                INSERT OR IGNORE INTO watched_folders(folder, label, added_at, is_default)
                VALUES (?, ?, ?, 1)
            """, (str(d), d.name, now_iso()))
        conn.commit()


def get_watched_dirs() -> list[Path]:
    """Return all watched folders as Path objects (from DB)."""
    with connect_db() as conn:
        rows = conn.execute(
            "SELECT folder FROM watched_folders ORDER BY id"
        ).fetchall()
    return [Path(r["folder"]) for r in rows]


def sha256_file(path: Path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def relative_path(path: Path):
    """Return (rel_path, monitor_root) for the first matching watched folder."""
    resolved = path.resolve()
    for mdir in get_watched_dirs():
        try:
            rel = str(resolved.relative_to(mdir.resolve()))
            return rel, mdir
        except (ValueError, OSError):
            continue
    return None, None


# ---------------------------------------------------------------------------
# SMART RISK SCORING ENGINE
# Factors (each with a maximum contribution to the 0-100 scale):
#   1. Event type          – base score (CREATED 20, MODIFIED 40, DELETED 55)
#   2. File extension      – up to +25 for sensitive/executable extensions
#   3. Sensitive file name – up to +15 for high-value target names
#   4. Important file flag – +10 when path matches a known critical pattern
#   5. Modification freq.  – up to +10 for bursts of changes in last 60 s
# ---------------------------------------------------------------------------

# High-risk extensions grouped by category
_EXT_HIGH   = {".pem", ".key", ".p12", ".pfx", ".crt", ".cer",
               ".env", ".htpasswd"}                              # +25
_EXT_MEDIUM = {".sql", ".db", ".sqlite", ".sqlite3", ".conf",
               ".config", ".cfg", ".ini", ".bak", ".backup",
               ".sh", ".bat", ".ps1", ".cmd"}                   # +15
_EXT_LOW    = {".py", ".js", ".php", ".rb", ".go", ".exe",
               ".dll", ".so", ".jar", ".xml", ".json", ".yml",
               ".yaml", ".toml"}                                 # +8

# Fragments whose presence in a path name raises concern
_NAME_HIGH   = ("password", "passwd", "secret", "credential", "private_key",
                "id_rsa", "id_dsa", "shadow", "master_key")     # +15
_NAME_MEDIUM = ("backup", "admin", "root", "token", "auth",
                "access", "apikey", "api_key", "wallet",
                "database", "db_dump")                           # +8

# Patterns that mark a file as "important" (absolute path fragments)
_IMPORTANT_PATTERNS = ("/etc/", "/proc/", "system32", "windows/system",
                       "sentineltrace.db", ".htaccess", "sudoers",
                       "authorized_keys", "known_hosts", "crontab")


def _recent_event_count(file_path: str, seconds: int = 60) -> int:
    """Return how many events exist for *file_path* in the last *seconds*."""
    try:
        with connect_db() as conn:
            cutoff = datetime.now(timezone.utc).astimezone()
            cutoff -= timedelta(seconds=seconds)
            cutoff_iso = cutoff.isoformat(timespec="seconds")
            row = conn.execute(
                "SELECT COUNT(*) FROM events WHERE file_path=? AND timestamp>=?",
                (file_path, cutoff_iso)
            ).fetchone()
            return row[0] if row else 0
    except Exception:
        return 0


def calculate_risk(event_type: str, file_path: str):
    """
    Multi-factor Smart Risk Scoring (0-100).
    Returns (score, factors_list) where factors_list records each contribution.
    """
    factors = []

    # --- Factor 1: Event type base score ---
    base = {"CREATED": 20, "MODIFIED": 40, "DELETED": 55}.get(event_type, 15)
    factors.append(("Event type", event_type, base))
    score = base

    name_lower = file_path.lower()
    import os as _os
    ext = _os.path.splitext(name_lower)[1]

    # --- Factor 2: File extension ---
    if ext in _EXT_HIGH:
        factors.append(("File extension", ext, 25))
        score += 25
    elif ext in _EXT_MEDIUM:
        factors.append(("File extension", ext, 15))
        score += 15
    elif ext in _EXT_LOW:
        factors.append(("File extension", ext, 8))
        score += 8
    else:
        factors.append(("File extension", ext or "(none)", 0))

    # --- Factor 3: Sensitive file name ---
    matched_name = next((w for w in _NAME_HIGH if w in name_lower), None)
    if matched_name:
        factors.append(("Sensitive name", matched_name, 15))
        score += 15
    else:
        matched_name = next((w for w in _NAME_MEDIUM if w in name_lower), None)
        if matched_name:
            factors.append(("Sensitive name", matched_name, 8))
            score += 8
        else:
            factors.append(("Sensitive name", "none detected", 0))

    # --- Factor 4: Important file flag ---
    is_important = any(p in name_lower for p in _IMPORTANT_PATTERNS)
    if is_important:
        factors.append(("Important file", "matches critical pattern", 10))
        score += 10
    else:
        factors.append(("Important file", "not flagged", 0))

    # --- Factor 5: Modification frequency (last 60 s) ---
    recent = _recent_event_count(file_path, seconds=60)
    if recent >= 5:
        freq_pts = 10
        freq_label = f"{recent} events in 60s (burst)"
    elif recent >= 2:
        freq_pts = 5
        freq_label = f"{recent} events in 60s (elevated)"
    else:
        freq_pts = 0
        freq_label = f"{recent} event(s) in 60s (normal)"
    factors.append(("Modification frequency", freq_label, freq_pts))
    score += freq_pts

    return min(score, 100), factors


def severity_for(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def explain_incident(event_type: str, file_path: str, score: int,
                     old_hash, new_hash, factors=None) -> str:
    # Primary event description
    if event_type == "MODIFIED":
        detail = "File content no longer matches the trusted SHA-256 baseline."
    elif event_type == "DELETED":
        detail = "A baselined file has been removed from the monitored directory."
    else:
        detail = "An unrecognised file appeared in the monitored directory."

    # Hash detail
    if old_hash and new_hash:
        hash_detail = f" SHA-256 changed: {old_hash[:12]}… → {new_hash[:12]}…"
    elif old_hash and not new_hash:
        hash_detail = f" Original SHA-256 was {old_hash[:12]}…; file is now missing."
    elif new_hash:
        hash_detail = f" New SHA-256: {new_hash[:12]}…"
    else:
        hash_detail = ""

    # Factor breakdown
    factor_parts = []
    if factors:
        for fname, fval, fpts in factors:
            if fpts > 0:
                factor_parts.append(f"{fname} [{fval}: +{fpts}]")
    factor_str = ("; ".join(factor_parts)) if factor_parts else "base event only"

    severity = severity_for(score)
    return (
        f"{detail}{hash_detail} "
        f"Risk factors: {factor_str}. "
        f"Total risk score: {score}/100 — {severity}. "
        "Verify this change was authorised before accepting it into the baseline."
    )


def record_event(file_path: str, event_type: str, old_hash=None, new_hash=None):
    score, factors = calculate_risk(event_type, file_path)
    severity = severity_for(score)
    explanation = explain_incident(event_type, file_path, score, old_hash, new_hash, factors)
    with connect_db() as conn:
        conn.execute("""
            INSERT INTO events
            (timestamp, file_path, event_type, old_hash, new_hash,
             risk_score, severity, explanation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (now_iso(), file_path, event_type, old_hash, new_hash,
              score, severity, explanation))
        conn.commit()


def process_file_event(path: Path, event_type: str):
    rel, _mdir = relative_path(path)
    if not rel:
        return

    with connect_db() as conn:
        row = conn.execute(
            "SELECT trusted_hash FROM baseline WHERE file_path = ?", (rel,)
        ).fetchone()

    if event_type == "DELETED":
        if row:
            record_event(rel, "DELETED", row["trusted_hash"], None)
        return

    if not path.is_file():
        return

    try:
        current_hash = sha256_file(path)
    except (OSError, PermissionError):
        return

    if event_type == "CREATED" or not row:
        if not row:
            record_event(rel, "CREATED", None, current_hash)
        return

    trusted_hash = row["trusted_hash"]
    if current_hash != trusted_hash:
        record_event(rel, "MODIFIED", trusted_hash, current_hash)


class IntegrityEventHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            process_file_event(Path(event.src_path), "CREATED")

    def on_modified(self, event):
        if not event.is_directory:
            process_file_event(Path(event.src_path), "MODIFIED")

    def on_deleted(self, event):
        if not event.is_directory:
            process_file_event(Path(event.src_path), "DELETED")

    def on_moved(self, event):
        if not event.is_directory:
            process_file_event(Path(event.src_path), "DELETED")
            process_file_event(Path(event.dest_path), "CREATED")


def _ensure_observer_running():
    """Start the global Observer if it isn't alive yet."""
    global observer
    if not (observer and observer.is_alive()):
        observer = Observer()
        observer.start()


def start_monitor():
    """Schedule all DB-registered folders on the global observer."""
    global observer
    with observer_lock:
        _ensure_observer_running()
        for mdir in get_watched_dirs():
            mdir.mkdir(exist_ok=True)
            key = str(mdir.resolve())
            if key not in _active_watches:
                watch = observer.schedule(
                    IntegrityEventHandler(), str(mdir), recursive=True
                )
                _active_watches[key] = watch


def stop_monitor():
    global observer
    with observer_lock:
        if observer and observer.is_alive():
            observer.stop()
            observer.join(timeout=3)
        observer = None
        _active_watches.clear()


def add_folder_watch(folder: Path):
    """Add a single new folder to the running observer (no restart needed)."""
    global observer
    with observer_lock:
        _ensure_observer_running()
        key = str(folder.resolve())
        if key not in _active_watches:
            watch = observer.schedule(
                IntegrityEventHandler(), str(folder), recursive=True
            )
            _active_watches[key] = watch


def remove_folder_watch(folder: Path):
    """Unschedule a folder from the running observer."""
    with observer_lock:
        key = str(folder.resolve())
        watch = _active_watches.pop(key, None)
        if watch and observer and observer.is_alive():
            observer.unschedule(watch)


@app.route("/")
def dashboard():
    watched = get_watched_dirs()
    with connect_db() as conn:
        events = conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 100"
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        critical = conn.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'CRITICAL'"
        ).fetchone()[0]
        high = conn.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'HIGH'"
        ).fetchone()[0]
        medium = conn.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'MEDIUM'"
        ).fetchone()[0]
        low = conn.execute(
            "SELECT COUNT(*) FROM events WHERE severity = 'LOW'"
        ).fetchone()[0]
        baseline_count = conn.execute("SELECT COUNT(*) FROM baseline").fetchone()[0]
        folders_db = conn.execute(
            "SELECT id, folder, label, added_at, is_default FROM watched_folders ORDER BY id"
        ).fetchall()
    return render_template(
        "dashboard.html",
        events=events,
        total=total,
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        baseline_count=baseline_count,
        monitor_dirs=[str(d) for d in watched],
        folders_db=folders_db,
        active_watches=list(_active_watches.keys()),
    )


@app.route("/api/chart-data")
def chart_data():
    """JSON endpoint consumed by Chart.js — all data from SQLite, never hardcoded."""
    with connect_db() as conn:
        # Severity distribution (doughnut + bar)
        counts = {row[0]: row[1] for row in conn.execute(
            "SELECT severity, COUNT(*) FROM events GROUP BY severity"
        ).fetchall()}

        # Event-type distribution
        event_counts = {row[0]: row[1] for row in conn.execute(
            "SELECT event_type, COUNT(*) FROM events GROUP BY event_type"
        ).fetchall()}

        # 14-day daily timeline
        today = datetime.now(timezone.utc).astimezone()
        timeline_labels = []
        timeline_values = []
        for i in range(13, -1, -1):
            day = today - timedelta(days=i)
            label = day.strftime("%b %d")
            day_start = day.strftime("%Y-%m-%d") + "T00:00:00"
            day_end   = day.strftime("%Y-%m-%d") + "T23:59:59"
            cnt = conn.execute(
                "SELECT COUNT(*) FROM events WHERE timestamp >= ? AND timestamp <= ?",
                (day_start, day_end)
            ).fetchone()[0]
            timeline_labels.append(label)
            timeline_values.append(cnt)

    return jsonify({
        "severity": {
            "critical": counts.get("CRITICAL", 0),
            "high":     counts.get("HIGH",     0),
            "medium":   counts.get("MEDIUM",   0),
            "low":      counts.get("LOW",      0),
        },
        "event_types": {
            "created":  event_counts.get("CREATED",  0),
            "modified": event_counts.get("MODIFIED", 0),
            "deleted":  event_counts.get("DELETED",  0),
        },
        "timeline": {
            "labels": timeline_labels,
            "values": timeline_values,
        }
    })


@app.post("/initialize")
def initialize_baseline():
    watched = get_watched_dirs()
    count = 0
    with connect_db() as conn:
        for mdir in watched:
            mdir.mkdir(exist_ok=True)
            for path in mdir.rglob("*"):
                if path.is_file():
                    rel, _ = relative_path(path)
                    if rel:
                        try:
                            digest = sha256_file(path)
                        except (OSError, PermissionError):
                            continue
                        conn.execute("""
                            INSERT OR REPLACE INTO baseline(file_path, trusted_hash, created_at)
                            VALUES (?, ?, ?)
                        """, (rel, digest, now_iso()))
                        count += 1
        conn.commit()
    start_monitor()
    flash(f"Trusted baseline created/updated for {count} file(s) across {len(watched)} folder(s). Monitoring is running.")
    return redirect(url_for("dashboard"))


# ── FOLDER MANAGEMENT ROUTES ──────────────────────────────────────────────────

@app.post("/folders/add")
def folder_add():
    raw = (request.form.get("folder_path") or "").strip()
    if not raw:
        flash("ERROR: Please enter a folder path.")
        return redirect(url_for("dashboard") + "#folders")

    folder = Path(raw)

    # Validation
    if not folder.exists():
        flash(f"ERROR: Path does not exist: {raw}")
        return redirect(url_for("dashboard") + "#folders")
    if not folder.is_dir():
        flash(f"ERROR: Path is not a directory: {raw}")
        return redirect(url_for("dashboard") + "#folders")
    if not os.access(folder, os.R_OK):
        flash(f"ERROR: No read permission for: {raw}")
        return redirect(url_for("dashboard") + "#folders")

    folder_abs = str(folder.resolve())
    label = folder.name

    with connect_db() as conn:
        existing = conn.execute(
            "SELECT id FROM watched_folders WHERE folder = ?", (folder_abs,)
        ).fetchone()
        if existing:
            flash(f"Folder is already being monitored: {folder_abs}")
            return redirect(url_for("dashboard") + "#folders")
        conn.execute(
            "INSERT INTO watched_folders(folder, label, added_at, is_default) VALUES (?,?,?,0)",
            (folder_abs, label, now_iso())
        )
        conn.commit()

    add_folder_watch(Path(folder_abs))
    flash(f"Folder added and monitoring started: {folder_abs}")
    return redirect(url_for("dashboard") + "#folders")


@app.post("/folders/remove")
def folder_remove():
    folder_abs = (request.form.get("folder_abs") or "").strip()
    if not folder_abs:
        flash("ERROR: No folder specified.")
        return redirect(url_for("dashboard") + "#folders")

    with connect_db() as conn:
        row = conn.execute(
            "SELECT is_default FROM watched_folders WHERE folder = ?", (folder_abs,)
        ).fetchone()
        if not row:
            flash("Folder not found in monitored list.")
            return redirect(url_for("dashboard") + "#folders")
        if row["is_default"]:
            flash("ERROR: Built-in default folders cannot be removed.")
            return redirect(url_for("dashboard") + "#folders")
        conn.execute("DELETE FROM watched_folders WHERE folder = ?", (folder_abs,))
        conn.commit()

    remove_folder_watch(Path(folder_abs))
    flash(f"Folder removed from monitoring: {folder_abs}")
    return redirect(url_for("dashboard") + "#folders")


@app.route("/api/folders")
def api_folders():
    """JSON list of all watched folders with their watch status."""
    with connect_db() as conn:
        rows = conn.execute(
            "SELECT folder, label, added_at, is_default FROM watched_folders ORDER BY id"
        ).fetchall()
    result = []
    for r in rows:
        key = str(Path(r["folder"]).resolve())
        result.append({
            "folder":     r["folder"],
            "label":      r["label"],
            "added_at":   r["added_at"],
            "is_default": bool(r["is_default"]),
            "active":     key in _active_watches,
            "exists":     Path(r["folder"]).is_dir(),
        })
    return jsonify(result)


@app.post("/start")
def start_route():
    start_monitor()
    flash("File monitoring is running.")
    return redirect(url_for("dashboard"))


@app.post("/stop")
def stop_route():
    stop_monitor()
    flash("Monitoring stopped.")
    return redirect(url_for("dashboard"))


@app.post("/clear-history")
def clear_history():
    with connect_db() as conn:
        conn.execute("DELETE FROM events")
        conn.commit()
    flash("Event history cleared.")
    return redirect(url_for("dashboard"))


@app.context_processor
def inject_status():
    return {"monitoring": bool(observer and observer.is_alive())}


# ── Jinja2 custom filters ─────────────────────────────────────────────────────
@app.template_filter("folderexists")
def filter_folderexists(path_str: str) -> bool:
    return Path(path_str).is_dir()


init_db()   # also seeds default folders via _seed_default_folders()

if __name__ == "__main__":
    start_monitor()
    app.run(host="127.0.0.1", port=5000, debug=False)
