#!/usr/bin/env python3
"""
DiskPilot — Personal Windows Storage Manager

One offline desktop app combining a disk analyzer, a content-based duplicate
finder, and a rule-based cache cleaner. No telemetry, no network calls, no
accounts — everything stays on your machine.

Run:  python diskpilot.py
Deps: pip install PySide6 send2trash xxhash
      (xxhash optional -> falls back to BLAKE2b; send2trash strongly
       recommended -> without it only permanent deletion is possible)
"""

from __future__ import annotations

import ctypes
import fnmatch
import hashlib
import os
import sqlite3
import subprocess
import sys
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QAction, QColor, QFont, QIcon
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

# ---------------------------------------------------------------------------
# Optional dependencies
# ---------------------------------------------------------------------------

try:
    from send2trash import send2trash

    HAVE_SEND2TRASH = True
except ImportError:  # pragma: no cover
    send2trash = None
    HAVE_SEND2TRASH = False

try:
    import xxhash

    def _new_full_hasher():
        return xxhash.xxh3_128()

    def _new_quick_hasher():
        return xxhash.xxh3_128()

    HASH_ALGO = "xxh3_128"
except ImportError:  # pragma: no cover
    def _new_full_hasher():
        return hashlib.blake2b(digest_size=16)

    def _new_quick_hasher():
        return hashlib.blake2b(digest_size=16)

    HASH_ALGO = "blake2b16"

APP_NAME = "DiskPilot"
APP_VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# App data / database
# ---------------------------------------------------------------------------

APP_DATA_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "DiskPilot"
DB_PATH = APP_DATA_DIR / "diskpilot.db"

_DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS hash_cache (
    path      TEXT NOT NULL,
    algo      TEXT NOT NULL,
    size      INTEGER NOT NULL,
    mtime_ns  INTEGER NOT NULL,
    digest    TEXT NOT NULL,
    PRIMARY KEY (path, algo)
);
CREATE TABLE IF NOT EXISTS journal (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    source  TEXT NOT NULL,
    path    TEXT NOT NULL,
    size    INTEGER,
    method  TEXT NOT NULL
);
"""


def open_db() -> sqlite3.Connection:
    """Open (and initialize) the app database. One connection per thread."""
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.executescript(_DB_SCHEMA)
    conn.commit()
    return conn


def journal_deletion(conn: sqlite3.Connection, source: str, path: str,
                     size: int | None, method: str) -> None:
    conn.execute(
        "INSERT INTO journal (ts, source, path, size, method) VALUES (?,?,?,?,?)",
        (time.strftime("%Y-%m-%d %H:%M:%S"), source, path, size, method),
    )
    conn.commit()


# ---------------------------------------------------------------------------
# Windows file attribute handling (junctions, OneDrive placeholders)
# ---------------------------------------------------------------------------

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000

PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)


def _attrs(st) -> int:
    return getattr(st, "st_file_attributes", 0)


def is_reparse_point(st) -> bool:
    return bool(_attrs(st) & FILE_ATTRIBUTE_REPARSE_POINT)


def is_placeholder(st) -> bool:
    """OneDrive / cloud placeholder: metadata only, content not on disk."""
    return bool(_attrs(st) & PLACEHOLDER_MASK)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Safety layer: protected paths + deletion helpers
# ---------------------------------------------------------------------------

def _norm(p: str | Path) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(p))))


def _within(child: str, parent: str) -> bool:
    """True if normalized path `child` equals or lies under `parent`."""
    if child == parent:
        return True
    return child.startswith(parent.rstrip("\\") + "\\")


def _protected_trees() -> list[str]:
    """Roots whose entire subtree is off-limits (minus safe subtrees)."""
    roots = []
    for env, default in (
        ("SystemRoot", r"C:\Windows"),
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ("ProgramData", r"C:\ProgramData"),
    ):
        roots.append(_norm(os.environ.get(env, default)))
    return roots


def _safe_subtrees() -> list[str]:
    """Subtrees inside protected roots that cleaner rules may touch."""
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    return [
        _norm(Path(windir) / "Temp"),
        _norm(Path(windir) / "SoftwareDistribution" / "Download"),
        _norm(Path(windir) / "Minidump"),
    ]


PROTECTED_TREES = _protected_trees()
SAFE_SUBTREES = _safe_subtrees()
USERS_ROOT = _norm(Path(os.environ.get("SystemDrive", "C:") + "\\") / "Users")


def is_protected_path(path: str | Path) -> bool:
    """Hard block: never delete these paths (or anything containing them).

    Whole trees: C:\\Windows, Program Files, ProgramData (minus the safe
    subtrees the cleaner rules target). Exact folders: drive roots, C:\\Users,
    and every profile root directly under it — their *contents* are exactly
    what DiskPilot manages, so those stay deletable.
    """
    p = _norm(path)
    _drive, tail = os.path.splitdrive(p)
    if tail in ("", "\\", "/"):  # drive roots
        return True
    # Safe subtrees win over the tree check; the subtree root itself stays
    # protected (we clean its contents only).
    for safe in SAFE_SUBTREES:
        if p != safe and _within(p, safe):
            return False
    for root in PROTECTED_TREES:
        if _within(p, root) or _within(root, p):
            return True
    # C:\Users, any profile root directly under it, and their ancestors.
    if p == USERS_ROOT or os.path.dirname(p) == USERS_ROOT:
        return True
    if _within(USERS_ROOT, p):
        return True
    return False


@dataclass
class DeleteOutcome:
    deleted: list[tuple[str, int]] = field(default_factory=list)   # (path, size)
    skipped: list[tuple[str, str]] = field(default_factory=list)   # (path, reason)

    @property
    def bytes_freed(self) -> int:
        return sum(s for _, s in self.deleted if s)


def delete_path(path: str, conn: sqlite3.Connection, source: str,
                outcome: DeleteOutcome, allow_permanent: bool) -> None:
    """Delete one file or directory tree with the full safety layer applied."""
    if is_protected_path(path):
        outcome.skipped.append((path, "protected path"))
        return
    try:
        size = 0
        if os.path.isfile(path):
            size = os.path.getsize(path)
        elif os.path.isdir(path):
            size = _dir_size_quick(path)
    except OSError:
        size = 0

    try:
        if HAVE_SEND2TRASH:
            send2trash(path)
            method = "recycle"
        elif allow_permanent:
            if os.path.isdir(path) and not os.path.islink(path):
                import shutil

                shutil.rmtree(path)
            else:
                os.remove(path)
            method = "permanent"
        else:
            outcome.skipped.append((path, "send2trash not installed"))
            return
    except OSError as exc:
        outcome.skipped.append((path, f"in use / access denied ({exc.strerror or exc})"))
        return
    except Exception as exc:  # send2trash raises its own errors
        outcome.skipped.append((path, str(exc)))
        return

    journal_deletion(conn, source, path, size, method)
    outcome.deleted.append((path, size))


def _dir_size_quick(path: str) -> int:
    total = 0
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                        if is_reparse_point(st):
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            total += st.st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------

def human_size(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(n) < 1024 or unit == "PB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:,.1f} PB"


def human_age(mtime: float) -> str:
    days = max(0, (time.time() - mtime) / 86400)
    if days < 1:
        return "today"
    if days < 30:
        return f"{int(days)} d"
    if days < 365:
        return f"{days / 30.44:.0f} mo"
    return f"{days / 365.25:.1f} y"


def fmt_mtime(mtime: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime))


# ---------------------------------------------------------------------------
# File categories
# ---------------------------------------------------------------------------

CATEGORIES: dict[str, tuple[str, ...]] = {
    "Video": ("mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "mpg",
              "mpeg", "ts", "m2ts", "3gp", "vob"),
    "Images": ("jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp",
               "heic", "heif", "raw", "cr2", "cr3", "nef", "arw", "dng",
               "svg", "ico", "psd"),
    "Audio": ("mp3", "wav", "flac", "aac", "ogg", "m4a", "wma", "opus",
              "mid", "midi", "aiff"),
    "Documents": ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt",
                  "rtf", "odt", "ods", "odp", "csv", "md", "epub", "mobi",
                  "one", "xps"),
    "Code": ("py", "pyw", "js", "jsx", "ts", "tsx", "java", "c", "cpp", "cc",
             "h", "hpp", "cs", "go", "rs", "rb", "php", "html", "htm", "css",
             "scss", "json", "xml", "yaml", "yml", "toml", "sql", "sh",
             "ps1", "psm1", "bat", "cmd", "ipynb", "lua", "kt", "swift"),
    "Archives": ("zip", "rar", "7z", "tar", "gz", "bz2", "xz", "zst", "cab",
                 "tgz", "lz4"),
    "Disk/VM images": ("iso", "vhd", "vhdx", "vmdk", "vdi", "img", "wim",
                       "esd", "dmg", "qcow2", "ova", "ovf"),
    "Apps/Installers": ("exe", "msi", "msix", "appx", "appxbundle", "dll",
                        "sys", "apk", "jar", "whl", "nupkg", "deb", "rpm"),
    "Fonts": ("ttf", "otf", "woff", "woff2", "fon"),
}

_EXT_TO_CATEGORY: dict[str, str] = {}
for _cat, _exts in CATEGORIES.items():
    for _e in _exts:
        _EXT_TO_CATEGORY[_e] = _cat


def category_for(ext: str) -> str:
    return _EXT_TO_CATEGORY.get(ext, "Other")


# ---------------------------------------------------------------------------
# Scan engine
# ---------------------------------------------------------------------------

class FileEntry:
    __slots__ = ("path", "size", "mtime")

    def __init__(self, path: str, size: int, mtime: float):
        self.path = path
        self.size = size
        self.mtime = mtime

    @property
    def ext(self) -> str:
        e = os.path.splitext(self.path)[1]
        return e[1:].lower() if e else ""


@dataclass
class ScanResult:
    root: str = ""
    files: list[FileEntry] = field(default_factory=list)
    total_bytes: int = 0
    dir_count: int = 0
    error_count: int = 0
    skipped_links: int = 0
    skipped_placeholders: int = 0
    duration: float = 0.0
    # age buckets: (count, bytes) for files untouched >=1y / >=2y / >=5y
    age_1y: tuple[int, int] = (0, 0)
    age_2y: tuple[int, int] = (0, 0)
    age_5y: tuple[int, int] = (0, 0)


class ScanWorker(QThread):
    progress = Signal(int, int, str)      # files seen, bytes seen, current dir
    done = Signal(object)                 # ScanResult
    failed = Signal(str)

    def __init__(self, root: str, parent=None):
        super().__init__(parent)
        self.root = root
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            self._scan()
        except Exception:
            self.failed.emit(traceback.format_exc())

    def _scan(self):
        res = ScanResult(root=self.root)
        t0 = time.time()
        now = time.time()
        y1, y2, y5 = now - 365.25 * 86400, now - 2 * 365.25 * 86400, now - 5 * 365.25 * 86400
        c1 = b1 = c2 = b2 = c5 = b5 = 0
        last_emit = 0.0

        stack = [self.root]
        while stack:
            if self._cancel:
                break
            d = stack.pop()
            try:
                it = os.scandir(d)
            except OSError:
                res.error_count += 1
                continue
            with it:
                for entry in it:
                    if self._cancel:
                        break
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        res.error_count += 1
                        continue
                    # Skip junctions, symlinks, mount points entirely.
                    if is_reparse_point(st) or entry.is_symlink():
                        if is_placeholder(st) and not entry.is_dir(follow_symlinks=False):
                            res.skipped_placeholders += 1
                        else:
                            res.skipped_links += 1
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            res.dir_count += 1
                            stack.append(entry.path)
                            continue
                    except OSError:
                        res.error_count += 1
                        continue
                    # Cloud placeholders: count nothing, download nothing.
                    if is_placeholder(st):
                        res.skipped_placeholders += 1
                        continue
                    size = st.st_size
                    mtime = st.st_mtime
                    res.files.append(FileEntry(entry.path, size, mtime))
                    res.total_bytes += size
                    if mtime < y1:
                        c1 += 1
                        b1 += size
                        if mtime < y2:
                            c2 += 1
                            b2 += size
                            if mtime < y5:
                                c5 += 1
                                b5 += size
                    if time.time() - last_emit > 0.15:
                        last_emit = time.time()
                        self.progress.emit(len(res.files), res.total_bytes, d)

        res.age_1y, res.age_2y, res.age_5y = (c1, b1), (c2, b2), (c5, b5)
        res.duration = time.time() - t0
        self.done.emit(res)


# ---------------------------------------------------------------------------
# Duplicate detection engine
# ---------------------------------------------------------------------------

QUICK_CHUNK = 16 * 1024
FULL_CHUNK = 1024 * 1024


def quick_digest(path: str, size: int) -> str:
    h = _new_quick_hasher()
    with open(path, "rb") as f:
        h.update(f.read(QUICK_CHUNK))
        if size > 2 * QUICK_CHUNK:
            f.seek(-QUICK_CHUNK, os.SEEK_END)
            h.update(f.read(QUICK_CHUNK))
    return h.hexdigest()


def full_digest(path: str) -> str:
    h = _new_full_hasher()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(FULL_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class DupWorker(QThread):
    progress = Signal(str, int, int)      # stage label, done, total
    done = Signal(object)                 # list[list[FileEntry]]
    failed = Signal(str)

    def __init__(self, files: list[FileEntry], min_size: int, parent=None):
        super().__init__(parent)
        self.files = files
        self.min_size = min_size
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            groups = self._find()
            self.done.emit(groups)
        except Exception:
            self.failed.emit(traceback.format_exc())

    def _find(self) -> list[list[FileEntry]]:
        # Stage 1: group by exact size.
        by_size: dict[int, list[FileEntry]] = {}
        for fe in self.files:
            if fe.size >= self.min_size:
                by_size.setdefault(fe.size, []).append(fe)
        candidates = [g for g in by_size.values() if len(g) > 1]
        n_candidates = sum(len(g) for g in candidates)
        self.progress.emit("Size grouping", n_candidates, n_candidates)

        # Stage 2: quick hash (first + last 16 KB).
        quick_groups: dict[tuple[int, str], list[FileEntry]] = {}
        done = 0
        for group in candidates:
            for fe in group:
                if self._cancel:
                    return []
                done += 1
                try:
                    qd = quick_digest(fe.path, fe.size)
                except OSError:
                    continue
                quick_groups.setdefault((fe.size, qd), []).append(fe)
                if done % 64 == 0:
                    self.progress.emit("Quick hash", done, n_candidates)
        survivors = [g for g in quick_groups.values() if len(g) > 1]
        n_full = sum(len(g) for g in survivors)

        # Stage 3: full streamed hash, cached in SQLite.
        conn = open_db()
        try:
            full_groups: dict[tuple[int, str], list[FileEntry]] = {}
            done = 0
            for group in survivors:
                for fe in group:
                    if self._cancel:
                        return []
                    done += 1
                    digest = self._cached_full_digest(conn, fe)
                    if digest is None:
                        continue
                    full_groups.setdefault((fe.size, digest), []).append(fe)
                    if done % 8 == 0:
                        self.progress.emit("Full hash", done, n_full)
            conn.commit()
        finally:
            conn.close()

        result = [g for g in full_groups.values() if len(g) > 1]
        result.sort(key=lambda g: g[0].size * (len(g) - 1), reverse=True)
        self.progress.emit("Done", n_full, n_full)
        return result

    def _cached_full_digest(self, conn: sqlite3.Connection,
                            fe: FileEntry) -> str | None:
        key = _norm(fe.path)
        try:
            st = os.stat(fe.path)
        except OSError:
            return None
        row = conn.execute(
            "SELECT size, mtime_ns, digest FROM hash_cache WHERE path=? AND algo=?",
            (key, HASH_ALGO),
        ).fetchone()
        if row and row[0] == st.st_size and row[1] == st.st_mtime_ns:
            return row[2]
        try:
            digest = full_digest(fe.path)
        except OSError:
            return None
        conn.execute(
            "INSERT OR REPLACE INTO hash_cache (path, algo, size, mtime_ns, digest)"
            " VALUES (?,?,?,?,?)",
            (key, HASH_ALGO, st.st_size, st.st_mtime_ns, digest),
        )
        return digest


# ---------------------------------------------------------------------------
# Cleaner rules
# ---------------------------------------------------------------------------

@dataclass
class CleanRule:
    key: str
    name: str
    description: str
    needs_admin: bool = False

    def targets(self, scan_root: str | None) -> list[str]:
        """Concrete files/dirs whose deletion this rule proposes."""
        raise NotImplementedError


def _env(name: str) -> str | None:
    return os.environ.get(name)


def _contents(directory: Path, patterns: tuple[str, ...] = ("*",)) -> list[str]:
    """Direct children of `directory` matching any pattern (not the dir itself)."""
    out: list[str] = []
    try:
        with os.scandir(directory) as it:
            for e in it:
                if any(fnmatch.fnmatch(e.name.lower(), p.lower()) for p in patterns):
                    out.append(e.path)
    except OSError:
        pass
    return out


class _DirContentsRule(CleanRule):
    """Deletes the contents of one or more directories (never the dirs)."""

    def __init__(self, key, name, description, dirs_fn, needs_admin=False,
                 patterns: tuple[str, ...] = ("*",)):
        super().__init__(key, name, description, needs_admin)
        self._dirs_fn = dirs_fn
        self._patterns = patterns

    def targets(self, scan_root):
        out: list[str] = []
        for d in self._dirs_fn():
            if d and Path(d).is_dir():
                out.extend(_contents(Path(d), self._patterns))
        return out


class _PycacheRule(CleanRule):
    def __init__(self):
        super().__init__(
            "pycache", "__pycache__ folders (scanned folder)",
            "Python bytecode caches under the folder you scanned on the Scan "
            "tab. Regenerated automatically. Requires a completed scan.",
        )

    def targets(self, scan_root):
        if not scan_root or not os.path.isdir(scan_root):
            return []
        out = []
        stack = [scan_root]
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            if not e.is_dir(follow_symlinks=False):
                                continue
                            st = e.stat(follow_symlinks=False)
                            if is_reparse_point(st):
                                continue
                        except OSError:
                            continue
                        if e.name == "__pycache__":
                            out.append(e.path)
                        else:
                            stack.append(e.path)
            except OSError:
                pass
        return out


def _localappdata() -> Path:
    return Path(_env("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))


def _appdata() -> Path:
    return Path(_env("APPDATA") or (Path.home() / "AppData" / "Roaming"))


def _windir() -> Path:
    return Path(_env("SystemRoot") or r"C:\Windows")


def _chromium_cache_dirs(user_data: Path) -> list[str]:
    """Cache dirs across all profiles of a Chromium-based browser.

    Cache only — cookies, passwords, history are never touched.
    """
    out: list[str] = []
    if not user_data.is_dir():
        return out
    cache_names = ("Cache", "Code Cache", "GPUCache", "GrShaderCache",
                   "ShaderCache", "DawnGraphiteCache", "DawnWebGPUCache")
    try:
        profiles = [p for p in user_data.iterdir() if p.is_dir()
                    and (p.name == "Default" or p.name.startswith("Profile")
                         or p.name.startswith("Guest"))]
    except OSError:
        return out
    profiles.append(user_data)  # browser-level caches (ShaderCache etc.)
    for prof in profiles:
        for name in cache_names:
            d = prof / name
            if d.is_dir():
                out.append(str(d))
        sw = prof / "Service Worker" / "CacheStorage"
        if sw.is_dir():
            out.append(str(sw))
    return out


def build_clean_rules() -> list[CleanRule]:
    la, ra, win = _localappdata(), _appdata(), _windir()
    home = Path.home()

    rules: list[CleanRule] = [
        _DirContentsRule(
            "user_temp", "User temp folder",
            "Contents of your %TEMP% folder. Files in use are skipped.",
            lambda: [_env("TEMP") or str(la / "Temp")],
        ),
        _DirContentsRule(
            "system_temp", "System temp folder",
            r"Contents of C:\Windows\Temp. Needs an elevated (admin) run.",
            lambda: [str(win / "Temp")], needs_admin=True,
        ),
        _DirContentsRule(
            "thumb_cache", "Thumbnail & icon cache",
            "Explorer thumbnail/icon cache databases. Windows rebuilds them; "
            "locked ones are skipped (sign out to release them).",
            lambda: [str(la / "Microsoft" / "Windows" / "Explorer")],
            patterns=("thumbcache_*.db", "iconcache_*.db"),
        ),
        _DirContentsRule(
            "wu_cache", "Windows Update download cache",
            r"C:\Windows\SoftwareDistribution\Download — already-installed "
            "update payloads. Needs admin; re-downloaded if ever needed.",
            lambda: [str(win / "SoftwareDistribution" / "Download")],
            needs_admin=True,
        ),
        _DirContentsRule(
            "crash_dumps", "Crash dumps",
            "Per-user crash dumps (%LOCALAPPDATA%\\CrashDumps) and system "
            "minidumps (needs admin for the latter).",
            lambda: [str(la / "CrashDumps"), str(win / "Minidump")],
        ),
        _DirContentsRule(
            "chrome_cache", "Chrome cache",
            "Google Chrome browser cache (all profiles). Cache only — "
            "cookies, passwords and history are never touched. Close Chrome first.",
            lambda: _chromium_cache_dirs(la / "Google" / "Chrome" / "User Data"),
        ),
        _DirContentsRule(
            "edge_cache", "Edge cache",
            "Microsoft Edge browser cache (all profiles). Cache only. "
            "Close Edge first.",
            lambda: _chromium_cache_dirs(la / "Microsoft" / "Edge" / "User Data"),
        ),
        _DirContentsRule(
            "firefox_cache", "Firefox cache",
            "Firefox cache2 folders for every profile. Cache only.",
            lambda: [str(p / "cache2") for p in
                     (la / "Mozilla" / "Firefox" / "Profiles").glob("*")
                     if (p / "cache2").is_dir()]
            if (la / "Mozilla" / "Firefox" / "Profiles").is_dir() else [],
        ),
        _DirContentsRule(
            "teams_cache", "Microsoft Teams cache",
            "Classic and new Teams caches. Close Teams first.",
            lambda: [str(d) for d in [
                ra / "Microsoft" / "Teams" / "Cache",
                ra / "Microsoft" / "Teams" / "Code Cache",
                ra / "Microsoft" / "Teams" / "GPUCache",
                ra / "Microsoft" / "Teams" / "Service Worker" / "CacheStorage",
            ] if d.is_dir()] + [
                str(p) for pkg in la.joinpath("Packages").glob("MSTeams_*")
                for p in [pkg / "LocalCache"] if p.is_dir()
            ],
        ),
        _DirContentsRule(
            "slack_cache", "Slack cache",
            "Slack desktop app caches. Close Slack first.",
            lambda: [str(d) for d in [
                ra / "Slack" / "Cache",
                ra / "Slack" / "Code Cache",
                ra / "Slack" / "GPUCache",
                ra / "Slack" / "Service Worker" / "CacheStorage",
            ] if d.is_dir()],
        ),
        _DirContentsRule(
            "discord_cache", "Discord cache",
            "Discord desktop app caches. Close Discord first.",
            lambda: [str(d) for d in [
                ra / "discord" / "Cache",
                ra / "discord" / "Code Cache",
                ra / "discord" / "GPUCache",
            ] if d.is_dir()],
        ),
        _DirContentsRule(
            "pip_cache", "pip cache",
            "Python package download cache. Re-downloaded on demand.",
            lambda: [str(la / "pip" / "cache")],
        ),
        _DirContentsRule(
            "npm_cache", "npm cache",
            "Node package cache (%LOCALAPPDATA%\\npm-cache). Re-downloaded "
            "on demand.",
            lambda: [str(la / "npm-cache")],
        ),
        _DirContentsRule(
            "nuget_cache", "NuGet HTTP/temp cache",
            "NuGet v3-cache and http-cache. The packages folder itself is "
            "left alone.",
            lambda: [str(d) for d in [
                la / "NuGet" / "v3-cache",
                la / "NuGet" / "http-cache",
                la / "NuGet" / "Cache",
                home / ".nuget" / "http-cache",
            ] if d.is_dir()],
        ),
        _DirContentsRule(
            "gradle_cache", "Gradle caches",
            "~/.gradle/caches — build/dependency caches, rebuilt on next "
            "build. Close IDEs/builds first.",
            lambda: [str(home / ".gradle" / "caches")],
        ),
        _DirContentsRule(
            "maven_cache", "Maven local repository",
            "~/.m2/repository — downloaded artifacts, re-fetched on next "
            "build (can be large downloads).",
            lambda: [str(home / ".m2" / "repository")],
        ),
        _DirContentsRule(
            "vscode_cache", "VS Code caches",
            "VS Code Cache/CachedData/GPUCache and cached extension VSIXs. "
            "Settings and extensions are untouched. Close VS Code first.",
            lambda: [str(d) for d in [
                ra / "Code" / "Cache",
                ra / "Code" / "CachedData",
                ra / "Code" / "Code Cache",
                ra / "Code" / "GPUCache",
                ra / "Code" / "CachedExtensionVSIXs",
            ] if d.is_dir()],
        ),
        _PycacheRule(),
    ]
    return rules


@dataclass
class RuleAnalysis:
    rule_key: str
    items: list[tuple[str, int]] = field(default_factory=list)  # (path, size)

    @property
    def total(self) -> int:
        return sum(s for _, s in self.items)


class CleanAnalyzeWorker(QThread):
    progress = Signal(str)
    done = Signal(object)     # dict[rule_key, RuleAnalysis]
    failed = Signal(str)

    def __init__(self, rules: list[CleanRule], scan_root: str | None, parent=None):
        super().__init__(parent)
        self.rules = rules
        self.scan_root = scan_root
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        try:
            results: dict[str, RuleAnalysis] = {}
            for rule in self.rules:
                if self._cancel:
                    return
                self.progress.emit(f"Analyzing: {rule.name} …")
                ra = RuleAnalysis(rule.key)
                for target in rule.targets(self.scan_root):
                    if self._cancel:
                        return
                    if is_protected_path(target):
                        continue
                    try:
                        if os.path.isdir(target):
                            size = _dir_size_quick(target)
                        else:
                            size = os.path.getsize(target)
                    except OSError:
                        continue
                    ra.items.append((target, size))
                results[rule.key] = ra
            self.done.emit(results)
        except Exception:
            self.failed.emit(traceback.format_exc())


class CleanDeleteWorker(QThread):
    progress = Signal(int, int, str)
    done = Signal(object)     # DeleteOutcome
    failed = Signal(str)

    def __init__(self, items: list[tuple[str, int]], allow_permanent: bool,
                 parent=None):
        super().__init__(parent)
        self.items = items
        self.allow_permanent = allow_permanent

    def run(self):
        try:
            conn = open_db()
            outcome = DeleteOutcome()
            total = len(self.items)
            for i, (path, _size) in enumerate(self.items, 1):
                delete_path(path, conn, "cleaner", outcome, self.allow_permanent)
                if i % 5 == 0 or i == total:
                    self.progress.emit(i, total, path)
            conn.close()
            self.done.emit(outcome)
        except Exception:
            self.failed.emit(traceback.format_exc())


# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------

class NumericItem(QTableWidgetItem):
    """Table item that sorts by a numeric key instead of its display text."""

    def __init__(self, text: str, key: float):
        super().__init__(text)
        self._key = key

    def __lt__(self, other):
        if isinstance(other, NumericItem):
            return self._key < other._key
        return super().__lt__(other)


def reveal_in_explorer(path: str) -> None:
    if os.path.exists(path):
        subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])


def confirm_delete(parent: QWidget, title: str, lines: list[str],
                   total_bytes: int, count: int) -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setIcon(QMessageBox.Warning)
    method = ("Recycle Bin (restorable)" if HAVE_SEND2TRASH
              else "PERMANENT DELETE — send2trash is NOT installed!")
    box.setText(
        f"Delete {count} item(s), about {human_size(total_bytes)}?\n"
        f"Destination: {method}"
    )
    preview = "\n".join(lines[:25])
    if len(lines) > 25:
        preview += f"\n… and {len(lines) - 25} more"
    box.setDetailedText(preview)
    box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
    box.setDefaultButton(QMessageBox.No)
    return box.exec() == QMessageBox.Yes


def outcome_report(parent: QWidget, outcome: DeleteOutcome, title: str) -> None:
    msg = (f"Deleted {len(outcome.deleted)} item(s), "
           f"freed about {human_size(outcome.bytes_freed)}.")
    if outcome.skipped:
        msg += f"\nSkipped {len(outcome.skipped)} item(s) (locked/protected)."
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setIcon(QMessageBox.Information)
    box.setText(msg)
    if outcome.skipped:
        box.setDetailedText("\n".join(f"{p} — {r}" for p, r in outcome.skipped[:200]))
    box.exec()


# ---------------------------------------------------------------------------
# Scan tab
# ---------------------------------------------------------------------------

class ScanTab(QWidget):
    scan_finished = Signal(object)   # ScanResult

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker: ScanWorker | None = None
        self.result: ScanResult | None = None
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)

        row = QHBoxLayout()
        self.path_edit = QLineEdit(str(Path.home()))
        self.path_edit.setPlaceholderText("Folder or drive to scan…")
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        self.scan_btn = QPushButton("Start scan")
        self.scan_btn.setDefault(True)
        self.scan_btn.clicked.connect(self._toggle_scan)
        row.addWidget(QLabel("Target:"))
        row.addWidget(self.path_edit, 1)
        row.addWidget(browse)
        row.addWidget(self.scan_btn)
        layout.addLayout(row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.status_label = QLabel(
            "Read-only scan. Junctions/symlinks and OneDrive placeholders are "
            "skipped, so nothing gets double-counted or force-downloaded."
        )
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        grid_box = QGroupBox("Results")
        grid = QGridLayout(grid_box)
        self._stat_labels: dict[str, QLabel] = {}
        stats = [
            ("files", "Files"), ("dirs", "Folders"), ("bytes", "Total size"),
            ("errors", "Errors (access denied etc.)"),
            ("links", "Skipped links/junctions"),
            ("placeholders", "Skipped cloud placeholders"),
            ("duration", "Scan time"),
        ]
        for i, (key, label) in enumerate(stats):
            grid.addWidget(QLabel(label + ":"), i // 2, (i % 2) * 2)
            val = QLabel("—")
            val.setStyleSheet("font-weight: bold;")
            grid.addWidget(val, i // 2, (i % 2) * 2 + 1)
            self._stat_labels[key] = val
        layout.addWidget(grid_box)

        age_box = QGroupBox("Archive candidates (untouched files)")
        age_grid = QGridLayout(age_box)
        self._age_labels: dict[str, QLabel] = {}
        for i, (key, label) in enumerate(
            [("1y", "Older than 1 year"), ("2y", "Older than 2 years"),
             ("5y", "Older than 5 years")]
        ):
            age_grid.addWidget(QLabel(label + ":"), i, 0)
            val = QLabel("—")
            val.setStyleSheet("font-weight: bold;")
            age_grid.addWidget(val, i, 1)
            self._age_labels[key] = val
        layout.addWidget(age_box)

        tip = QLabel(
            "Tip: start with your user folder (C:\\Users\\<you>) rather than "
            "all of C:\\ — that's where most reclaimable space lives, and it "
            "avoids access-denied noise from system folders."
        )
        tip.setWordWrap(True)
        tip.setStyleSheet("color: gray;")
        layout.addWidget(tip)
        layout.addStretch(1)

    def _browse(self):
        d = QFileDialog.getExistingDirectory(self, "Pick a folder or drive",
                                             self.path_edit.text())
        if d:
            self.path_edit.setText(os.path.normpath(d))

    def _toggle_scan(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.scan_btn.setEnabled(False)
            self.scan_btn.setText("Stopping…")
            return
        root = self.path_edit.text().strip().strip('"')
        if not root or not os.path.isdir(root):
            QMessageBox.warning(self, APP_NAME, "Pick an existing folder or drive.")
            return
        self.progress.setVisible(True)
        self.scan_btn.setText("Stop")
        self.status_label.setText("Scanning…")
        self.worker = ScanWorker(root)
        self.worker.progress.connect(self._on_progress)
        self.worker.done.connect(self._on_done)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_progress(self, files: int, nbytes: int, current: str):
        self.status_label.setText(
            f"Scanning… {files:,} files, {human_size(nbytes)} — {current}"
        )

    def _on_done(self, res: ScanResult):
        self.result = res
        self.progress.setVisible(False)
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Start scan")
        self.status_label.setText(
            f"Scan of {res.root} finished in {res.duration:.1f}s."
        )
        sl = self._stat_labels
        sl["files"].setText(f"{len(res.files):,}")
        sl["dirs"].setText(f"{res.dir_count:,}")
        sl["bytes"].setText(human_size(res.total_bytes))
        sl["errors"].setText(f"{res.error_count:,}")
        sl["links"].setText(f"{res.skipped_links:,}")
        sl["placeholders"].setText(f"{res.skipped_placeholders:,}")
        sl["duration"].setText(f"{res.duration:.1f} s")
        for key, (cnt, byt) in (("1y", res.age_1y), ("2y", res.age_2y),
                                ("5y", res.age_5y)):
            self._age_labels[key].setText(f"{cnt:,} files, {human_size(byt)}")
        self.scan_finished.emit(res)

    def _on_failed(self, tb: str):
        self.progress.setVisible(False)
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Start scan")
        QMessageBox.critical(self, APP_NAME, f"Scan failed:\n{tb}")


# ---------------------------------------------------------------------------
# Largest Files tab
# ---------------------------------------------------------------------------

class LargestTab(QWidget):
    TOP_N = 500

    def __init__(self, parent=None):
        super().__init__(parent)
        self._files: list[FileEntry] = []
        layout = QVBoxLayout(self)

        self.info = QLabel("Run a scan first — the top 500 largest files will "
                           "show up here.")
        layout.addWidget(self.info)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Size", "Modified", "Age", "Path"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        self.table.doubleClicked.connect(lambda _i: self._reveal())
        layout.addWidget(self.table, 1)

        btns = QHBoxLayout()
        reveal = QPushButton("Reveal in Explorer")
        reveal.clicked.connect(self._reveal)
        delete = QPushButton("Delete to Recycle Bin")
        delete.clicked.connect(self._delete)
        btns.addWidget(reveal)
        btns.addWidget(delete)
        btns.addStretch(1)
        layout.addLayout(btns)

    def set_result(self, res: ScanResult):
        self._files = sorted(res.files, key=lambda f: f.size,
                             reverse=True)[: self.TOP_N]
        self.info.setText(
            f"Top {len(self._files)} largest files in {res.root} "
            f"({human_size(sum(f.size for f in self._files))} combined)."
        )
        t = self.table
        t.setSortingEnabled(False)
        t.setRowCount(len(self._files))
        for row, fe in enumerate(self._files):
            t.setItem(row, 0, NumericItem(human_size(fe.size), fe.size))
            t.setItem(row, 1, NumericItem(fmt_mtime(fe.mtime), fe.mtime))
            t.setItem(row, 2, NumericItem(human_age(fe.mtime), -fe.mtime))
            path_item = QTableWidgetItem(fe.path)
            path_item.setToolTip(fe.path)
            t.setItem(row, 3, path_item)
        t.setSortingEnabled(True)
        t.sortItems(0, Qt.DescendingOrder)

    def _selected_paths(self) -> list[str]:
        rows = sorted({i.row() for i in self.table.selectedIndexes()})
        return [self.table.item(r, 3).text() for r in rows]

    def _menu(self, pos):
        if not self._selected_paths():
            return
        menu = QMenu(self)
        menu.addAction("Reveal in Explorer", self._reveal)
        menu.addAction("Delete to Recycle Bin", self._delete)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _reveal(self):
        paths = self._selected_paths()
        if paths:
            reveal_in_explorer(paths[0])

    def _delete(self):
        paths = self._selected_paths()
        if not paths:
            return
        sizes = {}
        for p in paths:
            try:
                sizes[p] = os.path.getsize(p)
            except OSError:
                sizes[p] = 0
        if not confirm_delete(self, "Delete files", paths,
                              sum(sizes.values()), len(paths)):
            return
        conn = open_db()
        outcome = DeleteOutcome()
        for p in paths:
            delete_path(p, conn, "largest", outcome, allow_permanent=False)
        conn.close()
        deleted = {p for p, _ in outcome.deleted}
        for row in range(self.table.rowCount() - 1, -1, -1):
            if self.table.item(row, 3).text() in deleted:
                self.table.removeRow(row)
        outcome_report(self, outcome, "Delete files")


# ---------------------------------------------------------------------------
# File Types tab
# ---------------------------------------------------------------------------

class TypesTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        self.info = QLabel("Run a scan first — the breakdown by category and "
                           "extension will show up here.")
        layout.addWidget(self.info)

        splitter = QSplitter(Qt.Horizontal)

        self.cat_table = QTableWidget(0, 4)
        self.cat_table.setHorizontalHeaderLabels(
            ["Category", "Files", "Size", "% of total"])
        self.ext_table = QTableWidget(0, 5)
        self.ext_table.setHorizontalHeaderLabels(
            ["Extension", "Category", "Files", "Size", "% of total"])
        for t in (self.cat_table, self.ext_table):
            t.setEditTriggers(QAbstractItemView.NoEditTriggers)
            t.setSelectionBehavior(QAbstractItemView.SelectRows)
            t.setSortingEnabled(True)
            t.verticalHeader().setVisible(False)
            t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        splitter.addWidget(self._boxed("By category", self.cat_table))
        splitter.addWidget(self._boxed("By extension (top 200)", self.ext_table))
        layout.addWidget(splitter, 1)

    @staticmethod
    def _boxed(title: str, widget: QWidget) -> QGroupBox:
        box = QGroupBox(title)
        lay = QVBoxLayout(box)
        lay.addWidget(widget)
        return box

    def set_result(self, res: ScanResult):
        total = max(1, res.total_bytes)
        by_cat: dict[str, list[int]] = {}
        by_ext: dict[str, list[int]] = {}
        for fe in res.files:
            ext = fe.ext
            cat = category_for(ext)
            c = by_cat.setdefault(cat, [0, 0])
            c[0] += 1
            c[1] += fe.size
            e = by_ext.setdefault(ext or "(none)", [0, 0])
            e[0] += 1
            e[1] += fe.size

        self.info.setText(
            f"{len(res.files):,} files, {human_size(res.total_bytes)} in "
            f"{res.root}."
        )

        t = self.cat_table
        t.setSortingEnabled(False)
        rows = sorted(by_cat.items(), key=lambda kv: kv[1][1], reverse=True)
        t.setRowCount(len(rows))
        for i, (cat, (cnt, byt)) in enumerate(rows):
            t.setItem(i, 0, QTableWidgetItem(cat))
            t.setItem(i, 1, NumericItem(f"{cnt:,}", cnt))
            t.setItem(i, 2, NumericItem(human_size(byt), byt))
            t.setItem(i, 3, NumericItem(f"{100 * byt / total:.1f}%", byt))
        t.setSortingEnabled(True)
        t.sortItems(2, Qt.DescendingOrder)

        t = self.ext_table
        t.setSortingEnabled(False)
        rows = sorted(by_ext.items(), key=lambda kv: kv[1][1], reverse=True)[:200]
        t.setRowCount(len(rows))
        for i, (ext, (cnt, byt)) in enumerate(rows):
            t.setItem(i, 0, QTableWidgetItem(ext if ext == "(none)" else "." + ext))
            t.setItem(i, 1, QTableWidgetItem(
                category_for(ext) if ext != "(none)" else "Other"))
            t.setItem(i, 2, NumericItem(f"{cnt:,}", cnt))
            t.setItem(i, 3, NumericItem(human_size(byt), byt))
            t.setItem(i, 4, NumericItem(f"{100 * byt / total:.1f}%", byt))
        t.setSortingEnabled(True)
        t.sortItems(3, Qt.DescendingOrder)


# ---------------------------------------------------------------------------
# Duplicates tab
# ---------------------------------------------------------------------------

class DuplicatesTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._scan: ScanResult | None = None
        self.worker: DupWorker | None = None
        self._groups: list[list[FileEntry]] = []
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)

        row = QHBoxLayout()
        row.addWidget(QLabel("Min file size:"))
        self.min_size = QSpinBox()
        self.min_size.setRange(0, 100_000)
        self.min_size.setValue(1)
        self.min_size.setSuffix(" MB")
        self.min_size.setToolTip(
            "Raise to 10–50 MB for a first pass — clear the big wins first.")
        row.addWidget(self.min_size)
        self.find_btn = QPushButton("Find duplicates")
        self.find_btn.clicked.connect(self._toggle)
        row.addWidget(self.find_btn)
        row.addStretch(1)
        row.addWidget(QLabel("Auto-select (keep):"))
        for label, rule in (("Newest", "newest"), ("Oldest", "oldest"),
                            ("Shortest path", "shortest")):
            b = QPushButton(label)
            b.clicked.connect(lambda _c=False, r=rule: self._auto_select(r))
            row.addWidget(b)
        layout.addLayout(row)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.info = QLabel(
            "Content-based detection (never name-based): size grouping → "
            "quick hash (first+last 16 KB) → full streamed "
            f"{'XXH3' if HASH_ALGO.startswith('xxh') else 'BLAKE2b'} hash, "
            "cached in SQLite so re-runs are near-instant. Run a scan first."
        )
        self.info.setWordWrap(True)
        layout.addWidget(self.info)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["File", "Size", "Modified", "Age"])
        self.tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        layout.addWidget(self.tree, 1)

        btns = QHBoxLayout()
        self.summary = QLabel("")
        btns.addWidget(self.summary, 1)
        self.delete_btn = QPushButton("Delete checked to Recycle Bin")
        self.delete_btn.clicked.connect(self._delete_checked)
        self.delete_btn.setEnabled(False)
        btns.addWidget(self.delete_btn)
        layout.addLayout(btns)

    def set_result(self, res: ScanResult):
        self._scan = res
        self.info.setText(
            f"Scan loaded: {len(res.files):,} files in {res.root}. "
            "Click Find duplicates."
        )

    def _toggle(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.find_btn.setEnabled(False)
            self.find_btn.setText("Stopping…")
            return
        if not self._scan:
            QMessageBox.information(self, APP_NAME, "Run a scan first (Scan tab).")
            return
        self.tree.clear()
        self._groups = []
        self.delete_btn.setEnabled(False)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        self.find_btn.setText("Stop")
        self.worker = DupWorker(self._scan.files,
                                self.min_size.value() * 1024 * 1024)
        self.worker.progress.connect(self._on_progress)
        self.worker.done.connect(self._on_done)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_progress(self, stage: str, done: int, total: int):
        if total > 0:
            self.progress.setRange(0, total)
            self.progress.setValue(done)
        self.info.setText(f"{stage} — {done:,}/{total:,}")

    def _on_failed(self, tb: str):
        self._reset_buttons()
        QMessageBox.critical(self, APP_NAME, f"Duplicate scan failed:\n{tb}")

    def _reset_buttons(self):
        self.progress.setVisible(False)
        self.find_btn.setEnabled(True)
        self.find_btn.setText("Find duplicates")

    def _on_done(self, groups: list[list[FileEntry]]):
        self._reset_buttons()
        self._groups = groups
        self.tree.clear()
        wasted = 0
        for gi, group in enumerate(groups, 1):
            size = group[0].size
            wasted_here = size * (len(group) - 1)
            wasted += wasted_here
            top = QTreeWidgetItem([
                f"Group {gi} — {len(group)} copies × {human_size(size)}"
                f"  (reclaimable {human_size(wasted_here)})", "", "", ""])
            top.setFlags(top.flags() & ~Qt.ItemIsSelectable)
            font = top.font(0)
            font.setBold(True)
            top.setFont(0, font)
            for fe in sorted(group, key=lambda f: f.path.lower()):
                child = QTreeWidgetItem([fe.path, human_size(fe.size),
                                         fmt_mtime(fe.mtime), human_age(fe.mtime)])
                child.setFlags(child.flags() | Qt.ItemIsUserCheckable)
                child.setCheckState(0, Qt.Unchecked)
                child.setData(0, Qt.UserRole, fe)
                child.setToolTip(0, fe.path)
                top.addChild(child)
            self.tree.addTopLevelItem(top)
            top.setExpanded(gi <= 20)
        self.delete_btn.setEnabled(bool(groups))
        self.summary.setText(
            f"{len(groups)} duplicate group(s), "
            f"{human_size(wasted)} reclaimable (keeping one copy per group)."
        )
        self.info.setText(
            "Check the copies to remove — one file per group always survives. "
            "Use the auto-select buttons to pick for you."
            if groups else "No duplicates found at this minimum size."
        )

    def _auto_select(self, keep_rule: str):
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            children = [top.child(j) for j in range(top.childCount())]
            entries = [(c, c.data(0, Qt.UserRole)) for c in children]
            if not entries:
                continue
            if keep_rule == "newest":
                keeper = max(entries, key=lambda ce: ce[1].mtime)[0]
            elif keep_rule == "oldest":
                keeper = min(entries, key=lambda ce: ce[1].mtime)[0]
            else:  # shortest path
                keeper = min(entries, key=lambda ce: (len(ce[1].path),
                                                      ce[1].path.lower()))[0]
            for c in children:
                c.setCheckState(0, Qt.Unchecked if c is keeper else Qt.Checked)

    def _menu(self, pos):
        item = self.tree.itemAt(pos)
        if item is None or item.data(0, Qt.UserRole) is None:
            return
        fe: FileEntry = item.data(0, Qt.UserRole)
        menu = QMenu(self)
        menu.addAction("Reveal in Explorer",
                       lambda: reveal_in_explorer(fe.path))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _delete_checked(self):
        checked: list[tuple[QTreeWidgetItem, FileEntry]] = []
        fully_checked_groups: list[str] = []
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            children = [top.child(j) for j in range(top.childCount())]
            group_checked = [c for c in children
                             if c.checkState(0) == Qt.Checked]
            if children and len(group_checked) == len(children):
                fully_checked_groups.append(top.text(0).split(" — ")[0])
                continue
            checked.extend((c, c.data(0, Qt.UserRole)) for c in group_checked)

        if fully_checked_groups:
            QMessageBox.warning(
                self, APP_NAME,
                "Refusing to delete every copy in: "
                + ", ".join(fully_checked_groups[:10])
                + ("…" if len(fully_checked_groups) > 10 else "")
                + "\n\nLeave at least one copy unchecked in each group — "
                  "one file always survives.")
            if not checked:
                return

        if not checked:
            QMessageBox.information(self, APP_NAME,
                                    "Nothing checked. Check the copies to "
                                    "remove, or use an auto-select button.")
            return

        total = sum(fe.size for _, fe in checked)
        if not confirm_delete(self, "Delete duplicates",
                              [fe.path for _, fe in checked], total,
                              len(checked)):
            return

        conn = open_db()
        outcome = DeleteOutcome()
        for _item, fe in checked:
            delete_path(fe.path, conn, "duplicates", outcome,
                        allow_permanent=False)
        conn.close()

        deleted = {p for p, _ in outcome.deleted}
        for i in range(self.tree.topLevelItemCount() - 1, -1, -1):
            top = self.tree.topLevelItem(i)
            for j in range(top.childCount() - 1, -1, -1):
                child = top.child(j)
                fe = child.data(0, Qt.UserRole)
                if fe and fe.path in deleted:
                    top.removeChild(child)
            if top.childCount() <= 1:
                self.tree.takeTopLevelItem(i)
        outcome_report(self, outcome, "Delete duplicates")


# ---------------------------------------------------------------------------
# Cleaner tab
# ---------------------------------------------------------------------------

class CleanerTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.rules = build_clean_rules()
        self.analysis: dict[str, RuleAnalysis] = {}
        self._scan_root: str | None = None
        self.analyze_worker: CleanAnalyzeWorker | None = None
        self.delete_worker: CleanDeleteWorker | None = None
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)

        head = QLabel(
            "Rule-based cleaning, always dry-run first: check rules, click "
            "Analyze, read the reclaimable sizes, then Clean. Everything goes "
            "to the Recycle Bin and is journaled."
        )
        head.setWordWrap(True)
        layout.addWidget(head)

        if not is_admin():
            admin_note = QLabel(
                "⚠ Not elevated — rules marked (admin) will mostly be skipped. "
                "Run PowerShell as administrator for those."
            )
            admin_note.setStyleSheet("color: #b58900;")
            layout.addWidget(admin_note)

        self.table = QTableWidget(len(self.rules), 4)
        self.table.setHorizontalHeaderLabels(
            ["Rule", "Items", "Reclaimable", "Details"])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        for row, rule in enumerate(self.rules):
            name = rule.name + (" (admin)" if rule.needs_admin else "")
            item = QTableWidgetItem(name)
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(Qt.Unchecked)
            item.setToolTip(rule.description)
            self.table.setItem(row, 0, item)
            self.table.setItem(row, 1, QTableWidgetItem("—"))
            self.table.setItem(row, 2, QTableWidgetItem("—"))
            detail = QTableWidgetItem(rule.description)
            detail.setToolTip(rule.description)
            self.table.setItem(row, 3, detail)
        layout.addWidget(self.table, 1)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        btns = QHBoxLayout()
        self.status = QLabel("")
        btns.addWidget(self.status, 1)
        sel_all = QPushButton("Check all")
        sel_all.clicked.connect(lambda: self._check_all(True))
        sel_none = QPushButton("Uncheck all")
        sel_none.clicked.connect(lambda: self._check_all(False))
        self.analyze_btn = QPushButton("Analyze (dry-run)")
        self.analyze_btn.clicked.connect(self._analyze)
        self.clean_btn = QPushButton("Clean…")
        self.clean_btn.setEnabled(False)
        self.clean_btn.clicked.connect(self._clean)
        for b in (sel_all, sel_none, self.analyze_btn, self.clean_btn):
            btns.addWidget(b)
        layout.addLayout(btns)

    def set_scan_root(self, root: str):
        self._scan_root = root

    def _check_all(self, state: bool):
        for row in range(self.table.rowCount()):
            self.table.item(row, 0).setCheckState(
                Qt.Checked if state else Qt.Unchecked)

    def _checked_rules(self) -> list[CleanRule]:
        out = []
        for row, rule in enumerate(self.rules):
            if self.table.item(row, 0).checkState() == Qt.Checked:
                out.append(rule)
        return out

    def _analyze(self):
        rules = self._checked_rules()
        if not rules:
            QMessageBox.information(self, APP_NAME,
                                    "Check at least one rule first.")
            return
        self.analyze_btn.setEnabled(False)
        self.clean_btn.setEnabled(False)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        self.analyze_worker = CleanAnalyzeWorker(rules, self._scan_root)
        self.analyze_worker.progress.connect(self.status.setText)
        self.analyze_worker.done.connect(self._on_analyzed)
        self.analyze_worker.failed.connect(self._on_failed)
        self.analyze_worker.start()

    def _on_analyzed(self, results: dict[str, RuleAnalysis]):
        self.analysis.update(results)
        self.progress.setVisible(False)
        self.analyze_btn.setEnabled(True)
        total = 0
        for row, rule in enumerate(self.rules):
            ra = results.get(rule.key)
            if ra is None:
                continue
            self.table.item(row, 1).setText(f"{len(ra.items):,}")
            self.table.item(row, 2).setText(human_size(ra.total))
            total += ra.total
        self.status.setText(
            f"Dry-run done: about {human_size(total)} reclaimable from the "
            "checked rules. Nothing has been deleted."
        )
        self.clean_btn.setEnabled(total >= 0 and any(
            results.get(r.key) and results[r.key].items
            for r in self._checked_rules()))

    def _on_failed(self, tb: str):
        self.progress.setVisible(False)
        self.analyze_btn.setEnabled(True)
        QMessageBox.critical(self, APP_NAME, f"Cleaner failed:\n{tb}")

    def _clean(self):
        items: list[tuple[str, int]] = []
        stale: list[str] = []
        for rule in self._checked_rules():
            ra = self.analysis.get(rule.key)
            if ra is None:
                stale.append(rule.name)
                continue
            items.extend(ra.items)
        if stale:
            QMessageBox.information(
                self, APP_NAME,
                "These rules were checked after the last Analyze:\n- "
                + "\n- ".join(stale) + "\n\nRun Analyze again first.")
            return
        if not items:
            QMessageBox.information(self, APP_NAME, "Nothing to clean.")
            return
        total = sum(s for _, s in items)
        if not confirm_delete(self, "Clean caches", [p for p, _ in items],
                              total, len(items)):
            return
        allow_permanent = False
        if not HAVE_SEND2TRASH:
            answer = QMessageBox.warning(
                self, APP_NAME,
                "send2trash is NOT installed — deletion would be PERMANENT "
                "and unrecoverable.\n\npip install send2trash\n\n"
                "Delete permanently anyway?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                return
            allow_permanent = True
        self.clean_btn.setEnabled(False)
        self.analyze_btn.setEnabled(False)
        self.progress.setVisible(True)
        self.progress.setRange(0, len(items))
        self.delete_worker = CleanDeleteWorker(items, allow_permanent)
        self.delete_worker.progress.connect(self._on_delete_progress)
        self.delete_worker.done.connect(self._on_cleaned)
        self.delete_worker.failed.connect(self._on_failed)
        self.delete_worker.start()

    def _on_delete_progress(self, done: int, total: int, path: str):
        self.progress.setValue(done)
        self.status.setText(f"Cleaning {done:,}/{total:,} — {path}")

    def _on_cleaned(self, outcome: DeleteOutcome):
        self.progress.setVisible(False)
        self.analyze_btn.setEnabled(True)
        self.status.setText(
            f"Cleaned: {human_size(outcome.bytes_freed)} freed, "
            f"{len(outcome.skipped)} item(s) skipped. Re-run Analyze for "
            "fresh numbers."
        )
        # Analysis is stale now.
        self.analysis.clear()
        for row in range(self.table.rowCount()):
            self.table.item(row, 1).setText("—")
            self.table.item(row, 2).setText("—")
        outcome_report(self, outcome, "Clean caches")


# ---------------------------------------------------------------------------
# Main window
# ---------------------------------------------------------------------------

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(
            f"{APP_NAME} {APP_VERSION} — personal storage manager"
            + ("  [Administrator]" if is_admin() else "")
        )
        self.resize(1100, 720)

        tabs = QTabWidget()
        self.scan_tab = ScanTab()
        self.largest_tab = LargestTab()
        self.types_tab = TypesTab()
        self.dup_tab = DuplicatesTab()
        self.cleaner_tab = CleanerTab()
        tabs.addTab(self.scan_tab, "Scan")
        tabs.addTab(self.largest_tab, "Largest Files")
        tabs.addTab(self.types_tab, "File Types")
        tabs.addTab(self.dup_tab, "Duplicates")
        tabs.addTab(self.cleaner_tab, "Cleaner")
        self.setCentralWidget(tabs)

        self.scan_tab.scan_finished.connect(self._on_scan)

        sb = self.statusBar()
        parts = [f"Journal & hash cache: {DB_PATH}"]
        if not HAVE_SEND2TRASH:
            parts.append("⚠ send2trash NOT installed — only permanent "
                         "deletion possible! pip install send2trash")
        if HASH_ALGO != "xxh3_128":
            parts.append("xxhash not installed — using slower BLAKE2b "
                         "(pip install xxhash)")
        sb.showMessage("   |   ".join(parts))

        if not HAVE_SEND2TRASH:
            QTimer.singleShot(400, self._warn_no_send2trash)

    def _warn_no_send2trash(self):
        QMessageBox.warning(
            self, APP_NAME,
            "send2trash is not installed.\n\nWithout it, DiskPilot can only "
            "delete PERMANENTLY (no Recycle Bin, no undo). Strongly "
            "recommended:\n\n    pip install send2trash",
        )

    def _on_scan(self, res: ScanResult):
        self.largest_tab.set_result(res)
        self.types_tab.set_result(res)
        self.dup_tab.set_result(res)
        self.cleaner_tab.set_scan_root(res.root)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
