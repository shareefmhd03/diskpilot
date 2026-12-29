# DiskPilot — Personal Windows Storage Manager

One offline desktop app that combines a **disk analyzer**, a **content-based
duplicate finder**, and a **cache cleaner**. Built for personal use: no
telemetry, no network calls, no accounts — your data never leaves your machine.

## Features

- **Scan tab** — pick any folder or drive; fast read-only scan (skips
  junctions/symlinks and OneDrive placeholders, so nothing gets double-counted
  or force-downloaded). Shows totals, error count, and file-age buckets
  (files untouched for 1/2/5+ years = archive candidates).
- **Largest Files** — top 500 space hogs, sortable, reveal in Explorer,
  delete to Recycle Bin.
- **File Types** — breakdown by category (Video, Images, Documents, Code,
  Disk/VM images…) and by extension, with % of total.
- **Duplicates** — true content-based detection, never name-based. Pipeline:
  size grouping → quick hash (first+last 16 KB) → full streamed hash (XXH3,
  cached in SQLite so re-runs are near-instant). Auto-select rules (keep
  newest / oldest / shortest path). The app refuses to delete every copy in a
  group — one file always survives.
- **Cleaner** — rule-based, always dry-run first. Windows temp, thumbnail
  cache, Windows Update download cache, crash dumps, Chrome/Edge/Firefox
  caches (cache only — cookies/passwords/history are never touched),
  Teams/Slack/Discord caches, pip/npm/NuGet/Gradle/Maven caches, VS Code
  caches, and `__pycache__` sweeps under your scanned folder.

## Safety layer (applies everywhere)

- All deletions go to the Recycle Bin (`send2trash`), restorable.
- Preview + confirmation dialog before anything is removed.
- Protected system paths (`C:\Windows`, `Program Files`, drive roots, …) are
  hard-blocked.
- Locked/in-use files are skipped, never crash the run.
- Every deletion is logged to a local SQLite journal
  (`%LOCALAPPDATA%\DiskPilot\diskpilot.db`).

## Run it

```powershell
# Python 3.10+ recommended
pip install -r requirements.txt
python diskpilot.py
```

`xxhash` is optional (falls back to BLAKE2b, just slower). `send2trash` is
strongly recommended — without it only permanent deletion is possible and the
app warns you loudly.

Some cleaner rules (System temp, Windows Update cache) need an elevated
terminal: right-click PowerShell → Run as administrator → `python diskpilot.py`.

## Build a single .exe

```powershell
pip install pyinstaller
pyinstaller --onefile --windowed --name DiskPilot diskpilot.py
# result: dist\DiskPilot.exe
```

Windows SmartScreen may warn on first run of an unsigned exe — click
"More info → Run anyway" (it's your own build).

## Usage tips

1. Start with your user folder (`C:\Users\<you>`) rather than all of `C:\` —
   that's where 90% of reclaimable space lives, and it avoids access-denied
   noise from system folders.
2. On the Duplicates tab, raise **Min file size** to 10–50 MB for a first
   pass — you'll clear the big wins in minutes.
3. Always click **Analyze** on the Cleaner tab and read the reclaimable sizes
   before checking anything.
4. Recycle Bin space counts too — empty it after you're confident.

## Extending it (v2 ideas already scoped)

- Treemap visualization (squarified algorithm with QPainter)
- Similar-image detection via perceptual hashing (`pip install imagehash pillow`)
- Replace duplicates with NTFS hardlinks instead of deleting
- Scan snapshots + diff ("what grew since last month?")
- Raw NTFS MFT reader for WizTree-class scan speed (admin required)

## License

MIT, see [LICENSE](LICENSE).
