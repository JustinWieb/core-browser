#!/usr/bin/env python3
"""Files across the Chat browser's edge: what a page downloads, and what Chat puts into a page.

Downloads. Chrome saves every download into this worker's private temporary folder under a random
name (Browser.setDownloadBehavior allowAndName), never into the profile and never under the page's
own file name. A download belongs to the conversation whose tab started it (its frame is that tab's
main frame); one nobody owns is cancelled. A file is kept only when it is one of the allowed kinds
(PDF, PNG/JPEG/GIF/WEBP, CSV, TXT, XLSX, DOCX, and ZIP when small), its first bytes match that
kind, and it fits the size cap; anything else is cancelled or deleted, and the refusal is recorded
so the tool can say why. Host Chat takes a kept file once (GET /v1/browser/download), saves it to
the conversation's Files and the worker deletes its copy. Unclaimed files go after DOWNLOAD_KEEP_S.

Uploads. Host Chat sends the bytes of one file the person may read, already checked there; the
worker writes them to a private temporary folder under the file's own name (a site sees the name),
points the page's file input at that path (DOM.setFileInputFiles) and deletes the copy after
UPLOAD_KEEP_S. Chrome reads the file when the page sends it, not when it is chosen, so the copy
must outlive the call. A path never comes from a model.

The temporary folders live under the service's private /tmp (PrivateTmp) and are removed on stop.
"""
from __future__ import annotations

import contextlib
import logging
import os
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path

log = logging.getLogger("ct_browser_files")

DOWNLOAD_MAX_BYTES = 25 * 1024 * 1024
ZIP_MAX_BYTES = 5 * 1024 * 1024
UPLOAD_MAX_BYTES = 25 * 1024 * 1024
DOWNLOAD_KEEP_S = 30 * 60
UPLOAD_KEEP_S = 30 * 60
PER_CONVERSATION = 10
NAME_LIMIT = 120

# Extension -> (media type, magic check). Office files are ZIP containers.
_PK = (b"PK\x03\x04",)
KINDS: dict[str, tuple[str, tuple[bytes, ...] | None]] = {
    ".pdf": ("application/pdf", (b"%PDF-",)),
    ".png": ("image/png", (b"\x89PNG\r\n\x1a\n",)),
    ".jpg": ("image/jpeg", (b"\xff\xd8\xff",)),
    ".jpeg": ("image/jpeg", (b"\xff\xd8\xff",)),
    ".gif": ("image/gif", (b"GIF87a", b"GIF89a")),
    ".webp": ("image/webp", None),  # RIFF....WEBP, checked below
    ".csv": ("text/csv", None),
    ".txt": ("text/plain", None),
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _PK),
    ".docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", _PK),
    ".zip": ("application/zip", _PK),
}
TEXT_KINDS = {".csv", ".txt"}
ALLOWED = "PDF, PNG, JPEG, GIF, WEBP, CSV, TXT, XLSX, DOCX or a ZIP up to 5 MB"


def size_text(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.0f} KB"
    return f"{size / 1024 / 1024:.1f} MB"


def safe_name(raw: object, fallback: str = "download") -> str:
    """A plain file name: no folders, no control characters, no leading dots, bounded length."""
    text = str(raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    text = re.sub(r"[\x00-\x1f\x7f]+", "", text)
    text = re.sub(r"\s+", " ", text).strip().lstrip(".").strip()
    if not text:
        text = fallback
    if len(text) > NAME_LIMIT:
        stem, dot, ext = text.rpartition(".")
        text = (stem[: NAME_LIMIT - len(ext) - 1] + "." + ext) if dot and len(ext) <= 8 else text[:NAME_LIMIT]
    return text


def _sniff(head: bytes) -> str | None:
    """The extension the first bytes prove, for a name that has none."""
    for ext in (".pdf", ".png", ".jpg", ".gif"):
        magic = KINDS[ext][1] or ()
        if any(head.startswith(one) for one in magic):
            return ext
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return ".webp"
    return None


def classify(name: str, head: bytes, size: int) -> tuple[str, str, str | None]:
    """(name, media type, refusal). The name gains the extension its bytes prove when it has none."""
    ext = Path(name).suffix.lower()
    if ext not in KINDS:
        proved = _sniff(head)
        if proved is None:
            return name, "", f"{name} is not a kind of file Chat keeps ({ALLOWED})."
        name, ext = safe_name(name + proved), proved
    mime, magic = KINDS[ext]
    if ext == ".webp":
        ok = head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    elif ext in TEXT_KINDS:
        ok = b"\x00" not in head
    else:
        ok = any(head.startswith(one) for one in (magic or ()))
    if not ok:
        return name, mime, f"{name} does not contain what its name says, so it was not kept."
    if size > DOWNLOAD_MAX_BYTES:
        return name, mime, f"{name} is larger than {size_text(DOWNLOAD_MAX_BYTES)}, so it was not kept."
    if ext == ".zip" and size > ZIP_MAX_BYTES:
        return name, mime, f"{name} is a ZIP larger than {size_text(ZIP_MAX_BYTES)}, so it was not kept."
    if size <= 0:
        return name, mime, f"{name} is empty, so it was not kept."
    return name, mime, None


class Downloads:
    """One browser process's downloads, by conversation. All methods are synchronous and cheap."""

    def __init__(self) -> None:
        self._dir: Path | None = None
        self.pending: dict[str, dict] = {}   # guid -> {key, name, at}
        self.done: dict[str, list[dict]] = {}  # conversation key -> entries, newest last

    @property
    def folder(self) -> Path:
        if self._dir is None or not self._dir.is_dir():
            self._dir = Path(tempfile.mkdtemp(prefix="ct-browser-downloads-"))
            os.chmod(self._dir, 0o700)
        return self._dir

    def behavior(self) -> dict:
        return {"behavior": "allowAndName", "downloadPath": str(self.folder), "eventsEnabled": True}

    def begin(self, guid: str, key: str | None, name: object, frame: str = "") -> bool:
        """A download started. False when nobody owns it yet (the caller cancels it if nobody does)."""
        if not guid:
            return False
        entry = self.pending.setdefault(guid, {"key": None, "name": "download", "at": time.time()})
        entry["frame"] = frame
        if key:
            entry["key"] = key
        if name:
            entry["name"] = safe_name(name)
        return bool(entry["key"])

    def claim(self, guid: str, key: str) -> None:
        """The tab that started a download, when its Page event names it after the Browser one."""
        if not guid:
            return
        entry = self.pending.setdefault(guid, {"key": None, "name": "download", "at": time.time()})
        if not entry["key"]:
            entry["key"] = key

    def over_cap(self, guid: str, received: object, total: object) -> bool:
        entry = self.pending.get(guid)
        if entry is None:
            return False
        limit = ZIP_MAX_BYTES if Path(entry["name"]).suffix.lower() == ".zip" else DOWNLOAD_MAX_BYTES
        return any(isinstance(n, (int, float)) and n > limit for n in (received, total))

    def _record(self, key: str, entry: dict) -> dict:
        found = self.done.setdefault(key, [])
        found.append(entry)
        while len(found) > PER_CONVERSATION:
            self._delete(found.pop(0))
        return entry

    def refuse(self, guid: str, reason: str) -> dict | None:
        entry = self.pending.pop(guid, None)
        self._unlink(guid)
        if not entry or not entry["key"]:
            return None
        return self._record(entry["key"], {"id": secrets.token_hex(16), "name": entry["name"], "at": time.time(), "error": reason})

    def finish(self, guid: str) -> dict | None:
        """A download completed: keep it for its conversation, or delete it with the reason."""
        entry = self.pending.pop(guid, None)
        path = self.folder / guid if re.fullmatch(r"[A-Za-z0-9-]{8,80}", guid or "") else None
        if entry is None or path is None or not entry["key"]:
            self._unlink(guid)
            return None
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                head = handle.read(8192)
        except OSError:
            return self._record(entry["key"], {"id": secrets.token_hex(16), "name": entry["name"], "at": time.time(),
                                               "error": f"{entry['name']} could not be read after it downloaded."})
        name, mime, refusal = classify(entry["name"], head, size)
        if refusal:
            self._unlink(guid)
            log.info("refused a download: %s", refusal[:120])
            return self._record(entry["key"], {"id": secrets.token_hex(16), "name": name, "at": time.time(), "error": refusal})
        return self._record(entry["key"], {"id": secrets.token_hex(16), "name": name, "mime": mime, "size": size,
                                           "at": time.time(), "path": str(path)})

    def keep(self, key: str, name: str, data: bytes) -> dict:
        """A file the worker fetched itself (the PDF a tab shows), checked like any download."""
        guid = secrets.token_hex(16)
        name, mime, refusal = classify(safe_name(name), data[:8192], len(data))
        if refusal:
            return self._record(key, {"id": secrets.token_hex(16), "name": name, "at": time.time(), "error": refusal})
        path = self.folder / guid
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return self._record(key, {"id": secrets.token_hex(16), "name": name, "mime": mime, "size": len(data),
                                  "at": time.time(), "path": str(path)})

    def since(self, key: str, at: float) -> list[dict]:
        return [one for one in self.done.get(key, []) if one["at"] >= at and not one.get("taken")]

    def in_progress(self, key: str) -> bool:
        return any(one["key"] == key for one in self.pending.values())

    def newest(self, key: str) -> dict | None:
        """The newest kept file of this conversation that Host Chat has not taken yet."""
        kept = [one for one in self.done.get(key, []) if one.get("path") and not one.get("taken")]
        return kept[-1] if kept else None

    def take(self, key: str, ident: str) -> tuple[dict, bytes] | None:
        """The file's details and bytes, once; the worker's copy is deleted."""
        for one in self.done.get(key, []):
            if one["id"] == ident and one.get("path") and not one.get("taken"):
                try:
                    data = Path(one["path"]).read_bytes()
                except OSError:
                    return None
                one["taken"] = True
                self._delete(one)
                return {k: one[k] for k in ("id", "name", "mime", "size")}, data
        return None

    def sweep(self, now: float | None = None) -> None:
        cutoff = (now or time.time()) - DOWNLOAD_KEEP_S
        for key, found in list(self.done.items()):
            for one in [one for one in found if one["at"] < cutoff]:
                self._delete(one)
                found.remove(one)
            if not found:
                self.done.pop(key, None)
        for guid, entry in list(self.pending.items()):
            if entry["at"] < cutoff:
                self.pending.pop(guid, None)
                self._unlink(guid)

    def forget(self, key: str) -> None:
        for one in self.done.pop(key, []):
            self._delete(one)

    def close(self) -> None:
        self.pending.clear()
        self.done.clear()
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None

    def _delete(self, entry: dict) -> None:
        path = entry.pop("path", None)
        if path:
            with contextlib.suppress(OSError):
                os.unlink(path)

    def _unlink(self, guid: str) -> None:
        if self._dir is not None and re.fullmatch(r"[A-Za-z0-9-]{8,80}", guid or ""):
            with contextlib.suppress(OSError):
                os.unlink(self._dir / guid)
            with contextlib.suppress(OSError):
                os.unlink(self._dir / (guid + ".crdownload"))


class Uploads:
    """Private copies of files Chat puts into a page, each deleted after UPLOAD_KEEP_S."""

    def __init__(self) -> None:
        self._dir: Path | None = None
        self.staged: list[tuple[float, Path]] = []

    def stage(self, name: object, data: bytes) -> Path:
        if not data:
            raise ValueError("The file is empty.")
        if len(data) > UPLOAD_MAX_BYTES:
            raise ValueError(f"The file is larger than {size_text(UPLOAD_MAX_BYTES)}.")
        self.sweep()
        if self._dir is None or not self._dir.is_dir():
            self._dir = Path(tempfile.mkdtemp(prefix="ct-browser-uploads-"))
            os.chmod(self._dir, 0o700)
        # One folder per file, so the page sees the file's own name and two files never collide.
        folder = Path(tempfile.mkdtemp(dir=self._dir))
        path = folder / safe_name(name, "upload")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        self.staged.append((time.time(), folder))
        return path

    def sweep(self, now: float | None = None) -> None:
        cutoff = (now or time.time()) - UPLOAD_KEEP_S
        keep = []
        for at, folder in self.staged:
            if at < cutoff:
                shutil.rmtree(folder, ignore_errors=True)
            else:
                keep.append((at, folder))
        self.staged = keep

    def close(self) -> None:
        self.staged.clear()
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None
