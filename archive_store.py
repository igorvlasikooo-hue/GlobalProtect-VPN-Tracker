"""Локальный накопительный архив GlobalProtect с годовым скользящим окном (365 дней).

Работает без SQL и внешних библиотек — на чистом CSV с потоковой атомарной записью.
Хранит файлы в папке archive/ рядом с app.py:
- archive/gp_archive.csv   — единая накопительная база чистых GP-событий за последние 365 дней;
- archive/pa_config.json   — настройки фонового автосбора (API-ключ шифруется Windows DPAPI);
- archive/sync_status.json — метаданные последней синхронизации (время, результат, ошибки);
- archive/sync.log         — журнал фоновых и ручных синхронизаций.
"""

from __future__ import annotations

import base64
import csv
import ctypes
import io
import json
import os
import re
import sys
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Iterator

import pa_client

APP_DIR = Path(__file__).resolve().parent
ARCHIVE_DIR = APP_DIR / "archive"
ARCHIVE_CSV_PATH = ARCHIVE_DIR / "gp_archive.csv"
PA_CONFIG_PATH = ARCHIVE_DIR / "pa_config.json"
SYNC_STATUS_PATH = ARCHIVE_DIR / "sync_status.json"
SYNC_LOG_PATH = ARCHIVE_DIR / "sync.log"
ARCHIVE_LOCK_PATH = ARCHIVE_DIR / ".archive.lock"

GATEWAY_EVENT_IDS = {"gateway-connected", "gateway-logout"}
DEFAULT_RETENTION_DAYS = 365
LOCK_TIMEOUT_SEC = 60.0
LOCK_STALE_SEC = 240.0

try:
    csv.field_size_limit(min(sys.maxsize, 10 * 1024 * 1024))
except (OverflowError, ValueError):
    pass

_INFO_CACHE_LOCK = threading.RLock()
_INFO_CACHE: dict[str, object] = {"sig": None, "rows": 0, "period_min": "", "period_max": ""}
_DATE_YMD_RE = re.compile(r"^(\d{4})[-/](\d{2})[-/](\d{2})")
_DATE_DMY_RE = re.compile(r"^(\d{2})\.(\d{2})\.(\d{4})")


# --- Windows DPAPI (CryptProtectData / CryptUnprotectData, привязка к текущему пользователю ОС) ---

def _dpapi_available() -> bool:
    return sys.platform == "win32"


def _dpapi_protect(secret_text: str) -> str:
    raw = secret_text.encode("utf-8")
    if not _dpapi_available():
        return "plain:" + base64.b64encode(raw).decode("ascii")

    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "GlobalProtectTrackerAPIKey",
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        raise OSError(f"Windows DPAPI CryptProtectData error: {ctypes.GetLastError()}")

    try:
        protected = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return "dpapi:" + base64.b64encode(protected).decode("ascii")
    finally:
        if blob_out.pbData:
            kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def _dpapi_unprotect(stored: str) -> str:
    stored = (stored or "").strip()
    if not stored:
        return ""
    if stored.startswith("plain:"):
        return base64.b64decode(stored[6:]).decode("utf-8")
    if not stored.startswith("dpapi:"):
        raise ValueError("Неизвестный формат сохранённого API-ключа.")
    if not _dpapi_available():
        raise RuntimeError("Ключ зашифрован Windows DPAPI и может быть расшифрован только в Windows.")

    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    raw = base64.b64decode(stored[6:])
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        raise OSError(
            f"Не удалось расшифровать API-ключ через Windows DPAPI (код {ctypes.GetLastError()}). "
            "Сохраните ключ повторно под текущей учётной записью Windows."
        )

    try:
        plain = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return plain.decode("utf-8")
    finally:
        if blob_out.pbData:
            kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


# --- Файловая блокировка, устойчивое чтение и потоковая атомарная запись ---

def safe_read_bytes(path: Path, retries: int = 15, delay: float = 0.15) -> bytes:
    """Читает файл с повтором при кратковременной блокировке Windows / антивирусом."""
    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            return path.read_bytes()
        except PermissionError as exc:
            last_err = exc
            time.sleep(delay * (1 + attempt * 0.15))
    if last_err:
        raise last_err
    return path.read_bytes()


def _cleanup_stale_tmp_files() -> None:
    if not ARCHIVE_DIR.exists():
        return
    now = time.time()
    for tmp in ARCHIVE_DIR.glob("*.tmp"):
        try:
            if now - tmp.stat().st_mtime > 3600:
                tmp.unlink(missing_ok=True)
        except OSError:
            pass


@contextmanager
def archive_file_lock(timeout: float = LOCK_TIMEOUT_SEC) -> Iterator[None]:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    fd: int | None = None

    while True:
        try:
            fd = os.open(str(ARCHIVE_LOCK_PATH), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, f"{os.getpid()}:{time.time():.0f}".encode("ascii"))
            os.close(fd)
            fd = None
            break
        except FileExistsError:
            try:
                age = time.time() - ARCHIVE_LOCK_PATH.stat().st_mtime
                if age > LOCK_STALE_SEC:
                    ARCHIVE_LOCK_PATH.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise TimeoutError("Архив занят другим процессом синхронизации. Повторите через пару секунд.")
            time.sleep(0.2)

    try:
        _cleanup_stale_tmp_files()
        yield
    finally:
        try:
            ARCHIVE_LOCK_PATH.unlink(missing_ok=True)
        except OSError:
            pass


def _replace_with_retry(tmp_path: Path, target_path: Path) -> None:
    last_err: Exception | None = None
    for attempt in range(25):
        try:
            os.replace(tmp_path, target_path)
            return
        except PermissionError as exc:
            last_err = exc
            time.sleep(0.15 + min(0.35, attempt * 0.02))
    try:
        tmp_path.unlink(missing_ok=True)
    except OSError:
        pass
    if last_err:
        raise last_err


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with tmp_path.open("wb") as fh:
        fh.write(data)
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    _replace_with_retry(tmp_path, path)


def _atomic_write_csv_rows(path: Path, rows: list[dict[str, str]]) -> int:
    """Потоково записывает CSV напрямую во временный файл без создания гигантских копий в RAM."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    cols = pa_client.CSV_COLUMNS
    with tmp_path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        for row in rows:
            writer.writerow([row.get(c, "") for c in cols])
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    size_bytes = tmp_path.stat().st_size
    _replace_with_retry(tmp_path, path)
    return size_bytes


# --- Журнал и статус синхронизации ---

def append_sync_log(message: str) -> None:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{stamp}] {message}\n"
    try:
        with SYNC_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line)
        if SYNC_LOG_PATH.stat().st_size > 256 * 1024:
            lines = SYNC_LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
            SYNC_LOG_PATH.write_text("\n".join(lines[-500:]) + "\n", encoding="utf-8")
    except OSError:
        pass


def read_sync_log_tail(max_lines: int = 40) -> list[str]:
    if not SYNC_LOG_PATH.exists():
        return []
    try:
        lines = SYNC_LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


def read_sync_status() -> dict:
    if not SYNC_STATUS_PATH.exists():
        return {}
    try:
        return json.loads(safe_read_bytes(SYNC_STATUS_PATH).decode("utf-8"))
    except Exception:
        return {}


def write_sync_status(status: dict) -> None:
    payload = json.dumps(status, ensure_ascii=False, indent=2).encode("utf-8")
    _atomic_write_bytes(SYNC_STATUS_PATH, payload)


# --- Конфиг фоновой синхронизации (API-ключ в DPAPI, пароль никогда не сохраняется) ---

def _sanitize_retention_days(days: object, default: int = DEFAULT_RETENTION_DAYS) -> int:
    try:
        val = int(days)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    if val <= 0:
        return 0
    return max(30, min(val, 3650))


def save_sync_config(
    host: str,
    api_key: str,
    query: str | None = None,
    retention_days: int = DEFAULT_RETENTION_DAYS,
) -> dict:
    clean_host = pa_client.normalize_host(host)
    if not api_key:
        raise ValueError("Нет активного API-ключа для сохранения.")
    clean_query = (query or pa_client.DEFAULT_GP_QUERY).strip()
    clean_ret = _sanitize_retention_days(retention_days)
    protected = _dpapi_protect(api_key)
    data = {
        "host": clean_host,
        "query": clean_query,
        "retention_days": clean_ret,
        "api_key_enc": protected,
        "encryption": "windows-dpapi" if protected.startswith("dpapi:") else "base64-fallback",
        "saved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    _atomic_write_bytes(PA_CONFIG_PATH, json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))
    append_sync_log(
        f"API-ключ для фоновой синхронизации сохранён ({clean_host}, {data['encryption']}, окно: {clean_ret} дн.)."
    )
    return {
        "has_saved_key": True,
        "host": clean_host,
        "query": clean_query,
        "retention_days": clean_ret,
        "encryption": data["encryption"],
        "saved_at": data["saved_at"],
    }


def clear_sync_config() -> None:
    if PA_CONFIG_PATH.exists():
        PA_CONFIG_PATH.unlink(missing_ok=True)
    append_sync_log("Сохранённый API-ключ для фоновой синхронизации удалён.")


def get_sync_config_meta() -> dict:
    if not PA_CONFIG_PATH.exists():
        return {
            "has_saved_key": False,
            "host": pa_client.DEFAULT_PA_HOST,
            "query": pa_client.DEFAULT_GP_QUERY,
            "retention_days": DEFAULT_RETENTION_DAYS,
        }
    try:
        raw = json.loads(safe_read_bytes(PA_CONFIG_PATH).decode("utf-8"))
        return {
            "has_saved_key": bool(raw.get("api_key_enc")),
            "host": raw.get("host") or pa_client.DEFAULT_PA_HOST,
            "query": raw.get("query") or pa_client.DEFAULT_GP_QUERY,
            "retention_days": _sanitize_retention_days(raw.get("retention_days"), DEFAULT_RETENTION_DAYS),
            "encryption": raw.get("encryption") or "",
            "saved_at": raw.get("saved_at") or "",
        }
    except Exception:
        return {
            "has_saved_key": False,
            "host": pa_client.DEFAULT_PA_HOST,
            "query": pa_client.DEFAULT_GP_QUERY,
            "retention_days": DEFAULT_RETENTION_DAYS,
        }


def load_sync_config_secret() -> tuple[str, str, str, int]:
    """Возвращает (host, api_key, query, retention_days) для фонового --sync."""
    if not PA_CONFIG_PATH.exists():
        raise FileNotFoundError(
            "API-ключ для фоновой синхронизации не сохранён. "
            "Откройте трекер -> «Синхр. с PA» -> подключитесь к Panorama -> «Сохранить ключ для автосбора»."
        )
    raw = json.loads(safe_read_bytes(PA_CONFIG_PATH).decode("utf-8"))
    host = pa_client.normalize_host(raw.get("host") or pa_client.DEFAULT_PA_HOST)
    query = (raw.get("query") or pa_client.DEFAULT_GP_QUERY).strip()
    retention_days = _sanitize_retention_days(raw.get("retention_days"), DEFAULT_RETENTION_DAYS)
    api_key = _dpapi_unprotect(raw.get("api_key_enc") or "")
    if not api_key:
        raise ValueError("Сохранённый API-ключ пуст.")
    return host, api_key, query, retention_days


# --- Быстрый парсинг CSV (позиционный csv.reader), 365-дневная ротация и слияние ---

def _decode_csv_bytes(raw_bytes: bytes) -> str:
    for enc in ("utf-8-sig", "cp1251"):
        try:
            text = raw_bytes.decode(enc)
            if "Source User" in text[:4096] or "Receive Time" in text[:4096]:
                return text
        except UnicodeDecodeError:
            continue
    return raw_bytes.decode("utf-8-sig", errors="replace")


def _detect_delimiter(text: str) -> str:
    first_line = text.splitlines()[0] if text else ""
    return ";" if first_line.count(";") > first_line.count(",") else ","


def _extract_iso_date_str(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    m = _DATE_YMD_RE.match(raw)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    m2 = _DATE_DMY_RE.match(raw)
    if m2:
        return f"{m2.group(3)}-{m2.group(2)}-{m2.group(1)}"
    return ""


def _row_iso_date(row: dict[str, str]) -> str:
    """Извлекает дату события в формате YYYY-MM-DD (устойчиво к Excel DD.MM.YYYY)."""
    for col in ("High Res Timestamp", "Generate Time", "Receive Time"):
        d = _extract_iso_date_str(row.get(col) or "")
        if d:
            return d
    return ""


def _is_valid_gateway_row(row: dict[str, str]) -> bool:
    event_id = (row.get("Event ID") or "").strip().lower()
    stage = (row.get("Stage") or "").strip().lower()
    user = (row.get("Source User") or "").strip()

    if event_id.startswith("clientlessvpn"):
        return False
    if event_id and event_id not in GATEWAY_EVENT_IDS:
        return False
    if not event_id and stage not in ("connected", "logout"):
        return False
    if not user or user == "0":
        return False
    if not (
        (row.get("High Res Timestamp") or "").strip()
        or (row.get("Generate Time") or "").strip()
        or (row.get("Receive Time") or "").strip()
    ):
        return False
    return True


def _normalize_row(row: dict[str, str]) -> dict[str, str]:
    clean = {col: (row.get(col) or "").strip() for col in pa_client.CSV_COLUMNS}
    if not clean["Login Duration"]:
        clean["Login Duration"] = "0"
    return clean


def _row_sort_key(row: dict[str, str]) -> tuple[int, str, str]:
    utc_ms_str = pa_client.parse_utc_ms(row.get("High Res Timestamp") or "")
    try:
        utc_ms = int(utc_ms_str)
    except ValueError:
        utc_ms = 0
    return (utc_ms, _row_iso_date(row), row.get("Sequence Number") or "")


def parse_csv_bytes_to_archive_rows(raw_bytes: bytes) -> tuple[list[dict[str, str]], dict]:
    """Быстро читает CSV через позиционный csv.reader и отбирает только чистые GP gateway-события."""
    text = _decode_csv_bytes(raw_bytes)
    delimiter = _detect_delimiter(text)
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    try:
        header = next(reader)
    except StopIteration:
        raise ValueError("CSV-файл пуст.") from None

    col_idx = {name.strip(): idx for idx, name in enumerate(header)}
    if "Source User" not in col_idx or not (
        {"High Res Timestamp", "Receive Time", "Generate Time"} & set(col_idx)
    ):
        raise ValueError("Файл не похож на CSV-экспорт GlobalProtect (нет колонок Source User / Receive Time).")

    idx_ev = col_idx.get("Event ID", -1)
    idx_stage = col_idx.get("Stage", -1)
    idx_user = col_idx.get("Source User", -1)
    idx_hrt = col_idx.get("High Res Timestamp", -1)
    idx_gen = col_idx.get("Generate Time", -1)
    idx_rcv = col_idx.get("Receive Time", -1)

    target_map = [(col, col_idx.get(col, -1)) for col in pa_client.CSV_COLUMNS]

    total_input = 0
    skipped_noise = 0
    valid_rows: list[dict[str, str]] = []

    for raw_list in reader:
        total_input += 1
        n = len(raw_list)

        ev = raw_list[idx_ev].strip().lower() if 0 <= idx_ev < n else ""
        if ev.startswith("clientlessvpn"):
            skipped_noise += 1
            continue
        if ev and ev not in GATEWAY_EVENT_IDS:
            skipped_noise += 1
            continue

        if not ev:
            st = raw_list[idx_stage].strip().lower() if 0 <= idx_stage < n else ""
            if st not in ("connected", "logout"):
                skipped_noise += 1
                continue

        usr = raw_list[idx_user].strip() if 0 <= idx_user < n else ""
        if not usr or usr == "0":
            skipped_noise += 1
            continue

        has_ts = (
            (0 <= idx_hrt < n and raw_list[idx_hrt].strip())
            or (0 <= idx_gen < n and raw_list[idx_gen].strip())
            or (0 <= idx_rcv < n and raw_list[idx_rcv].strip())
        )
        if not has_ts:
            skipped_noise += 1
            continue

        row_dict: dict[str, str] = {}
        for col, pos in target_map:
            row_dict[col] = raw_list[pos].strip() if 0 <= pos < n else ""
        if not row_dict["Login Duration"]:
            row_dict["Login Duration"] = "0"
        valid_rows.append(row_dict)

    return valid_rows, {"input_rows": total_input, "valid_rows": len(valid_rows), "skipped_noise": skipped_noise}


def _read_existing_archive_rows() -> list[dict[str, str]]:
    if not ARCHIVE_CSV_PATH.exists():
        return []
    raw = safe_read_bytes(ARCHIVE_CSV_PATH)
    rows, _ = parse_csv_bytes_to_archive_rows(raw)
    return rows


def _apply_retention_window(
    rows: list[dict[str, str]],
    retention_days: int,
) -> tuple[list[dict[str, str]], int, str]:
    """Оставляет события за последние retention_days дней от самой свежей даты в архиве."""
    if retention_days <= 0 or not rows:
        return rows, 0, ""

    row_dates = [_row_iso_date(r) for r in rows]
    valid_dates = [d for d in row_dates if d]
    if not valid_dates:
        return rows, 0, ""

    newest_iso = max(valid_dates)
    try:
        newest_date = date.fromisoformat(newest_iso)
    except ValueError:
        return rows, 0, ""

    # Защита от битой даты из будущего (например, 2099 г.), чтобы она не стёрла реальный архив
    safe_ref_date = min(newest_date, date.today() + timedelta(days=2))
    cutoff_iso = (safe_ref_date - timedelta(days=retention_days)).isoformat()
    kept: list[dict[str, str]] = []
    pruned = 0
    for row, d in zip(rows, row_dates):
        if d and d < cutoff_iso:
            pruned += 1
        else:
            kept.append(row)
    return kept, pruned, cutoff_iso


def merge_rows_into_archive(
    incoming_rows: list[dict[str, str]],
    source_label: str = "import",
    retention_days: int | None = None,
) -> dict:
    """Атомарно дописывает новые GP-события в archive/gp_archive.csv без дублей.

    Автоматически обрезает события старше retention_days (по умолчанию 365 дней — ровно год)
    и не перезаписывает файл на диске, если новых строк и удалений нет.
    """
    if retention_days is None:
        retention_days = get_sync_config_meta().get("retention_days", DEFAULT_RETENTION_DAYS)
    retention_days = _sanitize_retention_days(retention_days, DEFAULT_RETENTION_DAYS)

    with archive_file_lock():
        archive_existed = ARCHIVE_CSV_PATH.exists()
        existing_rows = _read_existing_archive_rows()
        seen: set[tuple[str, ...]] = set()
        merged: list[dict[str, str]] = []
        existing_dups = 0

        for row in existing_rows:
            dkeys = pa_client.row_dedup_keys(row)
            if any(k in seen for k in dkeys):
                existing_dups += 1
                continue
            for k in dkeys:
                seen.add(k)
            merged.append(row)

        before_count = len(merged)
        added = 0
        dups_skipped = 0
        noise_skipped = 0

        for raw_row in incoming_rows:
            if not _is_valid_gateway_row(raw_row):
                noise_skipped += 1
                continue
            row = _normalize_row(raw_row)
            dkeys = pa_client.row_dedup_keys(row)
            if any(k in seen for k in dkeys):
                dups_skipped += 1
                continue
            for k in dkeys:
                seen.add(k)
            merged.append(row)
            added += 1

        merged, pruned_old, cutoff_iso = _apply_retention_window(merged, retention_days)

        # Защита от случайной потери записей внутри актуального годового окна
        if len(merged) + pruned_old < before_count:
            raise RuntimeError(
                f"Защита архива: попытка уменьшить число актуальных записей "
                f"({len(merged)} + {pruned_old} < {before_count}). Запись отменена."
            )

        dates = [d for d in (_row_iso_date(r) for r in merged) if d]
        period_min = min(dates) if dates else ""
        period_max = max(dates) if dates else ""

        # Быстрый путь: если ничего не изменилось и архив уже существует — не трогаем диск!
        rewritten = True
        if archive_existed and added == 0 and pruned_old == 0 and existing_dups == 0:
            rewritten = False
            size_kb = round(ARCHIVE_CSV_PATH.stat().st_size / 1024.0, 1)
        else:
            merged.sort(key=_row_sort_key, reverse=True)
            written_bytes = _atomic_write_csv_rows(ARCHIVE_CSV_PATH, merged)
            size_kb = round(written_bytes / 1024.0, 1)

        try:
            st = ARCHIVE_CSV_PATH.stat()
            with _INFO_CACHE_LOCK:
                _INFO_CACHE["sig"] = (st.st_mtime_ns, st.st_size)
                _INFO_CACHE["rows"] = len(merged)
                _INFO_CACHE["period_min"] = period_min
                _INFO_CACHE["period_max"] = period_max
        except OSError:
            pass

        result = {
            "archive_path": str(ARCHIVE_CSV_PATH),
            "before_rows": before_count,
            "incoming_rows": len(incoming_rows),
            "added_rows": added,
            "dups_skipped": dups_skipped,
            "noise_skipped": noise_skipped,
            "pruned_old": pruned_old,
            "retention_days": retention_days,
            "cutoff_date": cutoff_iso,
            "rewritten": rewritten,
            "total_rows": len(merged),
            "size_kb": size_kb,
            "period_min": period_min,
            "period_max": period_max,
        }

        extra_parts: list[str] = []
        if noise_skipped:
            extra_parts.append(f"шума: {noise_skipped}")
        if pruned_old:
            extra_parts.append(f"очищено старше {retention_days} дн.: {pruned_old}")
        if not rewritten:
            extra_parts.append("файл без изменений")
        extra_str = (", " + ", ".join(extra_parts)) if extra_parts else ""

        append_sync_log(
            f"Архив обновлён ({source_label}): +{added} новых, дублей: {dups_skipped}{extra_str}, "
            f"всего в архиве: {len(merged)} ({size_kb} КБ, {period_min} .. {period_max})"
        )
        return result


def merge_csv_bytes_into_archive(
    raw_bytes: bytes,
    source_label: str = "CSV",
    retention_days: int | None = None,
) -> dict:
    valid_rows, parse_stats = parse_csv_bytes_to_archive_rows(raw_bytes)
    res = merge_rows_into_archive(valid_rows, source_label=source_label, retention_days=retention_days)
    res["input_rows"] = parse_stats["input_rows"]
    res["noise_skipped"] = res["noise_skipped"] + parse_stats["skipped_noise"]
    return res


def prune_archive(retention_days: int | None = None) -> dict:
    """Принудительно применяет очистку старше retention_days и дедупликацию архива."""
    if not ARCHIVE_CSV_PATH.exists():
        return {
            "exists": False,
            "before_rows": 0,
            "pruned_old": 0,
            "total_rows": 0,
            "retention_days": _sanitize_retention_days(retention_days, DEFAULT_RETENTION_DAYS),
            "rewritten": False,
        }
    res = merge_rows_into_archive([], source_label="prune", retention_days=retention_days)
    res["exists"] = True
    return res


def get_archive_info() -> dict:
    cfg = get_sync_config_meta()
    sync_status = read_sync_status()
    info = {
        "exists": ARCHIVE_CSV_PATH.exists(),
        "path": str(ARCHIVE_CSV_PATH),
        "rows": 0,
        "size_kb": 0.0,
        "period_min": "",
        "period_max": "",
        "updated_at": "",
        "retention_days": cfg.get("retention_days", DEFAULT_RETENTION_DAYS),
        "has_saved_key": cfg["has_saved_key"],
        "saved_host": cfg["host"],
        "saved_query": cfg["query"],
        "saved_key_at": cfg.get("saved_at", ""),
        "saved_key_enc": cfg.get("encryption", ""),
        "last_sync": sync_status,
        "sync_log": read_sync_log_tail(30),
    }
    if ARCHIVE_CSV_PATH.exists():
        try:
            st = ARCHIVE_CSV_PATH.stat()
            sig = (st.st_mtime_ns, st.st_size)
            info["size_kb"] = round(st.st_size / 1024.0, 1)
            info["updated_at"] = datetime.fromtimestamp(st.st_mtime).strftime("%d.%m.%Y, %H:%M:%S")
            with _INFO_CACHE_LOCK:
                if _INFO_CACHE["sig"] == sig:
                    info["rows"] = int(_INFO_CACHE["rows"])
                    info["period_min"] = str(_INFO_CACHE["period_min"])
                    info["period_max"] = str(_INFO_CACHE["period_max"])
                    return info
            rows = _read_existing_archive_rows()
            dates = [d for d in (_row_iso_date(r) for r in rows) if d]
            p_min = min(dates) if dates else ""
            p_max = max(dates) if dates else ""
            with _INFO_CACHE_LOCK:
                _INFO_CACHE["sig"] = sig
                _INFO_CACHE["rows"] = len(rows)
                _INFO_CACHE["period_min"] = p_min
                _INFO_CACHE["period_max"] = p_max
            info["rows"] = len(rows)
            info["period_min"] = p_min
            info["period_max"] = p_max
        except Exception:
            pass
    return info


def run_silent_sync(
    min_interval_hours: float = 0.0,
    retention_days: int | None = None,
) -> dict:
    """Фоновая синхронизация Panorama -> archive/gp_archive.csv (окно 365 дней) без GUI."""
    if min_interval_hours > 0:
        prev = read_sync_status()
        last_ok_ts = prev.get("last_ok_ts")
        if prev.get("ok") and isinstance(last_ok_ts, (int, float)):
            elapsed_hours = (time.time() - last_ok_ts) / 3600.0
            if elapsed_hours < min_interval_hours:
                return {
                    "ok": True,
                    "skipped": True,
                    "reason": f"Последняя успешная синхронизация была {elapsed_hours:.1f}ч назад (< {min_interval_hours}ч).",
                }

    started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        host, api_key, query, cfg_retention = load_sync_config_secret()
        effective_retention = cfg_retention if retention_days is None else _sanitize_retention_days(retention_days)
        append_sync_log(f"Фоновый --sync: запрос Panorama ({host})...")
        rows = pa_client.fetch_device_gp_logs(
            host=host,
            api_key=api_key,
            base_query=query,
            target_serial=None,
            target_name="Panorama",
            days_back=0,
            log_cb=None,
            verify_target_proxy=False,
        )
        merge_res = merge_rows_into_archive(
            rows,
            source_label=f"auto-sync {host}",
            retention_days=effective_retention,
        )
        now_ts = time.time()
        status = {
            "ok": True,
            "mode": "auto-sync",
            "host": host,
            "started_at": started_at,
            "finished_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "last_ok_ts": now_ts,
            "fetched_rows": len(rows),
            "added_rows": merge_res["added_rows"],
            "dups_skipped": merge_res["dups_skipped"],
            "pruned_old": merge_res["pruned_old"],
            "rewritten": merge_res["rewritten"],
            "retention_days": merge_res["retention_days"],
            "total_rows": merge_res["total_rows"],
            "period_min": merge_res["period_min"],
            "period_max": merge_res["period_max"],
            "error": "",
        }
        write_sync_status(status)
        return status
    except Exception as exc:  # noqa: BLE001
        err_text = str(exc)
        append_sync_log(f"[!] Ошибка фонового --sync: {err_text}")
        prev = read_sync_status()
        status = {
            "ok": False,
            "mode": "auto-sync",
            "started_at": started_at,
            "finished_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "last_ok_ts": prev.get("last_ok_ts"),
            "error": err_text,
        }
        write_sync_status(status)
        return status
