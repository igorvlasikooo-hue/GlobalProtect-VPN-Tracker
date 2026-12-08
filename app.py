"""Локальный просмотр сессий GlobalProtect из CSV-экспорта Palo Alto / Panorama.

Поддерживает выгрузки как с отдельного файрвола (например, fw1-branch, +06:00),
так и общий экспорт со всех шлюзов и доменов компании из Panorama (+03:00),
а также прямую автовыгрузку по XML API через Panorama или напрямую с файрвола.

Запуск:
    python app.py
    python app.py --log "C:\\path\\to\\gp_export.csv"
    или перетащить CSV-файл на run.bat / выбрать через «Открыть CSV» / «Загрузить с PA».
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import threading
import webbrowser
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone, tzinfo
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import gzip
import math
import time
from urllib.parse import parse_qs, unquote, urlparse

import archive_store
import pa_client

DEFAULT_SOURCE_TZ = timezone(timedelta(hours=3))
# При None используется динамический локальный часовой пояс ОС с учётом DST для каждой даты.
DISPLAY_TZ_OVERRIDE: tzinfo | None = None

# Базовые настройки инфраструктуры (переопределяются локальным config.json — см. config.example.json).
ROOT_DOMAIN = "corp.local"
COMPANY_PREFIX = "CORP"

# Соответствие устройств (Device Name) площадкам / офисам.
GATEWAY_LABELS: dict[str, str] = {
    "fw1-hq": "HQ",
    "fw2-hq": "HQ",
    "fw1-branch": "Branch",
    "fw2-branch": "Branch",
}

# Устройства, отмечаемые кнопкой «GP-шлюзы» в окне выгрузки PA.
PRIMARY_GP_GATEWAYS: set[str] = {
    "fw1-hq",
    "fw2-hq",
    "fw1-branch",
    "fw2-branch",
}

PORTAL_LABELS: dict[str, str] = {
    "GlobalProtect Cert": "GlobalProtect Cert",
    "GlobalProtect 2FA": "GlobalProtect 2FA",
    "GlobalProtect MDM": "GlobalProtect MDM",
}

DOMAIN_COMPANY: dict[str, str] = {
    "corp.local": "CORP",
    "corp": "CORP",
    "hq.corp.local": "CORP HQ",
    "hq": "CORP HQ",
    "branch.corp.local": "CORP BRANCH",
    "branch": "CORP BRANCH",
}


def _load_local_config() -> None:
    """Подгружает локальный config.json рядом с app.py, если он создан пользователем."""
    global ROOT_DOMAIN, COMPANY_PREFIX
    cfg_path = Path(__file__).resolve().parent / "config.json"
    if not cfg_path.exists():
        return
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    except Exception:
        return
    if not isinstance(raw, dict):
        return

    pa_host = str(raw.get("pa_host") or "").strip()
    if pa_host:
        pa_client.DEFAULT_PA_HOST = pa_host

    if "root_domain" in raw:
        ROOT_DOMAIN = str(raw.get("root_domain") or "").strip().lower().lstrip(".")
    if "company_prefix" in raw:
        COMPANY_PREFIX = str(raw.get("company_prefix") or "").strip()

    if isinstance(raw.get("gateway_labels"), dict):
        GATEWAY_LABELS.clear()
        for k, v in raw["gateway_labels"].items():
            GATEWAY_LABELS[str(k).strip().lower()] = str(v).strip()

    if isinstance(raw.get("primary_gp_gateways"), list):
        PRIMARY_GP_GATEWAYS.clear()
        for item in raw["primary_gp_gateways"]:
            val = str(item).strip().lower()
            if val:
                PRIMARY_GP_GATEWAYS.add(val)

    if isinstance(raw.get("portal_labels"), dict):
        PORTAL_LABELS.clear()
        for k, v in raw["portal_labels"].items():
            PORTAL_LABELS[str(k).strip()] = str(v).strip()

    if isinstance(raw.get("domain_company"), dict):
        DOMAIN_COMPANY.clear()
        for k, v in raw["domain_company"].items():
            DOMAIN_COMPANY[str(k).strip().lower()] = str(v).strip()


_load_local_config()

SKIP_ORPHAN_RECONNECT_SEC = 60

HA_DEDUP_END_WINDOW_SEC = 90
HA_DEDUP_AUTH_WINDOW_SEC = 15
HA_DEDUP_FALLBACK_START_WINDOW_SEC = 180

GATEWAY_EVENT_IDS = {"gateway-connected", "gateway-logout"}

ISO_FALLBACK_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)

APP_DIR = Path(__file__).resolve().parent
USERS_PATH = APP_DIR / "users.csv"
INDEX_PATH = APP_DIR / "index.html"
EXPORTS_DIR = APP_DIR / "exports"
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 МБ
_DIR_LOCK = threading.RLock()

try:
    csv.field_size_limit(min(os.sys.maxsize if hasattr(os, "sys") else 10 * 1024 * 1024, 10 * 1024 * 1024))
except (OverflowError, ValueError):
    pass


def safe_int(value: object, default: int = 0) -> int:
    if value is None:
        return default
    raw = str(value).strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        try:
            return int(round(float(raw.replace(",", "."))))
        except ValueError:
            return default


def to_local(moment: datetime) -> datetime:
    if DISPLAY_TZ_OVERRIDE is not None:
        return moment.astimezone(DISPLAY_TZ_OVERRIDE)
    return moment.astimezone()


def domain_of(login: str) -> str:
    login = login.strip()
    if "@" in login:
        return login.split("@", 1)[1].lower()
    if "\\" in login:
        return login.split("\\", 1)[0].lower()
    return ""


def user_key(login: str) -> str:
    raw = login.strip()
    if "@" in raw:
        name, dom = raw.split("@", 1)
        dom = dom.lower()
        root = ROOT_DOMAIN
        if root:
            root_short = root.split(".", 1)[0]
            if dom == root:
                dom = root_short
            elif dom.endswith(f".{root}"):
                dom = dom[: -(len(root) + 1)]
        return f"{name.lower()}@{dom}"
    if "\\" in raw:
        dom, name = raw.split("\\", 1)
        return f"{name.lower()}@{dom.lower()}"
    return raw.lower()


def pretty_login(login: str) -> str:
    raw = login.strip()
    name = raw.split("\\")[-1] if "\\" in raw else raw.split("@", 1)[0]
    if name.islower():
        return name[:1].upper() + name[1:]
    return name


def default_company(login: str) -> str:
    dom = domain_of(login)
    if not dom:
        return "—"
    if dom in DOMAIN_COMPANY:
        return DOMAIN_COMPANY[dom]
    root = ROOT_DOMAIN
    if root and dom.endswith(f".{root}"):
        short = dom[: -(len(root) + 1)]
        if short in DOMAIN_COMPANY:
            return DOMAIN_COMPANY[short]
        return f"{COMPANY_PREFIX} {short.upper()}".strip()
    return dom.upper()


def gateway_cluster(device_name: str) -> str:
    return re.sub(r"-fw\d+(?=-|$)", "-fw", (device_name or "").strip().lower())


def gateway_label(device_name: str) -> str:
    raw = (device_name or "").strip()
    if not raw:
        return "—"
    low = raw.lower()
    if low in GATEWAY_LABELS:
        return GATEWAY_LABELS[low]
    target_cluster = gateway_cluster(low)
    for key, label in GATEWAY_LABELS.items():
        if gateway_cluster(key) == target_cluster:
            return label
    return raw


def parse_iso_timestamp(value: str) -> datetime | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        iso = value[:-1] + "+00:00" if value[-1] in ("Z", "z") else value
        return datetime.fromisoformat(iso)
    except ValueError:
        pass

    m = ISO_FALLBACK_RE.match(value)
    if not m:
        return None
    year, month, day, hour, minute, second, frac, tz_part = m.groups()
    micro = int((frac or "0").ljust(6, "0")[:6])
    tz: tzinfo | None = None
    if tz_part and tz_part.upper() == "Z":
        tz = timezone.utc
    elif tz_part:
        sign = 1 if tz_part[0] == "+" else -1
        digits = tz_part[1:].replace(":", "")
        tz = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))
    return datetime(
        int(year), int(month), int(day),
        int(hour), int(minute), int(second),
        micro, tzinfo=tz,
    )


def parse_event_time(row: dict, fallback_tz: tzinfo) -> datetime | None:
    dt = parse_iso_timestamp(row.get("High Res Timestamp") or "")
    if dt is not None:
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=fallback_tz)

    for col in ("Generate Time", "Receive Time"):
        raw = (row.get(col) or "").strip()
        if raw:
            for fmt in ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d.%m.%Y %H:%M:%S"):
                try:
                    return datetime.strptime(raw, fmt).replace(tzinfo=fallback_tz)
                except ValueError:
                    continue
    return None


def fmt_dt_offset(moment: datetime) -> str:
    offset = moment.utcoffset()
    total_min = int((offset or timedelta()).total_seconds() // 60)
    sign = "+" if total_min >= 0 else "-"
    hours, minutes = divmod(abs(total_min), 60)
    return f"{sign}{hours:02d}:{minutes:02d}"


def fmt_clock(moment: datetime) -> str:
    return to_local(moment).strftime("%d.%m.%Y, %H:%M:%S")


def fmt_duration(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if hours:
        parts.append(f"{hours}ч")
    if minutes or hours:
        parts.append(f"{minutes}м")
    if secs or not parts:
        parts.append(f"{secs}с")
    return " ".join(parts)


def detect_fallback_tz(rows: list[dict]) -> tzinfo:
    for row in rows:
        dt = parse_iso_timestamp(row.get("High Res Timestamp") or "")
        if dt is not None and dt.tzinfo is not None:
            return dt.tzinfo
    return DEFAULT_SOURCE_TZ


def decode_csv_bytes(raw_bytes: bytes) -> str:
    for enc in ("utf-8-sig", "cp1251"):
        try:
            text = raw_bytes.decode(enc)
            if "Source User" in text[:4096] or "Receive Time" in text[:4096]:
                return text
        except UnicodeDecodeError:
            continue
    return raw_bytes.decode("utf-8-sig", errors="replace")


def detect_csv_delimiter(text: str) -> str:
    first_line = text.splitlines()[0] if text else ""
    if first_line.count(";") > first_line.count(","):
        return ";"
    return ","


def parse_events_from_rows(rows: list[dict]) -> tuple[list[dict], dict]:
    fallback_tz = detect_fallback_tz(rows)
    events: list[dict] = []
    tz_labels: set[str] = set()
    stats = {
        "total_rows": len(rows),
        "skipped_clientless": 0,
        "skipped_empty_user": 0,
        "skipped_other": 0,
    }

    for row in rows:
        event_id = (row.get("Event ID") or "").strip().lower()
        stage = (row.get("Stage") or "").strip().lower()
        user = (row.get("Source User") or "").strip()

        if event_id.startswith("clientlessvpn"):
            stats["skipped_clientless"] += 1
            continue

        if event_id and event_id not in GATEWAY_EVENT_IDS:
            stats["skipped_other"] += 1
            continue

        if not event_id and stage not in ("connected", "logout"):
            stats["skipped_other"] += 1
            continue

        if not user:
            stats["skipped_empty_user"] += 1
            continue

        moment = parse_event_time(row, fallback_tz)
        if moment is None:
            stats["skipped_other"] += 1
            continue

        tz_labels.add(fmt_dt_offset(moment))
        row["_ts"] = moment
        row["_seq"] = safe_int(row.get("Sequence Number"), 0)
        events.append(row)

    events.sort(key=lambda r: (r["_ts"], r["_seq"]))
    stats["gateway_events"] = len(events)
    stats["source_tz"] = ", ".join(sorted(tz_labels)) if tz_labels else fmt_dt_offset(datetime.now(fallback_tz))
    stats["log_end_ts"] = events[-1]["_ts"] if events else None
    return events, stats


_EVENT_NEEDED_COLS = (
    "Event ID",
    "Stage",
    "Source User",
    "High Res Timestamp",
    "Generate Time",
    "Receive Time",
    "Sequence Number",
    "Device Name",
    "Public IP",
    "Source Region",
    "Portal",
    "Machine Name",
    "Host ID",
    "Client OS",
    "Login Duration",
    "Description",
)


def read_events_bytes(raw_bytes: bytes) -> tuple[list[dict], dict]:
    """Быстрый парсер CSV через позиционный csv.reader (в ~2 раза экономичнее DictReader на годовом файле)."""
    text = decode_csv_bytes(raw_bytes)
    delimiter = detect_csv_delimiter(text)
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
    idx_seq = col_idx.get("Sequence Number", -1)
    keep_cols = [(c, col_idx[c]) for c in _EVENT_NEEDED_COLS if c in col_idx]

    fallback_tz: tzinfo | None = None
    events: list[dict] = []
    tz_labels: set[str] = set()
    total_rows = 0
    skipped_clientless = 0
    skipped_empty_user = 0
    skipped_other = 0
    pending_naive: list[tuple[dict, str, str]] = []

    for raw_list in reader:
        total_rows += 1
        n = len(raw_list)
        ev = raw_list[idx_ev].strip().lower() if 0 <= idx_ev < n else ""
        if ev.startswith("clientlessvpn"):
            skipped_clientless += 1
            continue
        if ev and ev not in GATEWAY_EVENT_IDS:
            skipped_other += 1
            continue
        if not ev:
            st = raw_list[idx_stage].strip().lower() if 0 <= idx_stage < n else ""
            if st not in ("connected", "logout"):
                skipped_other += 1
                continue

        user = raw_list[idx_user].strip() if 0 <= idx_user < n else ""
        if not user:
            skipped_empty_user += 1
            continue

        hrt_val = raw_list[idx_hrt].strip() if 0 <= idx_hrt < n else ""
        dt = parse_iso_timestamp(hrt_val) if hrt_val else None
        if dt is not None and dt.tzinfo is not None:
            if fallback_tz is None:
                fallback_tz = dt.tzinfo
            row = {c: (raw_list[pos] if pos < n else "") for c, pos in keep_cols}
            row["_ts"] = dt
            row["_seq"] = safe_int(raw_list[idx_seq] if 0 <= idx_seq < n else "", 0)
            tz_labels.add(fmt_dt_offset(dt))
            events.append(row)
            continue

        row = {c: (raw_list[pos] if pos < n else "") for c, pos in keep_cols}
        row["_seq"] = safe_int(raw_list[idx_seq] if 0 <= idx_seq < n else "", 0)
        gen_val = raw_list[idx_gen].strip() if 0 <= idx_gen < n else ""
        rcv_val = raw_list[idx_rcv].strip() if 0 <= idx_rcv < n else ""
        pending_naive.append((row, gen_val, rcv_val))

    eff_tz = fallback_tz or DEFAULT_SOURCE_TZ
    if pending_naive:
        for row, gen_val, rcv_val in pending_naive:
            moment = parse_event_time(row, eff_tz)
            if moment is None:
                skipped_other += 1
                continue
            tz_labels.add(fmt_dt_offset(moment))
            row["_ts"] = moment
            events.append(row)

    events.sort(key=lambda r: (r["_ts"], r["_seq"]))
    stats = {
        "total_rows": total_rows,
        "skipped_clientless": skipped_clientless,
        "skipped_empty_user": skipped_empty_user,
        "skipped_other": skipped_other,
        "gateway_events": len(events),
        "source_tz": ", ".join(sorted(tz_labels)) if tz_labels else fmt_dt_offset(datetime.now(eff_tz)),
        "log_end_ts": events[-1]["_ts"] if events else None,
    }
    return events, stats


def read_events_file(path: Path) -> tuple[list[dict], dict]:
    return read_events_bytes(archive_store.safe_read_bytes(path))


def _is_ha_duplicate_logout(
    prev_closed: dict | None,
    moment: datetime,
    device: str,
    duration: int,
) -> bool:
    if prev_closed is None or prev_closed["end"] is None:
        return False
    prev_dev = prev_closed.get("closed_by_gateway") or ""
    if not prev_dev or not device or prev_dev == device:
        return False
    if gateway_cluster(prev_dev) != gateway_cluster(device):
        return False

    end_diff = abs((moment - prev_closed["end"]).total_seconds())
    if end_diff > HA_DEDUP_END_WINDOW_SEC:
        return False

    auth_start = moment - timedelta(seconds=duration)
    prev_auth = prev_closed.get("auth_start")
    if prev_auth is not None:
        return abs((auth_start - prev_auth).total_seconds()) <= HA_DEDUP_AUTH_WINDOW_SEC
    return abs((auth_start - prev_closed["start"]).total_seconds()) <= HA_DEDUP_FALLBACK_START_WINDOW_SEC


def build_sessions(events: list[dict]) -> tuple[list[dict], dict]:
    open_by_host: dict[tuple[str, str], dict] = {}
    last_closed_by_host: dict[tuple[str, str], dict] = {}
    sessions: list[dict] = []
    ha_dups_merged = 0
    orphan_reconnects_skipped = 0

    def new_session(row: dict, start: datetime) -> dict:
        device = (row.get("Device Name") or "").strip()
        return {
            "login": row["Source User"].strip(),
            "user_key": user_key(row["Source User"]),
            "start": start,
            "end": None,
            "auth_start": None,
            "ip": (row.get("Public IP") or "").strip(),
            "region": (row.get("Source Region") or "").strip(),
            "portal": (row.get("Portal") or "").strip(),
            "gateway": device,
            "closed_by_gateway": "",
            "machine": (row.get("Machine Name") or "").strip(),
            "client_os": (row.get("Client OS") or "").strip(),
        }

    def merge_ha_into(prev_closed: dict, moment: datetime, device: str, cap_end: datetime | None = None) -> None:
        target_end = moment if cap_end is None else min(moment, cap_end)
        if target_end > prev_closed["end"]:
            prev_closed["end"] = target_end
        if "-fw2-" in prev_closed["gateway"].lower() and "-fw1-" in device.lower():
            prev_closed["gateway"] = device

    for row in events:
        moment: datetime = row["_ts"]
        host = (row.get("Host ID") or row.get("Machine Name") or "").strip()
        key = (user_key(row["Source User"]), host)
        stage = (row.get("Stage") or "").strip().lower()
        device = (row.get("Device Name") or "").strip()

        if stage == "connected":
            previous = open_by_host.get(key)
            if previous is not None and previous["start"] <= moment:
                previous["end"] = moment
                previous["closed_by_gateway"] = device
                sessions.append(previous)
                last_closed_by_host[key] = previous
            open_by_host[key] = new_session(row, moment)
            continue

        if stage != "logout":
            continue

        duration = max(0, safe_int(row.get("Login Duration"), 0))
        description = (row.get("Description") or "").strip()
        auth_start = moment - timedelta(seconds=duration)
        prev_closed = last_closed_by_host.get(key)
        current = open_by_host.get(key)

        if current is not None and _is_ha_duplicate_logout(prev_closed, moment, device, duration):
            current_age = (moment - current["start"]).total_seconds()
            if duration > current_age + 60:
                merge_ha_into(prev_closed, moment, device, cap_end=current["start"])
                ha_dups_merged += 1
                continue

        if current is not None and current["start"] <= moment:
            current["end"] = moment
            current["auth_start"] = auth_start
            current["closed_by_gateway"] = device
            if (row.get("Public IP") or "").strip():
                current["ip"] = row["Public IP"].strip()
            if (row.get("Source Region") or "").strip():
                current["region"] = row["Source Region"].strip()
            if not current["client_os"] and (row.get("Client OS") or "").strip():
                current["client_os"] = row["Client OS"].strip()
            sessions.append(current)
            last_closed_by_host[key] = current
            del open_by_host[key]
            continue

        if _is_ha_duplicate_logout(prev_closed, moment, device, duration):
            merge_ha_into(prev_closed, moment, device)
            ha_dups_merged += 1
            continue

        if description == "remove previous login" and duration < SKIP_ORPHAN_RECONNECT_SEC:
            orphan_reconnects_skipped += 1
            continue

        restored_start = auth_start
        if (
            prev_closed is not None
            and prev_closed["end"] is not None
            and restored_start < prev_closed["end"] <= moment
            and (prev_closed["end"] - restored_start).total_seconds() <= 15
        ):
            restored_start = prev_closed["end"]

        restored = new_session(row, restored_start)
        restored["end"] = moment
        restored["auth_start"] = auth_start
        restored["closed_by_gateway"] = device
        sessions.append(restored)
        last_closed_by_host[key] = restored

    sessions.extend(open_by_host.values())
    sessions.sort(key=lambda item: item["start"], reverse=True)
    return sessions, {
        "ha_dups_merged": ha_dups_merged,
        "orphan_reconnects_skipped": orphan_reconnects_skipped,
    }


def canonical_logins(events: list[dict]) -> dict[str, str]:
    variants: dict[str, Counter] = defaultdict(Counter)
    for row in events:
        raw = row["Source User"].strip()
        variants[user_key(raw)][raw] += 1

    result: dict[str, str] = {}
    for key, counter in variants.items():
        upn_items = [(login, cnt) for login, cnt in counter.items() if "@" in login]
        if upn_items:
            upn_items.sort(key=lambda item: (-item[1], item[0].casefold()))
            result[key] = upn_items[0][0]
        else:
            result[key] = counter.most_common(1)[0][0]
    return result


def load_directory(logins_by_key: dict[str, str]) -> dict[str, dict[str, str]]:
    with _DIR_LOCK:
        known: dict[str, dict[str, str]] = {}
        if USERS_PATH.exists():
            with USERS_PATH.open(newline="", encoding="utf-8-sig") as handle:
                for row in csv.DictReader(handle):
                    login = (row.get("login") or "").strip()
                    if not login:
                        continue
                    key = user_key(login)
                    existing = known.get(key)
                    name = (row.get("name") or "").strip()
                    company = (row.get("company") or "").strip()
                    if existing is None:
                        known[key] = {"login": login, "name": name, "company": company}
                    else:
                        if not existing["name"] and name:
                            existing["name"] = name
                        if not existing["company"] and company:
                            existing["company"] = company
                        if "@" not in existing["login"] and "@" in login:
                            existing["login"] = login

        changed = False
        for key, login in logins_by_key.items():
            if key not in known:
                known[key] = {"login": login, "name": "", "company": ""}
                changed = True
        if changed or not USERS_PATH.exists():
            save_directory(list(known.values()))
        return known


def save_directory(users: list[dict[str, str]]) -> None:
    with _DIR_LOCK:
        deduped: dict[str, dict[str, str]] = {}
        for user in users:
            login = (user.get("login") or "").strip()
            if not login:
                continue
            key = user_key(login)
            deduped[key] = {
                "login": login,
                "name": (user.get("name") or "").strip(),
                "company": (user.get("company") or "").strip(),
            }
        ordered = sorted(deduped.values(), key=lambda item: item["login"].casefold())
        tmp_path = USERS_PATH.with_name(f"{USERS_PATH.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        with tmp_path.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle, fieldnames=["login", "name", "company"])
            writer.writeheader()
            for user in ordered:
                writer.writerow(user)
        last_err: Exception | None = None
        for _ in range(10):
            try:
                os.replace(tmp_path, USERS_PATH)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.15)
        tmp_path.unlink(missing_ok=True)
        if last_err:
            raise last_err


def public_sessions(
    sessions: list[dict],
    directory: dict[str, dict[str, str]],
    canonical: dict[str, str],
) -> tuple[list[dict], set[str]]:
    payload = []
    display_tz_offsets: set[str] = set()
    for session in sessions:
        key = session["user_key"]
        display_login = canonical.get(key) or session["login"]
        profile = directory.get(key, {})
        name = (profile.get("name") or "").strip() or pretty_login(display_login)
        company = (profile.get("company") or "").strip() or default_company(display_login)
        start = session["start"]
        end = session["end"]
        active = end is None
        local_start = to_local(start)
        display_tz_offsets.add(fmt_dt_offset(local_start))
        if end is not None:
            local_end = to_local(end)
            display_tz_offsets.add(fmt_dt_offset(local_end))
        else:
            local_end = None

        duration = None if active else max(0, int(round((end - start).total_seconds())))
        start_ts = int(round(start.timestamp()))
        end_ts = None if active else start_ts + duration

        region = session["region"]
        if region.startswith("10."):
            region = "LAN"
        gw_raw = session["gateway"]
        payload.append(
            {
                "user_key": key,
                "login": display_login,
                "user": name,
                "company": company,
                "start": local_start.strftime("%d.%m.%Y, %H:%M:%S"),
                "end": "" if local_end is None else local_end.strftime("%d.%m.%Y, %H:%M:%S"),
                "start_date": local_start.strftime("%Y-%m-%d"),
                "end_date": "" if local_end is None else local_end.strftime("%Y-%m-%d"),
                "start_ts": start_ts,
                "end_ts": end_ts,
                "duration_sec": duration,
                "duration": fmt_duration(duration),
                "active": active,
                "portal": PORTAL_LABELS.get(session["portal"], session["portal"] or "—"),
                "ip": session["ip"] or "—",
                "region": region or "—",
                "gateway": gateway_label(gw_raw),
                "gateway_raw": gw_raw or "—",
                "machine": session["machine"],
                "client_os": session["client_os"] or "—",
            }
        )
    return payload, display_tz_offsets


def build_payload_from_events(events: list[dict], read_stats: dict, display_name: str) -> dict:
    sessions, build_stats = build_sessions(events)
    canonical = canonical_logins(events)
    directory = load_directory(canonical)
    published, display_tz_offsets = public_sessions(sessions, directory, canonical)

    now_local = to_local(datetime.now(timezone.utc))
    dates = [item["start_date"] for item in published]
    earliest = min(dates) if dates else now_local.strftime("%Y-%m-%d")
    latest = max(dates) if dates else earliest
    month_start = latest[:8] + "01"
    default_from = max(earliest, month_start) if dates else earliest

    companies = sorted({item["company"] for item in published})
    gateways = sorted({item["gateway"] for item in published})
    portals = sorted({item["portal"] for item in published})

    users = []
    for key, login in sorted(canonical.items(), key=lambda item: item[1].casefold()):
        profile = directory.get(key, {})
        users.append(
            {
                "user_key": key,
                "login": profile.get("login") or login,
                "name": profile.get("name") or "",
                "company": profile.get("company") or "",
                "suggested_company": default_company(login),
            }
        )

    display_tz_str = ", ".join(sorted(display_tz_offsets)) if display_tz_offsets else fmt_dt_offset(now_local)
    log_end_ts = read_stats.get("log_end_ts")

    return {
        "has_log": True,
        "log_path": display_name,
        "users_path": str(USERS_PATH),
        "total_rows": read_stats["total_rows"],
        "events": read_stats["gateway_events"],
        "skipped_clientless": read_stats["skipped_clientless"],
        "ha_dups_merged": build_stats["ha_dups_merged"],
        "source_tz": read_stats["source_tz"],
        "display_tz": display_tz_str,
        "log_end_clock": fmt_clock(log_end_ts) if log_end_ts else "—",
        "default_from": default_from,
        "default_to": latest,
        "period_min": earliest,
        "period_max": latest,
        "companies": companies,
        "gateways": gateways,
        "portals": portals,
        "users": users,
        "sessions": published,
        "limits": [
            "В CSV есть логин и домен (например, ivanov@hq.corp.local или branch\\petrov), но нет ФИО. Полное ФИО и уточнённое название компании задаются во вкладке «Настройки» и сохраняются в users.csv.",
            "Часовой пояс определяется автоматически из High Res Timestamp (поддерживаются выгрузки Panorama +03:00, прямые выгрузки с филиальных файрволов вроде +06:00 и смешанные мульти-выгрузки). На экране время переводится в локальный часовой пояс Windows с учётом летнего/зимнего времени для каждой даты.",
            "События clientlessvpn-logout отфильтровываются ещё на стороне Panorama/PA при автовыгрузке (и дополнительно при чтении CSV). Дублирующие logout от резервных нод HA-кластера (fw2 + fw1) склеиваются по общему моменту аутентификации даже при долгом 2FA.",
            "Логины одного сотрудника в форматах DOMAIN\\user и user@domain.corp.local автоматически объединяются. В «Сводном табеле» дополнительно отслеживаются перекрытия при одновременной работе с двух устройств.",
        ],
    }


def build_payload(log_path: Path, display_name: str | None = None) -> dict:
    events, read_stats = read_events_file(log_path)
    return build_payload_from_events(events, read_stats, display_name or str(log_path))


def empty_payload() -> dict:
    now_local = to_local(datetime.now(timezone.utc))
    return {
        "has_log": False,
        "log_path": "Файл лога не выбран",
        "users_path": str(USERS_PATH),
        "total_rows": 0,
        "events": 0,
        "skipped_clientless": 0,
        "ha_dups_merged": 0,
        "source_tz": "—",
        "display_tz": fmt_dt_offset(now_local),
        "log_end_clock": "—",
        "default_from": "",
        "default_to": "",
        "period_min": "",
        "period_max": "",
        "companies": [],
        "gateways": [],
        "portals": [],
        "users": [],
        "sessions": [],
        "limits": [
            "Нажмите «Синхр. с PA» для догрузки с Panorama в архив, «+ CSV в архив» для подмешивания старой выгрузки или «Открыть CSV».",
        ],
    }


def _merged_seconds(intervals: list[tuple[int, int]]) -> int:
    if not intervals:
        return 0
    intervals.sort(key=lambda pair: pair[0])
    total = 0
    cur_start, cur_end = intervals[0]
    for st, en in intervals[1:]:
        if st <= cur_end:
            if en > cur_end:
                cur_end = en
        else:
            total += cur_end - cur_start
            cur_start, cur_end = st, en
    total += cur_end - cur_start
    return total


def _session_search_blob(s: dict) -> str:
    return (
        f"{s['user']} {s['login']} {s['company']} {s['machine']} "
        f"{s['ip']} {s['gateway']} {s['gateway_raw']}"
    ).casefold()


def _sort_sessions_inplace(rows: list[dict], sort_key: str, sort_dir: int) -> None:
    valid_keys = {
        "user",
        "company",
        "start_ts",
        "end_ts",
        "duration_sec",
        "active",
        "portal",
        "ip",
        "region",
        "gateway",
    }
    key = sort_key if sort_key in valid_keys else "start_ts"
    reverse = sort_dir < 0

    if key in ("start_ts", "end_ts", "duration_sec", "active"):
        if key == "active":
            rows.sort(
                key=lambda s: (1 if s["active"] else 0, s["start_ts"] or 0),
                reverse=reverse,
            )
            return

        # Разделяем None в конец (как в JS compareValues)
        non_null = [s for s in rows if s.get(key) is not None]
        nulls = [s for s in rows if s.get(key) is None]
        non_null.sort(key=lambda s: (s[key], s["start_ts"] or 0), reverse=reverse)
        nulls.sort(key=lambda s: s["start_ts"] or 0, reverse=True)
        rows[:] = non_null + nulls
        return

    rows.sort(key=lambda s: s["start_ts"] or 0, reverse=True)
    rows.sort(key=lambda s: str(s.get(key) or "").casefold(), reverse=reverse)


def _group_sessions(rows: list[dict], sort_key: str, sort_dir: int) -> list[dict]:
    groups: dict[str, dict] = {}
    for s in rows:
        key = s.get("user_key") or s["login"].lower()
        g = groups.get(key)
        if g is None:
            g = {
                "user": s["user"],
                "company": s["company"],
                "login": s["login"],
                "sessions": 0,
                "active": 0,
                "sec": 0,
                "_intervals": [],
                "last": s["start"],
                "last_ts": s["start_ts"] or 0,
            }
            groups[key] = g
        g["sessions"] += 1
        if s["active"]:
            g["active"] += 1
        elif s["duration_sec"] is not None:
            g["sec"] += s["duration_sec"]
            g["_intervals"].append((s["start_ts"], s["start_ts"] + s["duration_sec"]))
        if (s["start_ts"] or 0) > g["last_ts"]:
            g["last"] = s["start"]
            g["last_ts"] = s["start_ts"] or 0

    result: list[dict] = []
    for g in groups.values():
        net_sec = _merged_seconds(g.pop("_intervals"))
        g["net_sec"] = net_sec
        g["overlap_sec"] = max(0, g["sec"] - net_sec)
        g["total_fmt"] = fmt_duration(g["sec"])
        g["net_fmt"] = fmt_duration(net_sec)
        g["overlap_fmt"] = fmt_duration(g["overlap_sec"])
        result.append(g)

    key_map = {
        "user": "user",
        "company": "company",
        "sessions": "sessions",
        "active": "active",
        "sec": "sec",
        "netSec": "net_sec",
        "net_sec": "net_sec",
        "lastTs": "last_ts",
        "last_ts": "last_ts",
    }
    sk = key_map.get(sort_key, "sec")
    reverse = sort_dir < 0
    if sk in ("sessions", "active", "sec", "net_sec", "last_ts"):
        result.sort(key=lambda g: (g[sk], g["sec"]), reverse=reverse)
    else:
        result.sort(key=lambda g: g["sec"], reverse=True)
        result.sort(key=lambda g: str(g[sk] or "").casefold(), reverse=reverse)
    return result


def _csv_escape_semicolon(rows_cells: list[list[object]], header: list[str]) -> bytes:
    buf = io.StringIO()
    buf.write(";".join(header) + "\r\n")
    for cells in rows_cells:
        escaped = ['"' + str("" if c is None else c).replace('"', '""') + '"' for c in cells]
        buf.write(";".join(escaped) + "\r\n")
    return buf.getvalue().encode("utf-8-sig")


def find_default_log() -> Path | None:
    candidates: list[Path] = []
    env_log = os.environ.get("GP_LOG_CSV")
    if env_log:
        candidates.append(Path(env_log).expanduser())

    # Приоритет у локального накопительного архива
    if archive_store.ARCHIVE_CSV_PATH.exists() and archive_store.ARCHIVE_CSV_PATH.is_file():
        return archive_store.ARCHIVE_CSV_PATH.resolve()

    desktop = Path.home() / "Desktop"
    for folder in (Path.cwd(), APP_DIR, desktop):
        candidates.append(folder / "log (1).csv")
        candidates.append(folder / "log.csv")

    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return candidate.resolve()

    if EXPORTS_DIR.exists():
        exported = sorted(EXPORTS_DIR.glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True)
        if exported:
            return exported[0].resolve()

    for csv_file in sorted(APP_DIR.glob("*.csv")):
        if csv_file.name.lower() != "users.csv":
            return csv_file.resolve()
    return None


class App:
    def __init__(self, log_path: Path | None) -> None:
        self._lock = threading.RLock()
        self.log_path: Path | None = log_path
        self.uploaded_bytes: bytes | None = None
        self.display_name: str | None = str(log_path) if log_path else None
        # Двухуровневый кэш в RAM: (raw_sessions) + (published_sessions с учётом users.csv)
        self._raw_cache_key: tuple | None = None
        self._raw_cache_val: dict | None = None
        self._pub_cache_key: tuple | None = None
        self._pub_cache_val: dict | None = None

        # Состояние Palo Alto XML API
        self._pa_lock = threading.RLock()
        cfg_meta = archive_store.get_sync_config_meta()
        self.pa_host: str = cfg_meta.get("host") or pa_client.DEFAULT_PA_HOST
        self.pa_api_key: str | None = None
        if cfg_meta.get("has_saved_key"):
            try:
                saved_host, saved_key, _, _ = archive_store.load_sync_config_secret()
                self.pa_host = saved_host
                self.pa_api_key = saved_key
            except Exception:
                pass
        self.pa_username: str = ""
        self.pa_password: str = ""
        self.pa_fw_keys: dict[str, str] = {}
        self.pa_is_panorama: bool = True
        self.pa_local_name: str = "Panorama"
        self.pa_devices: list[dict] = []
        self.pa_cancel_event = threading.Event()
        self.pa_last_csv_bytes: bytes | None = None
        self.pa_last_csv_name: str = "gp_export.csv"
        self.pa_job: dict = self._idle_pa_job()

    @staticmethod
    def _idle_pa_job() -> dict:
        return {
            "running": False,
            "done": False,
            "cancelled": False,
            "error": "",
            "progress_pct": 0,
            "current_target": "",
            "total_targets": 0,
            "done_targets": 0,
            "rows_collected": 0,
            "dups_skipped": 0,
            "saved_file": "",
            "has_download": False,
            "logs": [],
        }

    def _is_viewing_archive(self) -> bool:
        if self.uploaded_bytes is not None or self.log_path is None:
            return False
        try:
            return self.log_path.resolve() == archive_store.ARCHIVE_CSV_PATH.resolve()
        except OSError:
            return False

    def _attach_archive_meta(self, payload: dict) -> dict:
        info = archive_store.get_archive_info()
        payload["is_archive_view"] = self._is_viewing_archive()
        payload["archive"] = {
            "exists": info["exists"],
            "path": info["path"],
            "rows": info["rows"],
            "size_kb": info["size_kb"],
            "period_min": info["period_min"],
            "period_max": info["period_max"],
            "updated_at": info["updated_at"],
            "retention_days": info["retention_days"],
            "has_saved_key": info["has_saved_key"],
            "last_sync": info["last_sync"],
        }
        return payload

    @staticmethod
    def _users_sig() -> tuple | None:
        try:
            st = USERS_PATH.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _get_snapshot(self) -> dict:
        """Возвращает закэшированный снимок сессий и метаданных (пересобирается только при изменении файлов)."""
        with self._lock:
            if self.uploaded_bytes is not None:
                raw_key = ("mem", id(self.uploaded_bytes), len(self.uploaded_bytes))
                label = self.display_name or "uploaded.csv"
                if self._raw_cache_key != raw_key or self._raw_cache_val is None:
                    events, read_stats = read_events_bytes(self.uploaded_bytes)
                    sessions, build_stats = build_sessions(events)
                    canonical = canonical_logins(events)
                    self._raw_cache_key = raw_key
                    self._raw_cache_val = {
                        "read_stats": read_stats,
                        "sessions": sessions,
                        "build_stats": build_stats,
                        "canonical": canonical,
                        "label": label,
                    }
                    self._pub_cache_key = None
            elif self.log_path is not None and self.log_path.exists():
                st = self.log_path.stat()
                raw_key = ("file", str(self.log_path.resolve()), st.st_mtime_ns, st.st_size)
                label = (
                    "Локальный архив · archive/gp_archive.csv"
                    if self._is_viewing_archive()
                    else (self.display_name or str(self.log_path))
                )
                if self._raw_cache_key != raw_key or self._raw_cache_val is None:
                    events, read_stats = read_events_file(self.log_path)
                    sessions, build_stats = build_sessions(events)
                    canonical = canonical_logins(events)
                    self._raw_cache_key = raw_key
                    self._raw_cache_val = {
                        "read_stats": read_stats,
                        "sessions": sessions,
                        "build_stats": build_stats,
                        "canonical": canonical,
                        "label": label,
                    }
                    self._pub_cache_key = None
                else:
                    self._raw_cache_val["label"] = label
            else:
                empty = empty_payload()
                return {
                    "has_log": False,
                    "meta": {k: v for k, v in empty.items() if k not in ("sessions", "users")},
                    "users": [],
                    "sessions": [],
                    "search_blobs": [],
                }

            raw = self._raw_cache_val
            assert raw is not None
            canonical = raw["canonical"]
            # load_directory может создать/дополнить users.csv при появлении новых логинов
            directory = load_directory(canonical)
            users_sig = self._users_sig()
            pub_key = (raw_key, users_sig, raw["label"])

            if self._pub_cache_key == pub_key and self._pub_cache_val is not None:
                return self._pub_cache_val

            published, display_tz_offsets = public_sessions(raw["sessions"], directory, canonical)
            search_blobs = [_session_search_blob(s) for s in published]

            read_stats = raw["read_stats"]
            build_stats = raw["build_stats"]
            now_local = to_local(datetime.now(timezone.utc))
            dates = [item["start_date"] for item in published]
            earliest = min(dates) if dates else now_local.strftime("%Y-%m-%d")
            latest = max(dates) if dates else earliest
            month_start = latest[:8] + "01"
            default_from = max(earliest, month_start) if dates else earliest

            companies = sorted({item["company"] for item in published})
            gateways = sorted({item["gateway"] for item in published})
            portals = sorted({item["portal"] for item in published})

            users = []
            for key, login in sorted(canonical.items(), key=lambda item: item[1].casefold()):
                profile = directory.get(key, {})
                users.append(
                    {
                        "user_key": key,
                        "login": profile.get("login") or login,
                        "name": profile.get("name") or "",
                        "company": profile.get("company") or "",
                        "suggested_company": default_company(login),
                    }
                )

            display_tz_str = ", ".join(sorted(display_tz_offsets)) if display_tz_offsets else fmt_dt_offset(now_local)
            log_end_ts = read_stats.get("log_end_ts")
            meta = {
                "has_log": True,
                "log_path": raw["label"],
                "users_path": str(USERS_PATH),
                "total_rows": read_stats["total_rows"],
                "events": read_stats["gateway_events"],
                "skipped_clientless": read_stats["skipped_clientless"],
                "ha_dups_merged": build_stats["ha_dups_merged"],
                "source_tz": read_stats["source_tz"],
                "display_tz": display_tz_str,
                "log_end_clock": fmt_clock(log_end_ts) if log_end_ts else "—",
                "default_from": default_from,
                "default_to": latest,
                "period_min": earliest,
                "period_max": latest,
                "companies": companies,
                "gateways": gateways,
                "portals": portals,
                "total_sessions_all": len(published),
                "total_users_all": len(users),
                "limits": [
                    "В CSV есть логин и домен (например, ivanov@hq.corp.local или branch\\petrov), но нет ФИО. Полное ФИО и уточнённое название компании задаются во вкладке «Настройки» и сохраняются в users.csv.",
                    "Часовой пояс определяется автоматически из High Res Timestamp (поддерживаются выгрузки Panorama +03:00, прямые выгрузки с филиальных файрволов вроде +06:00 и смешанные мульти-выгрузки). На экране время переводится в локальный часовой пояс Windows с учётом летнего/зимнего времени для каждой даты.",
                    "Локальный накопительный архив (archive/gp_archive.csv) автоматически хранит скользящее окно за последние 365 дней без SQL и обрезает более старые записи при каждой синхронизации.",
                    "Фильтрация, сортировка, сводный табель, постраничный вывод и экспорт CSV выполняются на сервере — интерфейс не тормозит даже при полном годовом архиве (~100 000+ сессий).",
                ],
            }

            snap = {
                "has_log": True,
                "meta": meta,
                "users": users,
                "sessions": published,
                "search_blobs": search_blobs,
            }
            self._pub_cache_key = pub_key
            self._pub_cache_val = snap
            return snap

    def meta(self) -> dict:
        snap = self._get_snapshot()
        return self._attach_archive_meta(dict(snap["meta"]))

    def data(self) -> dict:
        """Полная выгрузка JSON (сохранена для обратной совместимости)."""
        snap = self._get_snapshot()
        payload = dict(snap["meta"])
        payload["users"] = snap["users"]
        payload["sessions"] = snap["sessions"]
        return self._attach_archive_meta(payload)

    def _filter_sessions(
        self,
        snap: dict,
        view: str,
        q: str,
        company: str,
        gateway: str,
        portal: str,
        date_from: str,
        date_to: str,
    ) -> tuple[list[dict], int, int]:
        sessions = snap["sessions"]
        blobs = snap["search_blobs"]
        q_low = (q or "").strip().casefold()

        matched: list[dict] = []
        boundary_count = 0
        boundary_sec = 0
        is_active_view = view == "active"
        check_boundary = (not is_active_view) and (view != "settings") and bool(date_from)

        for s, blob in zip(sessions, blobs):
            if company and s["company"] != company:
                continue
            if gateway and s["gateway"] != gateway:
                continue
            if portal and s["portal"] != portal:
                continue
            if q_low and q_low not in blob:
                continue

            if is_active_view:
                if s["active"]:
                    matched.append(s)
                continue

            sd = s["start_date"]
            if date_from and sd < date_from:
                if check_boundary:
                    if s["active"] or (s["end_date"] and s["end_date"] >= date_from and (not date_to or sd <= date_to)):
                        boundary_count += 1
                        boundary_sec += s["duration_sec"] or 0
                continue
            if date_to and sd > date_to:
                continue
            matched.append(s)

        return matched, boundary_count, boundary_sec

    def query_view(
        self,
        view: str = "stats",
        q: str = "",
        company: str = "",
        gateway: str = "",
        portal: str = "",
        date_from: str = "",
        date_to: str = "",
        sort_key: str = "start_ts",
        sort_dir: int = -1,
        page: int = 1,
        page_size: int = 200,
    ) -> dict:
        snap = self._get_snapshot()
        page_size = max(50, min(int(page_size or 200), 1000))
        page = max(1, int(page or 1))

        if view == "settings":
            users = snap["users"]
            q_low = (q or "").strip().casefold()
            if q_low:
                filtered_users = [
                    u
                    for u in users
                    if q_low in f"{u['login']} {u['name']} {u['company']} {u['suggested_company']}".casefold()
                ]
            else:
                filtered_users = users
            return {
                "view": "settings",
                "total_count": len(filtered_users),
                "total_sec": 0,
                "total_fmt": "—",
                "boundary_count": 0,
                "boundary_sec": 0,
                "boundary_fmt": "—",
                "users_path": snap["meta"]["users_path"],
                "limits": snap["meta"]["limits"],
                "users": filtered_users,
            }

        matched, boundary_count, boundary_sec = self._filter_sessions(
            snap=snap,
            view=view,
            q=q,
            company=company,
            gateway=gateway,
            portal=portal,
            date_from=date_from,
            date_to=date_to,
        )
        total_sec = sum((s["duration_sec"] or 0) for s in matched)

        if view in ("summary", "compare"):
            eff_sort = "sec" if view == "compare" else (sort_key or "sec")
            eff_dir = -1 if view == "compare" else sort_dir
            groups = _group_sessions(matched, eff_sort, eff_dir)
            max_sec = max((g["sec"] for g in groups), default=1) or 1
            total_items = len(groups)
            total_pages = max(1, math.ceil(total_items / page_size))
            if page > total_pages:
                page = total_pages
            start_idx = (page - 1) * page_size
            items = groups[start_idx : start_idx + page_size]
            return {
                "view": view,
                "total_count": len(matched),
                "total_sec": total_sec,
                "total_fmt": fmt_duration(total_sec),
                "boundary_count": boundary_count,
                "boundary_sec": boundary_sec,
                "boundary_fmt": fmt_duration(boundary_sec),
                "max_sec": max_sec,
                "page": page,
                "page_size": page_size,
                "total_items": total_items,
                "total_pages": total_pages,
                "offset": start_idx,
                "items": items,
            }

        _sort_sessions_inplace(matched, sort_key or "start_ts", sort_dir)
        total_items = len(matched)
        total_pages = max(1, math.ceil(total_items / page_size))
        if page > total_pages:
            page = total_pages
        start_idx = (page - 1) * page_size
        items = matched[start_idx : start_idx + page_size]
        return {
            "view": view,
            "total_count": total_items,
            "total_sec": total_sec,
            "total_fmt": fmt_duration(total_sec),
            "boundary_count": boundary_count,
            "boundary_sec": boundary_sec,
            "boundary_fmt": fmt_duration(boundary_sec),
            "page": page,
            "page_size": page_size,
            "total_items": total_items,
            "total_pages": total_pages,
            "offset": start_idx,
            "items": items,
        }

    def export_view_csv(
        self,
        view: str = "stats",
        q: str = "",
        company: str = "",
        gateway: str = "",
        portal: str = "",
        date_from: str = "",
        date_to: str = "",
        sort_key: str = "start_ts",
        sort_dir: int = -1,
    ) -> tuple[str, bytes]:
        snap = self._get_snapshot()
        if view == "settings":
            header = ["Логин", "ФИО на экране", "Компания", "Компания по домену"]
            cells = [
                [u["login"], u["name"], u["company"], u["suggested_company"]]
                for u in snap["users"]
            ]
            return "vpn-users.csv", _csv_escape_semicolon(cells, header)
        matched, _, _ = self._filter_sessions(
            snap=snap,
            view=view,
            q=q,
            company=company,
            gateway=gateway,
            portal=portal,
            date_from=date_from,
            date_to=date_to,
        )
        if view in ("summary", "compare"):
            groups = _group_sessions(matched, "sec" if view == "compare" else (sort_key or "sec"), -1 if view == "compare" else sort_dir)
            header = [
                "Пользователь",
                "Логин",
                "Компания",
                "Сессий",
                "Активных",
                "Общее время",
                "Общее время (сек)",
                "Время без наложений",
                "Без наложений (сек)",
                "Перекрытие (сек)",
                "Последний вход",
            ]
            cells = [
                [
                    g["user"],
                    g["login"],
                    g["company"],
                    g["sessions"],
                    g["active"],
                    g["total_fmt"],
                    g["sec"],
                    g["net_fmt"],
                    g["net_sec"],
                    g["overlap_sec"],
                    g["last"],
                ]
                for g in groups
            ]
            return "vpn-summary.csv", _csv_escape_semicolon(cells, header)

        _sort_sessions_inplace(matched, sort_key or "start_ts", sort_dir)
        header = [
            "Пользователь",
            "Логин",
            "Компания",
            "Время входа",
            "Время выхода",
            "Длительность",
            "Длительность (сек)",
            "Статус",
            "Портал",
            "IP пользователя",
            "Регион",
            "Шлюз",
            "Устройство шлюза",
            "Компьютер",
            "ОС",
        ]
        cells = [
            [
                s["user"],
                s["login"],
                s["company"],
                s["start"],
                s["end"] or "",
                s["duration"],
                "" if s["duration_sec"] is None else s["duration_sec"],
                "Активно" if s["active"] else "Завершено",
                s["portal"],
                s["ip"],
                s["region"],
                s["gateway"],
                s["gateway_raw"],
                s["machine"],
                s["client_os"],
            ]
            for s in matched
        ]
        return "vpn-sessions.csv", _csv_escape_semicolon(cells, header)

    def load_uploaded_csv(self, filename: str, raw_bytes: bytes) -> dict:
        # Валидируем CSV сразу до замены текущего состояния
        events, read_stats = read_events_bytes(raw_bytes)
        sessions, build_stats = build_sessions(events)
        canonical = canonical_logins(events)
        with self._lock:
            self.uploaded_bytes = raw_bytes
            self.display_name = filename or "uploaded.csv"
            self._raw_cache_key = ("mem", id(raw_bytes), len(raw_bytes))
            self._raw_cache_val = {
                "read_stats": read_stats,
                "sessions": sessions,
                "build_stats": build_stats,
                "canonical": canonical,
                "label": self.display_name,
            }
            self._pub_cache_key = None
        return self.meta()

    def open_archive(self) -> dict:
        if not archive_store.ARCHIVE_CSV_PATH.exists():
            raise FileNotFoundError("Локальный архив пока пуст. Нажмите «Синхр. с PA» или «+ CSV в архив».")
        with self._lock:
            self.uploaded_bytes = None
            self.log_path = archive_store.ARCHIVE_CSV_PATH.resolve()
            self.display_name = str(self.log_path)
            self._pub_cache_key = None
        return self.meta()

    def merge_uploaded_csv_to_archive(self, filename: str, raw_bytes: bytes) -> dict:
        merge_res = archive_store.merge_csv_bytes_into_archive(raw_bytes, source_label=f"CSV: {filename}")
        with self._lock:
            self.uploaded_bytes = None
            self.log_path = archive_store.ARCHIVE_CSV_PATH.resolve()
            self.display_name = str(self.log_path)
            self._pub_cache_key = None
        meta = self.meta()
        meta["merge_result"] = merge_res
        return meta

    def update_directory(self, users: list[dict]) -> None:
        with _DIR_LOCK:
            current: dict[str, dict[str, str]] = {}
            if USERS_PATH.exists():
                with USERS_PATH.open(newline="", encoding="utf-8-sig") as handle:
                    for row in csv.DictReader(handle):
                        login = (row.get("login") or "").strip()
                        if login:
                            current[user_key(login)] = {
                                "login": login,
                                "name": (row.get("name") or "").strip(),
                                "company": (row.get("company") or "").strip(),
                            }
            for user in users:
                login = (user.get("login") or "").strip()
                if not login:
                    continue
                current[user_key(login)] = {
                    "login": login,
                    "name": (user.get("name") or "").strip(),
                    "company": (user.get("company") or "").strip(),
                }
            save_directory(list(current.values()))

    # --- Palo Alto XML API ---

    def pa_connect_and_list(self, host: str, username: str, password: str, use_cached_key: bool) -> dict:
        clean_host = pa_client.normalize_host(host or pa_client.DEFAULT_PA_HOST)
        with self._pa_lock:
            key = self.pa_api_key if (use_cached_key and self.pa_host == clean_host and self.pa_api_key) else None

        if not key:
            key = pa_client.keygen(clean_host, username, password)

        devices, is_panorama, local_name = pa_client.list_connected_devices(clean_host, key)
        enriched = []
        for dev in devices:
            h_low = dev["hostname"].lower()
            lbl = gateway_label(dev["hostname"])
            enriched.append(
                {
                    **dev,
                    "label": "" if lbl == dev["hostname"] else lbl,
                    "is_gp_gateway": h_low in PRIMARY_GP_GATEWAYS,
                }
            )

        with self._pa_lock:
            self.pa_host = clean_host
            self.pa_api_key = key
            if username and password:
                if username != self.pa_username or password != self.pa_password:
                    self.pa_fw_keys.clear()
                self.pa_username = username
                self.pa_password = password
            self.pa_is_panorama = is_panorama
            self.pa_local_name = local_name
            self.pa_devices = enriched

        return {
            "ok": True,
            "host": clean_host,
            "has_key": True,
            "has_creds": bool(self.pa_username and self.pa_password),
            "is_panorama": is_panorama,
            "local_name": local_name,
            "default_query": pa_client.DEFAULT_GP_QUERY,
            "devices": enriched,
        }

    def pa_status(self) -> dict:
        arch = archive_store.get_archive_info()
        with self._pa_lock:
            return {
                "host": self.pa_host,
                "has_key": bool(self.pa_api_key),
                "has_saved_key": arch["has_saved_key"],
                "saved_key_at": arch["saved_key_at"],
                "saved_key_enc": arch["saved_key_enc"],
                "has_creds": bool(self.pa_username and self.pa_password),
                "is_panorama": self.pa_is_panorama,
                "local_name": self.pa_local_name,
                "default_query": arch["saved_query"] or pa_client.DEFAULT_GP_QUERY,
                "devices": self.pa_devices,
                "archive": arch,
                "job": {**self.pa_job, "logs": list(self.pa_job["logs"])},
            }

    def pa_save_key(self, host: str, query: str) -> dict:
        with self._pa_lock:
            if not self.pa_api_key:
                raise ValueError("Сначала подключитесь к Panorama (введите логин и пароль).")
            clean_host = pa_client.normalize_host(host or self.pa_host)
            if clean_host != self.pa_host:
                raise ValueError("Адрес сервера изменён — сначала нажмите «Подключиться».")
            api_key = self.pa_api_key
        cur_ret = archive_store.get_sync_config_meta().get("retention_days", archive_store.DEFAULT_RETENTION_DAYS)
        saved = archive_store.save_sync_config(clean_host, api_key, query, retention_days=cur_ret)
        return {"ok": True, **saved}

    def pa_clear_key(self) -> dict:
        archive_store.clear_sync_config()
        with self._pa_lock:
            self.pa_password = ""
            self.pa_fw_keys.clear()
        return {"ok": True, "has_saved_key": False}

    def pa_cancel(self) -> dict:
        with self._pa_lock:
            if self.pa_job["running"]:
                self.pa_cancel_event.set()
                self.pa_job["logs"].append("Запрошена отмена выгрузки...")
        return {"ok": True}

    def pa_start_export(
        self,
        host: str,
        targets: list[dict],
        query: str,
        days_back: int,
        save_csv: bool,
        fetch_mode: str = "auto",
        append_to_archive: bool = True,
    ) -> dict:
        mode = (fetch_mode or "auto").strip().lower()
        if mode not in ("auto", "direct", "panorama_proxy"):
            mode = "auto"

        with self._pa_lock:
            if self.pa_job["running"]:
                raise ValueError("Выгрузка уже выполняется.")
            if not self.pa_api_key:
                raise ValueError("Сначала подключитесь к Panorama (введите логин и пароль).")
            if not targets:
                targets = [{"serial": "", "hostname": self.pa_local_name or "Panorama", "ip": ""}]

            clean_host = pa_client.normalize_host(host or self.pa_host)
            if clean_host != self.pa_host:
                raise ValueError("Адрес сервера изменён — сначала нажмите «Подключиться».")
            api_key = self.pa_api_key
            username = self.pa_username
            password = self.pa_password
            ip_by_serial = {d["serial"]: d.get("ip", "") for d in self.pa_devices if d.get("serial")}

            self.pa_cancel_event.clear()
            self.pa_last_csv_bytes = None
            self.pa_last_csv_name = "gp_export.csv"
            self.pa_job = self._idle_pa_job()
            self.pa_job["running"] = True
            self.pa_job["total_targets"] = len(targets)
            depth_label = f"{days_back} дн." if days_back > 0 else "всё доступное на устройствах"
            dest_label = "догрузка в локальный архив" if append_to_archive else "отдельная выгрузка"
            self.pa_job["logs"].append(
                f"Старт ({dest_label}) с {clean_host}: источников {len(targets)}, глубина: {depth_label}"
            )

        thread = threading.Thread(
            target=self._run_pa_export_worker,
            args=(
                clean_host,
                api_key,
                username,
                password,
                ip_by_serial,
                targets,
                query,
                days_back,
                save_csv,
                mode,
                append_to_archive,
            ),
            daemon=True,
        )
        thread.start()
        return {"ok": True}

    def _pa_log(self, text: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        with self._pa_lock:
            self.pa_job["logs"].append(f"[{stamp}] {text}")
            if len(self.pa_job["logs"]) > 300:
                self.pa_job["logs"] = self.pa_job["logs"][-300:]

    def _get_direct_fw_key(self, fw_ip: str, username: str, password: str) -> str:
        with self._pa_lock:
            cached = self.pa_fw_keys.get(fw_ip)
        if cached:
            return cached
        if not username or not password:
            raise pa_client.PaloAltoError(
                f"Нет логина/пароля в памяти для прямого подключения к {fw_ip}. Нажмите «Подключиться» заново."
            )
        fw_key = pa_client.keygen(fw_ip, username, password, timeout=10)
        with self._pa_lock:
            self.pa_fw_keys[fw_ip] = fw_key
        return fw_key

    def _fetch_direct_fw(
        self,
        fw_ip: str,
        hostname: str,
        username: str,
        password: str,
        query: str,
        days_back: int,
    ) -> list[dict[str, str]]:
        fw_key = self._get_direct_fw_key(fw_ip, username, password)
        return pa_client.fetch_device_gp_logs(
            host=fw_ip,
            api_key=fw_key,
            base_query=query,
            target_serial=None,
            target_name=hostname,
            days_back=days_back,
            log_cb=self._pa_log,
            cancel_event=self.pa_cancel_event,
            verify_target_proxy=False,
        )

    def _run_pa_export_worker(
        self,
        host: str,
        api_key: str,
        username: str,
        password: str,
        ip_by_serial: dict[str, str],
        targets: list[dict],
        query: str,
        days_back: int,
        save_csv: bool,
        fetch_mode: str,
        append_to_archive: bool = True,
    ) -> None:
        merged_rows: list[dict[str, str]] = []
        seen_global: set[tuple[str, ...]] = set()
        dups_skipped = 0
        total = len(targets)
        panorama_ignores_log_target = False

        try:
            for idx, item in enumerate(targets, start=1):
                if self.pa_cancel_event.is_set():
                    raise pa_client.PaloAltoError("Выгрузка отменена пользователем.")

                serial = (item.get("serial") or "").strip() or None
                hostname = (item.get("hostname") or ("Panorama" if serial is None else serial)).strip()
                fw_ip = (item.get("ip") or (ip_by_serial.get(serial or "", "") if serial else "")).strip()

                with self._pa_lock:
                    self.pa_job["current_target"] = hostname
                    self.pa_job["progress_pct"] = int(((idx - 1) / total) * 100)

                dev_rows: list[dict[str, str]] = []
                source_via = "Panorama"

                try:
                    if serial is None:
                        # Запрос к самой Panorama (или standalone FW)
                        self._pa_log(f"({idx}/{total}) Запрос логов: {hostname} ({host})...")
                        dev_rows = pa_client.fetch_device_gp_logs(
                            host=host,
                            api_key=api_key,
                            base_query=query,
                            target_serial=None,
                            target_name=hostname,
                            days_back=days_back,
                            log_cb=self._pa_log,
                            cancel_event=self.pa_cancel_event,
                            verify_target_proxy=False,
                        )
                    elif fetch_mode == "direct" or (fetch_mode == "auto" and panorama_ignores_log_target):
                        if not fw_ip:
                            raise pa_client.PaloAltoError(
                                f"Для {hostname} не указан management IP — прямое подключение невозможно."
                            )
                        source_via = f"напрямую {fw_ip}"
                        self._pa_log(f"({idx}/{total}) Прямой запрос к {hostname} ({fw_ip})...")
                        dev_rows = self._fetch_direct_fw(fw_ip, hostname, username, password, query, days_back)
                    else:
                        source_via = f"Panorama proxy target={serial}"
                        self._pa_log(f"({idx}/{total}) Запрос через Panorama → {hostname} (target={serial})...")
                        try:
                            dev_rows = pa_client.fetch_device_gp_logs(
                                host=host,
                                api_key=api_key,
                                base_query=query,
                                target_serial=serial,
                                target_name=hostname,
                                days_back=days_back,
                                log_cb=self._pa_log,
                                cancel_event=self.pa_cancel_event,
                                verify_target_proxy=True,
                            )
                        except pa_client.TargetNotProxiedError as proxy_exc:
                            if fetch_mode == "panorama_proxy":
                                self._pa_log(f"[!] {proxy_exc} (режим строго через Panorama — устройство пропущено)")
                                dev_rows = []
                            else:
                                panorama_ignores_log_target = True
                                self._pa_log(f"[!] {proxy_exc}")
                                if fw_ip:
                                    source_via = f"напрямую {fw_ip}"
                                    self._pa_log(
                                        f"    -> Переключаюсь на прямой опрос локального диска {hostname} ({fw_ip})..."
                                    )
                                    dev_rows = self._fetch_direct_fw(
                                        fw_ip, hostname, username, password, query, days_back
                                    )
                                else:
                                    self._pa_log(f"[!] У {hostname} нет management IP для прямого подключения.")
                                    dev_rows = []

                    added_global = 0
                    for row in dev_rows:
                        dkeys = pa_client.row_dedup_keys(row)
                        if any(k in seen_global for k in dkeys):
                            dups_skipped += 1
                            continue
                        for k in dkeys:
                            seen_global.add(k)
                        merged_rows.append(row)
                        added_global += 1

                    if dev_rows:
                        summary = pa_client.summarize_rows_period(dev_rows)
                        self._pa_log(f"    ✓ {hostname} [{source_via}]: {summary} (добавлено новых: {added_global})")

                except pa_client.PaloAltoError as exc:
                    if self.pa_cancel_event.is_set():
                        raise
                    self._pa_log(f"[!] Ошибка на {hostname}: {exc}")

                with self._pa_lock:
                    self.pa_job["done_targets"] = idx
                    self.pa_job["rows_collected"] = len(merged_rows)
                    self.pa_job["dups_skipped"] = dups_skipped
                    self.pa_job["progress_pct"] = int((idx / total) * 100)

            if not merged_rows:
                self._pa_log("Подходящих записей GlobalProtect не найдено.")
                with self._pa_lock:
                    self.pa_job["running"] = False
                    self.pa_job["done"] = True
                    self.pa_job["current_target"] = ""
                    self.pa_job["progress_pct"] = 100
                return

            csv_bytes = pa_client.rows_to_csv_bytes(merged_rows)
            ts_tag = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            if len(targets) == 1:
                short_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", targets[0].get("hostname") or "panorama")
                filename = f"gp_{short_name}_{ts_tag}.csv"
            else:
                filename = f"gp_multi_{len(targets)}src_{ts_tag}.csv"

            saved_path_str = ""
            if save_csv:
                EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
                out_path = EXPORTS_DIR / filename
                out_path.write_bytes(csv_bytes)
                saved_path_str = str(out_path)
                self._pa_log(f"Снимок CSV сохранён: {out_path} ({len(csv_bytes) / 1024:.1f} КБ)")

            if append_to_archive:
                started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                merge_res = archive_store.merge_rows_into_archive(merged_rows, source_label=f"UI sync {host}")
                archive_store.write_sync_status(
                    {
                        "ok": True,
                        "mode": "ui-sync",
                        "host": host,
                        "started_at": started_at,
                        "finished_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "last_ok_ts": time.time(),
                        "fetched_rows": len(merged_rows),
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
                )
                with self._lock:
                    self.uploaded_bytes = None
                    self.log_path = archive_store.ARCHIVE_CSV_PATH.resolve()
                    self.display_name = str(self.log_path)
                    self._pub_cache_key = None
                pruned_note = (
                    f", очищено старше {merge_res['retention_days']} дн.: {merge_res['pruned_old']}"
                    if merge_res.get("pruned_old")
                    else ""
                )
                self._pa_log(
                    f"Архив обновлён: +{merge_res['added_rows']} новых, дублей: {merge_res['dups_skipped']}{pruned_note}, "
                    f"всего в архиве: {merge_res['total_rows']} ({merge_res['period_min']} .. {merge_res['period_max']})."
                )
            else:
                display_label = saved_path_str or f"PA API · {filename}"
                self.load_uploaded_csv(display_label, csv_bytes)
                self._pa_log(
                    f"Готово! Итого уникальных строк: {len(merged_rows)} "
                    f"(отброшено меж-источниковых дублей: {dups_skipped}). Данные загружены в трекер."
                )

            with self._pa_lock:
                self.pa_last_csv_bytes = csv_bytes
                self.pa_last_csv_name = filename
                self.pa_job["saved_file"] = saved_path_str or str(archive_store.ARCHIVE_CSV_PATH)
                self.pa_job["has_download"] = True
                self.pa_job["running"] = False
                self.pa_job["done"] = True
                self.pa_job["current_target"] = ""
                self.pa_job["progress_pct"] = 100

        except Exception as exc:  # noqa: BLE001
            cancelled = self.pa_cancel_event.is_set()
            self._pa_log(f"Остановлено: {exc}")
            with self._pa_lock:
                self.pa_job["running"] = False
                self.pa_job["done"] = True
                self.pa_job["cancelled"] = cancelled
                self.pa_job["error"] = "" if cancelled else str(exc)
                self.pa_job["current_target"] = ""


def _is_local_host_header(host_header: str) -> bool:
    raw = (host_header or "").strip().lower()
    if not raw:
        return True
    host_only = raw.split(":", 1)[0]
    return host_only in ("127.0.0.1", "localhost")


def _is_local_origin(origin_header: str) -> bool:
    raw = (origin_header or "").strip()
    if not raw:
        return True
    parsed = urlparse(raw)
    return parsed.scheme == "http" and (parsed.hostname or "").lower() in ("127.0.0.1", "localhost")


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _check_security(self, is_post: bool = False) -> bool:
            if not _is_local_host_header(self.headers.get("Host") or ""):
                self._send_json(403, {"error": "Доступ разрешён только с 127.0.0.1 / localhost."})
                return False
            if is_post:
                origin = self.headers.get("Origin") or ""
                if origin and not _is_local_origin(origin):
                    self._send_json(403, {"error": "Межсайтовые POST-запросы запрещены."})
                    return False
                sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sec_fetch and sec_fetch not in ("same-origin", "same-site", "none"):
                    self._send_json(403, {"error": "Межсайтовые POST-запросы запрещены."})
                    return False
            return True

        def _send(
            self,
            code: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            use_gzip = (
                len(body) >= 1024
                and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
                and (content_type.startswith("application/json") or content_type.startswith("text/"))
            )
            out_body = gzip.compress(body, compresslevel=5) if use_gzip else body
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(out_body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(out_body)

        def _send_json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send(code, body, "application/json; charset=utf-8")

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_security(is_post=False):
                return
            parsed_url = urlparse(self.path)
            path = parsed_url.path
            qs = parse_qs(parsed_url.query, keep_blank_values=True)
            qget = lambda name, default="": (qs.get(name) or [default])[0]
            try:
                if path in ("/", "/index.html"):
                    body = INDEX_PATH.read_bytes()
                    self._send(200, body, "text/html; charset=utf-8")
                    return
                if path == "/api/meta":
                    self._send_json(200, app.meta())
                    return
                if path == "/api/view":
                    result = app.query_view(
                        view=qget("view", "stats"),
                        q=qget("q", ""),
                        company=qget("company", ""),
                        gateway=qget("gateway", ""),
                        portal=qget("portal", ""),
                        date_from=qget("from", ""),
                        date_to=qget("to", ""),
                        sort_key=qget("sort", "start_ts"),
                        sort_dir=-1 if safe_int(qget("dir", "-1"), -1) < 0 else 1,
                        page=safe_int(qget("page", "1"), 1),
                        page_size=safe_int(qget("page_size", "200"), 200),
                    )
                    self._send_json(200, result)
                    return
                if path == "/api/export":
                    fname, csv_bytes = app.export_view_csv(
                        view=qget("view", "stats"),
                        q=qget("q", ""),
                        company=qget("company", ""),
                        gateway=qget("gateway", ""),
                        portal=qget("portal", ""),
                        date_from=qget("from", ""),
                        date_to=qget("to", ""),
                        sort_key=qget("sort", "start_ts"),
                        sort_dir=-1 if safe_int(qget("dir", "-1"), -1) < 0 else 1,
                    )
                    self._send(
                        200,
                        csv_bytes,
                        "text/csv; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                    return
                if path == "/api/data":
                    self._send_json(200, app.data())
                    return
                if path == "/api/pa/status":
                    self._send_json(200, app.pa_status())
                    return
                if path == "/api/archive/info":
                    self._send_json(200, archive_store.get_archive_info())
                    return
                if path == "/api/archive/download":
                    if not archive_store.ARCHIVE_CSV_PATH.exists():
                        self._send_json(404, {"error": "Локальный архив пока пуст."})
                        return
                    raw = archive_store.safe_read_bytes(archive_store.ARCHIVE_CSV_PATH)
                    self._send(
                        200,
                        raw,
                        "text/csv; charset=utf-8",
                        {"Content-Disposition": 'attachment; filename="gp_archive.csv"'},
                    )
                    return
                if path == "/api/pa/download":
                    with app._pa_lock:
                        raw = app.pa_last_csv_bytes
                        fname = app.pa_last_csv_name
                    if not raw:
                        self._send_json(404, {"error": "Нет выгруженного CSV."})
                        return
                    self._send(
                        200,
                        raw,
                        "text/csv; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                    return
                self._send(404, b"not found", "text/plain; charset=utf-8")
            except FileNotFoundError as exc:
                self._send_json(404, {"error": f"Файл не найден: {exc}"})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_security(is_post=True):
                return
            path = urlparse(self.path).path
            length = safe_int(self.headers.get("Content-Length"), 0)
            if length < 0 or length > MAX_UPLOAD_BYTES:
                self._send_json(413, {"error": f"Файл слишком большой (лимит {MAX_UPLOAD_BYTES // (1024 * 1024)} МБ)."})
                return
            raw = self.rfile.read(length)
            try:
                if path == "/api/directory":
                    payload = json.loads(raw.decode("utf-8"))
                    users = payload.get("users") or []
                    if not isinstance(users, list):
                        raise ValueError("users must be a list")
                    app.update_directory(users)
                    self._send_json(200, {"ok": True})
                    return

                if path == "/api/upload":
                    filename = unquote(self.headers.get("X-Filename") or "log.csv")
                    data = app.load_uploaded_csv(filename, raw)
                    self._send_json(200, data)
                    return

                if path == "/api/pa/devices":
                    payload = json.loads(raw.decode("utf-8"))
                    result = app.pa_connect_and_list(
                        host=payload.get("host") or pa_client.DEFAULT_PA_HOST,
                        username=(payload.get("username") or "").strip(),
                        password=payload.get("password") or "",
                        use_cached_key=bool(payload.get("use_cached_key")),
                    )
                    self._send_json(200, result)
                    return

                if path == "/api/archive/open":
                    self._send_json(200, app.open_archive())
                    return

                if path == "/api/archive/merge-csv":
                    filename = unquote(self.headers.get("X-Filename") or "import.csv")
                    data = app.merge_uploaded_csv_to_archive(filename, raw)
                    self._send_json(200, data)
                    return

                if path == "/api/pa/save-key":
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                    result = app.pa_save_key(
                        host=payload.get("host") or "",
                        query=payload.get("query") or pa_client.DEFAULT_GP_QUERY,
                    )
                    self._send_json(200, result)
                    return

                if path == "/api/pa/clear-key":
                    self._send_json(200, app.pa_clear_key())
                    return

                if path == "/api/pa/export":
                    payload = json.loads(raw.decode("utf-8"))
                    result = app.pa_start_export(
                        host=payload.get("host") or pa_client.DEFAULT_PA_HOST,
                        targets=payload.get("targets") or [],
                        query=payload.get("query") or pa_client.DEFAULT_GP_QUERY,
                        days_back=safe_int(payload.get("days_back"), 0),
                        save_csv=bool(payload.get("save_csv", False)),
                        fetch_mode=payload.get("fetch_mode") or "auto",
                        append_to_archive=bool(payload.get("append_to_archive", True)),
                    )
                    self._send_json(200, result)
                    return

                if path == "/api/pa/cancel":
                    self._send_json(200, app.pa_cancel())
                    return

                self._send(404, b"not found", "text/plain; charset=utf-8")
            except Exception as exc:  # noqa: BLE001
                self._send_json(400, {"error": str(exc)})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="GlobalProtect VPN tracker")
    parser.add_argument(
        "--log",
        type=Path,
        default=None,
        help="CSV-экспорт GlobalProtect (если не указан — открывается архив или последний CSV)",
    )
    parser.add_argument(
        "--sync",
        action="store_true",
        help="Тихая фоновая догрузка логов с Panorama в archive/gp_archive.csv без запуска браузера",
    )
    parser.add_argument(
        "--min-interval-hours",
        type=float,
        default=0.0,
        help="Пропустить --sync, если с последней успешной синхронизации прошло меньше N часов",
    )
    parser.add_argument(
        "--retention-days",
        type=int,
        default=None,
        help="Глубина хранения архива в днях (по умолчанию 365 — скользящий год)",
    )
    parser.add_argument(
        "--import-csv",
        type=Path,
        default=None,
        help="Подмешать указанный CSV-файл в archive/gp_archive.csv и выйти",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Очистить archive/gp_archive.csv от событий старше 365 дней и убрать дубли",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Показать состояние локального архива и последней синхронизации в консоли",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Выводить результат --sync в консоль",
    )
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    if args.status:
        info = archive_store.get_archive_info()
        print(f"Архив    : {info['path']} ({'есть' if info['exists'] else 'пока нет'})", flush=True)
        print(f"Записей  : {info['rows']} ({info['size_kb']} КБ)", flush=True)
        print(f"Период   : {info['period_min'] or '—'} .. {info['period_max'] or '—'}", flush=True)
        print(f"Окно     : {info['retention_days']} дн. (скользящее автоочищение)", flush=True)
        print(f"API-ключ : {'сохранён (' + info['saved_key_enc'] + ')' if info['has_saved_key'] else 'не сохранён'}", flush=True)
        last = info.get("last_sync") or {}
        if last.get("finished_at"):
            st_lbl = "OK" if last.get("ok") else f"ОШИБКА: {last.get('error')}"
            print(f"Синхр.   : {last['finished_at']} [{st_lbl}]", flush=True)
        return

    if args.prune:
        res = archive_store.prune_archive(retention_days=args.retention_days)
        if not res.get("exists"):
            print("Локальный архив пока пуст.", flush=True)
            return
        print(
            f"OK: было {res['before_rows']}, очищено старше {res['retention_days']} дн.: {res['pruned_old']}, "
            f"осталось {res['total_rows']} ({res['size_kb']} КБ, {res['period_min']} .. {res['period_max']})",
            flush=True,
        )
        return

    if args.import_csv is not None:
        src = args.import_csv.expanduser().resolve()
        if not src.exists():
            raise SystemExit(f"Нет файла: {src}")
        res = archive_store.merge_csv_bytes_into_archive(
            archive_store.safe_read_bytes(src),
            source_label=f"CLI: {src.name}",
            retention_days=args.retention_days,
        )
        print(
            f"OK: +{res['added_rows']} новых, дублей: {res['dups_skipped']}, "
            f"очищено старше {res['retention_days']} дн.: {res['pruned_old']}, "
            f"всего в архиве: {res['total_rows']} ({res['period_min']} .. {res['period_max']})",
            flush=True,
        )
        return

    if args.sync:
        res = archive_store.run_silent_sync(
            min_interval_hours=args.min_interval_hours,
            retention_days=args.retention_days,
        )
        if res.get("skipped"):
            if args.verbose:
                print(f"[=] Пропущено: {res.get('reason')}", flush=True)
            return
        if not res.get("ok"):
            if args.verbose:
                print(f"[!] Ошибка синхронизации: {res.get('error')}", flush=True)
            raise SystemExit(1)
        if args.verbose:
            pruned_note = f", очищено старых: {res['pruned_old']}" if res.get("pruned_old") else ""
            rw_note = "" if res.get("rewritten", True) else " (файл не перезаписывался)"
            print(
                f"[+] Готово: получено {res['fetched_rows']}, +{res['added_rows']} новых, "
                f"дублей: {res['dups_skipped']}{pruned_note}{rw_note}",
                flush=True,
            )
            print(
                f"    Всего в архиве: {res['total_rows']} ({res['period_min']} .. {res['period_max']})",
                flush=True,
            )
        return

    if args.log is not None:
        log_path = args.log.expanduser().resolve()
        if not log_path.exists():
            raise SystemExit(f"Нет файла лога: {log_path}")
    else:
        log_path = find_default_log()

    app = App(log_path)
    url = f"http://127.0.0.1:{args.port}"
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app))
    except OSError as exc:
        # Проверяем, не запущен ли уже наш же трекер на этом порту
        import urllib.request as _ureq

        try:
            with _ureq.urlopen(f"{url}/api/pa/status", timeout=2) as _resp:
                if _resp.status == 200 and b"default_query" in _resp.read():
                    print(f"Трекер уже запущен на {url} — открываю вкладку браузера...", flush=True)
                    if not args.no_browser:
                        webbrowser.open(url)
                    return
        except Exception:
            pass
        raise SystemExit(
            f"Порт {args.port} уже занят другой программой ({exc}). "
            f"Закройте её или запустите с другим портом: python app.py --port {args.port + 1}"
        ) from exc
    print(f"Log:  {log_path or 'не выбран (можно загрузить в браузере или с PA)'}", flush=True)
    print(f"Open: {url}", flush=True)
    print("Stop: Ctrl+C", flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
