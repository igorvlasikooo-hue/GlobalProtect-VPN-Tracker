"""Клиент Panorama / PAN-OS XML API для выгрузки логов GlobalProtect.

Работает на стандартной библиотеке Python (без requests/urllib3).
Поддерживает:
- генерацию API-ключа на Panorama или отдельном файрволе (type=keygen, POST);
- получение списка подключённых файрволов (show devices connected) с авто-fallback на standalone FW;
- проксирование запросов логов через Panorama (GET с target=<serial> в URL query string);
- автоматическую проверку, действительно ли Panorama проксировала запрос на файрвол
  (а не вернула свой общий 3-дневный буфер), с переключением на прямое подключение по IP файрвола;
- курсорную пагинацию назад по receive_time при объёме свыше 5000 событий;
- дедупликацию записей при объединении Panorama (+03:00) и локальных файрволов в других часовых поясах (например, +06:00).
"""

from __future__ import annotations

import csv
import io
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Callable

DEFAULT_PA_HOST = "panorama.example.local"

# Отсекает ~86% служебного шума (clientlessvpn-logout) прямо на стороне Panorama / PA.
DEFAULT_GP_QUERY = (
    "((eventid eq 'gateway-connected') or (eventid eq 'gateway-logout')) "
    "and (status eq 'success')"
)

# Заголовки совпадают с нативным CSV-экспортом Palo Alto / Panorama.
CSV_COLUMNS = [
    "Receive Time",
    "Serial #",
    "Generate Time",
    "Event ID",
    "Stage",
    "Source User",
    "Source Region",
    "Machine Name",
    "Public IP",
    "Host ID",
    "Client OS",
    "Client OS Version",
    "Description",
    "Status",
    "Login Duration",
    "Portal",
    "Sequence Number",
    "High Res Timestamp",
    "Device Name",
]

MAX_NLOGS = 5000
POLL_INTERVAL_SEC = 1.5
JOB_TIMEOUT_SEC = 300
MAX_GET_QUERY_LEN = 2000

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)


class PaloAltoError(RuntimeError):
    pass


class TargetNotProxiedError(PaloAltoError):
    """Поднимается, когда Panorama проигнорировала target=<serial> и вернула логи чужих устройств."""

    def __init__(self, message: str, foreign_devices: list[str] | None = None) -> None:
        super().__init__(message)
        self.foreign_devices = foreign_devices or []


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def normalize_host(host: str) -> str:
    host = (host or "").strip()
    if not host:
        raise PaloAltoError("Не указан IP/адрес Panorama или файрвола.")
    host = re.sub(r"^https?://", "", host, flags=re.IGNORECASE).strip("/")
    return host


_normalize_host = normalize_host


def _norm_serial(serial: str) -> str:
    return (serial or "").strip().lstrip("0").lower()


def _extract_error(root: ET.Element) -> str:
    lines: list[str] = []
    for tag in (".//msg/line", ".//msg", ".//details/line"):
        for node in root.findall(tag):
            text = (node.text or "").strip()
            if text and text not in lines:
                lines.append(text)
    return "; ".join(lines)


def _api_request(
    host: str,
    params: dict[str, str],
    timeout: int = 30,
    force_post: bool = False,
) -> ET.Element:
    """Отправляет запрос в PAN-OS XML API.

    Для keygen используется POST (пароль не попадает в URL).
    Для type=log / type=op используется GET (как в официальной документации PAN-OS),
    чтобы параметр target=<serial> гарантированно находился в URL query string прокси Panorama.
    Если query длиннее MAX_GET_QUERY_LEN, используется POST с ?target=<serial> в URL.
    """
    clean_host = normalize_host(host)
    encoded = urllib.parse.urlencode(params)

    if not force_post and len(encoded) <= MAX_GET_QUERY_LEN:
        url = f"https://{clean_host}/api/?{encoded}"
        req = urllib.request.Request(url, method="GET")
    else:
        url = f"https://{clean_host}/api/"
        body_params = dict(params)
        target_val = body_params.get("target")
        if target_val:
            # Оставляем target и в URL query string, чтобы маршрутизатор Panorama его увидел
            url = f"{url}?{urllib.parse.urlencode({'target': target_val})}"
        req = urllib.request.Request(
            url,
            data=urllib.parse.urlencode(body_params).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )

    try:
        with urllib.request.urlopen(req, context=_ssl_context(), timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise PaloAltoError(f"HTTP {exc.code} от {clean_host}: {body[:300]}") from exc
    except Exception as exc:  # noqa: BLE001
        raise PaloAltoError(f"Ошибка соединения с {clean_host}: {exc}") from exc

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise PaloAltoError(f"Некорректный XML от {clean_host}: {raw[:300]}") from exc

    if root.get("status") != "success":
        msg = _extract_error(root) or raw[:300]
        raise PaloAltoError(f"Ответ PA: {msg}")
    return root


# Обратная совместимость для внутренних вызовов/тестов
_api_post = _api_request


def _first_text(entry: ET.Element, *tags: str) -> str:
    for tag in tags:
        node = entry.find(tag)
        if node is not None and node.text:
            text = node.text.strip()
            if text:
                return text
    return ""


def parse_utc_ms(iso_str: str) -> str:
    """Нормализует High Res Timestamp в UTC-миллисекунды для кросс-часовой дедупликации."""
    value = (iso_str or "").strip()
    if not value:
        return ""
    try:
        iso = value[:-1] + "+00:00" if value[-1] in ("Z", "z") else value
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is not None:
            return str(int(round(dt.astimezone(timezone.utc).timestamp() * 1000)))
    except ValueError:
        pass

    m = _ISO_RE.match(value)
    if not m:
        return value
    year, month, day, hour, minute, second, frac, tz_part = m.groups()
    micro = int((frac or "0").ljust(6, "0")[:6])
    tz = None
    if tz_part and tz_part.upper() == "Z":
        tz = timezone.utc
    elif tz_part:
        sign = 1 if tz_part[0] == "+" else -1
        digits = tz_part[1:].replace(":", "")
        tz = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))
    dt = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), micro, tzinfo=tz)
    if dt.tzinfo is not None:
        return str(int(round(dt.astimezone(timezone.utc).timestamp() * 1000)))
    return value


_parse_utc_ms = parse_utc_ms


def keygen(host: str, username: str, password: str, timeout: int = 20) -> str:
    """Получает API-ключ Panorama / PA по логину и паролю."""
    if not username or not password:
        raise PaloAltoError("Введите логин и пароль администратора.")
    root = _api_request(
        host,
        {"type": "keygen", "user": username, "password": password},
        timeout=timeout,
        force_post=True,
    )
    key = (root.findtext(".//key") or "").strip()
    if not key:
        raise PaloAltoError("Устройство не вернуло API-ключ.")
    return key


def list_connected_devices(host: str, api_key: str) -> tuple[list[dict], bool, str]:
    """Возвращает (devices, is_panorama, local_name).

    Если подключились к Panorama — возвращает все подключённые файрволы.
    Если подключились напрямую к отдельному файрволу — аккуратно определяет его имя.
    """
    try:
        root = _api_request(
            host,
            {
                "type": "op",
                "cmd": "<show><devices><connected></connected></devices></show>",
                "key": api_key,
            },
            timeout=30,
        )
    except PaloAltoError:
        local_name = normalize_host(host)
        try:
            info_root = _api_request(
                host,
                {
                    "type": "op",
                    "cmd": "<show><system><info></info></system></show>",
                    "key": api_key,
                },
                timeout=20,
            )
            local_name = (info_root.findtext(".//hostname") or local_name).strip()
        except PaloAltoError:
            pass
        return [], False, local_name

    devices: list[dict] = []
    for entry in root.findall(".//devices/entry"):
        serial = (entry.findtext("serial") or entry.get("name") or "").strip()
        if not serial:
            continue
        hostname = (entry.findtext("hostname") or serial).strip()
        ip_addr = (entry.findtext("ip-address") or "").strip()
        ha_state = (entry.findtext("ha/state") or "").strip().lower()
        model = (entry.findtext("model") or "").strip()
        sw_version = (entry.findtext("sw-version") or "").strip()
        devices.append(
            {
                "serial": serial,
                "hostname": hostname,
                "ip": ip_addr,
                "ha_state": ha_state,
                "model": model,
                "sw_version": sw_version,
            }
        )
    devices.sort(key=lambda item: item["hostname"].lower())
    return devices, True, "Panorama"


def _entry_to_csv_row(entry: ET.Element, fallback_device: str) -> dict[str, str]:
    device_name = _first_text(entry, "device_name") or fallback_device
    return {
        "Receive Time": _first_text(entry, "receive_time"),
        "Serial #": _first_text(entry, "serial"),
        "Generate Time": _first_text(entry, "time_generated", "generate_time"),
        "Event ID": _first_text(entry, "eventid"),
        "Stage": _first_text(entry, "stage"),
        "Source User": _first_text(entry, "srcuser", "user"),
        "Source Region": _first_text(entry, "srcregion", "src_region"),
        "Machine Name": _first_text(entry, "machinename", "machine_name"),
        "Public IP": _first_text(entry, "public_ip", "src"),
        "Host ID": _first_text(entry, "hostid", "host_id"),
        "Client OS": _first_text(entry, "client_os", "os"),
        "Client OS Version": _first_text(entry, "client_os_ver"),
        "Description": _first_text(entry, "opaque", "description", "error"),
        "Status": _first_text(entry, "status"),
        "Login Duration": _first_text(entry, "login_duration") or "0",
        "Portal": _first_text(entry, "portal"),
        "Sequence Number": _first_text(entry, "seqno"),
        "High Res Timestamp": _first_text(entry, "high_res_timestamp"),
        "Device Name": device_name,
    }


def _find_foreign_devices(
    rows: list[dict[str, str]],
    target_name: str,
    target_serial: str,
) -> list[str]:
    """Проверяет, есть ли в ответе записи от других файрволов (признак того, что Panorama проигнорировала target)."""
    expected_name = (target_name or "").strip().lower()
    expected_ser = _norm_serial(target_serial)
    foreign: set[str] = set()

    for row in rows:
        dev = (row.get("Device Name") or "").strip()
        ser = _norm_serial(row.get("Serial #") or "")
        name_matches = bool(expected_name and dev.lower() == expected_name)
        ser_matches = bool(expected_ser and ser and ser == expected_ser)
        if not name_matches and not ser_matches and (dev or ser):
            foreign.add(dev or ser)

    return sorted(foreign)


def row_dedup_keys(row: dict[str, str]) -> list[tuple[str, ...]]:
    """Возвращает ключи дедупликации события (по Sequence Number и по UTC-семантике).

    Двойной ключ гарантирует отсутствие дублей как внутри пагинации одного устройства,
    так и при слиянии Panorama (+03:00) с локальным диском файрвола в другом часовом поясе (например, +06:00),
    где seqno и строковый часовой пояс могут отличаться.
    """
    keys: list[tuple[str, ...]] = []
    dev = (row.get("Device Name") or "").strip().lower()
    seq = (row.get("Sequence Number") or "").strip()
    if dev and seq:
        keys.append(("seq", dev, seq))

    utc_ms = parse_utc_ms(row.get("High Res Timestamp") or "")
    ts_part = utc_ms or (row.get("Generate Time") or row.get("Receive Time") or "").strip()
    dur_raw = (row.get("Login Duration") or "0").strip()
    try:
        dur_norm = str(int(round(float(dur_raw))))
    except ValueError:
        dur_norm = dur_raw

    keys.append(
        (
            "sem",
            dev,
            ts_part,
            (row.get("Source User") or "").strip().lower(),
            (row.get("Event ID") or "").strip().lower(),
            (row.get("Host ID") or row.get("Machine Name") or "").strip().lower(),
            dur_norm,
        )
    )
    return keys


def _extract_entries(root: ET.Element) -> list[ET.Element]:
    entries = root.findall(".//log/logs/entry")
    if entries:
        return entries
    return root.findall(".//entry")


def _run_single_log_job(
    host: str,
    api_key: str,
    query: str,
    target_serial: str | None,
    cancel_event: threading.Event | None = None,
) -> tuple[list[ET.Element], int]:
    """Запускает одну задачу type=log, ждёт FIN, забирает записи и закрывает job."""
    enqueue_params = {
        "type": "log",
        "log-type": "globalprotect",
        "dir": "backward",
        "nlogs": str(MAX_NLOGS),
        "query": query,
        "key": api_key,
    }
    if target_serial:
        enqueue_params["target"] = target_serial

    init_root = _api_request(host, enqueue_params, timeout=40)
    job_id = (init_root.findtext(".//job") or "").strip()
    if not job_id:
        raise PaloAltoError("PA не вернула job-id для задачи поиска логов.")

    poll_params = {
        "type": "log",
        "action": "get",
        "job-id": job_id,
        "key": api_key,
    }
    if target_serial:
        poll_params["target"] = target_serial

    started = time.monotonic()
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise PaloAltoError("Выгрузка отменена пользователем.")
            if time.monotonic() - started > JOB_TIMEOUT_SEC:
                raise PaloAltoError(f"Таймаут ожидания задачи {job_id} ({JOB_TIMEOUT_SEC}с).")

            time.sleep(POLL_INTERVAL_SEC)
            status_root = _api_request(host, poll_params, timeout=60)
            status = (
                status_root.findtext(".//job/status")
                or status_root.findtext(".//status")
                or ""
            ).strip().upper()

            if status == "FIN":
                all_entries = _extract_entries(status_root)
                cached_raw = status_root.findtext(".//cached-logs") or str(len(all_entries))
                try:
                    cached_logs = int(cached_raw)
                except ValueError:
                    cached_logs = len(all_entries)
                return all_entries, cached_logs

            if status in ("FAIL", "ERR", "ERROR"):
                err = _extract_error(status_root) or f"Задача {job_id} завершилась со статусом {status}"
                raise PaloAltoError(err)
    finally:
        finish_params = {
            "type": "log",
            "action": "finish",
            "job-id": job_id,
            "key": api_key,
        }
        if target_serial:
            finish_params["target"] = target_serial
        try:
            _api_request(host, finish_params, timeout=10)
        except Exception:
            pass


def _step_back_one_second(pa_time_str: str) -> str | None:
    try:
        dt = datetime.strptime(pa_time_str, "%Y/%m/%d %H:%M:%S")
        return (dt - timedelta(seconds=1)).strftime("%Y/%m/%d %H:%M:%S")
    except ValueError:
        return None


def summarize_rows_period(rows: list[dict[str, str]]) -> str:
    """Короткая сводка по периоду и часовому поясу для лога выгрузки."""
    if not rows:
        return "0 строк"
    rts = [r["Receive Time"] for r in rows if r.get("Receive Time")]
    tzs = sorted({r["High Res Timestamp"][-6:] for r in rows if len(r.get("High Res Timestamp") or "") >= 6 and r["High Res Timestamp"][-6] in ("+", "-")})
    period = f"{min(rts)[:10]} .. {max(rts)[:10]}" if rts else "—"
    tz_part = f" ({', '.join(tzs)})" if tzs else ""
    return f"{len(rows)} строк, период {period}{tz_part}"


def fetch_device_gp_logs(
    host: str,
    api_key: str,
    base_query: str,
    target_serial: str | None = None,
    target_name: str = "Panorama",
    days_back: int = 0,
    log_cb: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    verify_target_proxy: bool = True,
) -> list[dict[str, str]]:
    """Выгружает GlobalProtect-логи с Panorama или конкретного файрвола с автопагинацией."""
    clean_query = (base_query or DEFAULT_GP_QUERY).strip()
    lower_bound_clause = ""
    if days_back and days_back > 0:
        # Запас +1 день на разницу часовых поясов между серверами (+03:00 / +06:00)
        since_str = (datetime.now() - timedelta(days=days_back + 1)).strftime("%Y/%m/%d %H:%M:%S")
        lower_bound_clause = f" and (receive_time geq '{since_str}')"

    cursor_upper: str | None = None
    collected: list[dict[str, str]] = []
    seen_local: set[tuple[str, ...]] = set()
    page = 0
    max_pages = 30  # до 150 000 GP-событий с одного устройства

    while page < max_pages:
        if cancel_event is not None and cancel_event.is_set():
            raise PaloAltoError("Выгрузка отменена пользователем.")
        page += 1
        chunk_query = f"({clean_query}){lower_bound_clause}"
        if cursor_upper:
            chunk_query += f" and (receive_time leq '{cursor_upper}')"

        entries, cached_logs = _run_single_log_job(
            host=host,
            api_key=api_key,
            query=chunk_query,
            target_serial=target_serial,
            cancel_event=cancel_event,
        )

        fallback_dev = target_name if (target_serial or target_name != "Panorama") else ""
        batch_rows = [_entry_to_csv_row(entry, fallback_device=fallback_dev) for entry in entries]

        # На первой странице проверяем, что Panorama реально проксировала target на указанный FW
        if page == 1 and target_serial and verify_target_proxy and batch_rows:
            foreign = _find_foreign_devices(batch_rows, target_name=target_name, target_serial=target_serial)
            if foreign:
                sample = ", ".join(foreign[:3])
                raise TargetNotProxiedError(
                    f"Panorama проигнорировала target={target_serial} для {target_name} "
                    f"(вернула записи чужих устройств: {sample}).",
                    foreign_devices=foreign,
                )

        added = 0
        receive_times: list[str] = []

        for row in batch_rows:
            if row["Receive Time"]:
                receive_times.append(row["Receive Time"])
            dkeys = row_dedup_keys(row)
            if any(k in seen_local for k in dkeys):
                continue
            for k in dkeys:
                seen_local.add(k)
            collected.append(row)
            added += 1

        if log_cb:
            page_note = f" (порция {page})" if page > 1 else ""
            log_cb(f"{target_name}{page_note}: получено {len(batch_rows)}, новых {added}")

        if not batch_rows or (len(batch_rows) < MAX_NLOGS and cached_logs < MAX_NLOGS):
            break

        if not receive_times:
            break

        oldest_rt = min(receive_times)
        if added == 0:
            if log_cb:
                log_cb(f"{target_name}: новых записей нет (курсор {oldest_rt}), остановка.")
            break

        if cursor_upper is not None and oldest_rt >= cursor_upper:
            stepped = _step_back_one_second(oldest_rt)
            if not stepped:
                if log_cb:
                    log_cb(f"{target_name}: достигнут предел курсора на {oldest_rt}, остановка.")
                break
            cursor_upper = stepped
        else:
            cursor_upper = oldest_rt

    return collected


def rows_to_csv_bytes(rows: list[dict[str, str]]) -> bytes:
    """Сериализует строки в UTF-8 BOM CSV с колонками нативного экспорта Palo Alto."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8-sig")
