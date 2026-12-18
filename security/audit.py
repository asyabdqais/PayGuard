"""
Pilar 4 A5 — Accountability (Dual Logging: Database audit_logs & File logs/activity.log).

Setiap kejadian penting bisnis dan keamanan dicatat ke dua tempat:
1. Tabel MySQL `audit_logs` via `log_db_event()` agar mudah dipantau Admin & Direktur di UI.
2. File teks mentah `logs/activity.log` via `log_file_activity()` untuk rekam jejak HTTP menyeluruh.
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Request

from database import execute_query, fetch_all

# Zona waktu baku aplikasi: WIB (UTC+7)
WIB_TZ = timezone(timedelta(hours=7))

# Lokasi file log mentah (logs/activity.log relatif terhadap root proyek)
BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"
ACTIVITY_LOG_PATH = LOG_DIR / "activity.log"


def get_wib_now() -> datetime:
    """Mengembalikan waktu saat ini dalam WIB (UTC+7) sebagai naive datetime agar konsisten dengan MySQL DATETIME."""
    return datetime.now(WIB_TZ).replace(tzinfo=None)


def get_client_ip(request: Request | None) -> str:
    """Mengambil alamat IP klien secara aman (mendukung header proxy X-Forwarded-For)."""
    if request is None:
        return "system"

    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        # Ambil IP pertama dari daftar proxy dan batasi panjang maksimal kolom DB (45 karakter)
        return forwarded_for.split(",")[0].strip()[:45]

    if request.client and request.client.host:
        return str(request.client.host)[:45]

    return "unknown"


def _sanitize_log_value(value: Any) -> str:
    """
    Menghapus karakter newline (\r, \n) dan pemisah pipe (|) sebelum menulis ke file log
    untuk mencegah serangan Log Injection (CRLF Injection).
    """
    if value is None or value == "":
        return "-"
    cleaned = str(value).replace("\r", " ").replace("\n", " ").replace("|", "/")
    return cleaned.strip() or "-"


def _get_activity_logger() -> logging.Logger:
    """Menyiapkan logger khusus file `logs/activity.log` yang thread-safe."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("payguard.activity")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    # Pastikan hanya satu FileHandler yang terpasang agar baris log tidak dobel
    target_path = os.path.abspath(ACTIVITY_LOG_PATH)
    has_handler = any(
        isinstance(h, logging.FileHandler) and os.path.abspath(h.baseFilename) == target_path
        for h in logger.handlers
    )
    if not has_handler:
        handler = logging.FileHandler(ACTIVITY_LOG_PATH, mode="a", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)

    return logger


def log_file_activity(
    user: str,
    role: str,
    ip: str,
    method: str,
    status: int,
    referer: str | None,
    url: str,
    user_agent: str | None,
) -> None:
    """
    Mencatat setiap aktivitas HTTP request ke file `logs/activity.log`.
    Kolom wajib: User, Role, Time, IP, Method, Status, Referer, URL, User-Agent.
    """
    timestamp_str = get_wib_now().strftime("%Y-%m-%d %H:%M:%S WIB")
    entry = (
        f"Time={timestamp_str} | "
        f"User={_sanitize_log_value(user)} | "
        f"Role={_sanitize_log_value(role)} | "
        f"IP={_sanitize_log_value(ip)} | "
        f"Method={_sanitize_log_value(method)} | "
        f"Status={int(status)} | "
        f"URL={_sanitize_log_value(url)} | "
        f"Referer={_sanitize_log_value(referer)} | "
        f"User-Agent={_sanitize_log_value(user_agent)}"
    )
    try:
        logger = _get_activity_logger()
        logger.info(entry)
    except Exception as exc:
        print(f"[AUDIT FILE ERROR] Gagal menulis ke logs/activity.log: {exc}", file=sys.stderr)


def log_db_event(
    aksi: str,
    deskripsi: str,
    user_id: int | None = None,
    username: str | None = None,
    role: str | None = None,
    tabel_target: str | None = None,
    ip_address: str | None = None,
    request: Request | None = None,
) -> None:
    """
    Mencatat peristiwa bisnis/keamanan ke tabel MySQL `audit_logs`
    menggunakan Raw SQL berparameter (`:param`).
    """
    resolved_ip = ip_address or get_client_ip(request)
    created_at = get_wib_now()

    try:
        execute_query(
            """
            INSERT INTO audit_logs
                (user_id, username, role, aksi, tabel_target, deskripsi, ip_address, created_at)
            VALUES
                (:user_id, :username, :role, :aksi, :tabel_target, :deskripsi, :ip_address, :created_at)
            """,
            {
                "user_id": user_id,
                "username": (username[:50] if username else None),
                "role": (role[:20] if role else None),
                "aksi": aksi[:50],
                "tabel_target": (tabel_target[:50] if tabel_target else None),
                "deskripsi": deskripsi,
                "ip_address": (resolved_ip[:45] if resolved_ip else None),
                "created_at": created_at,
            },
        )
    except Exception as exc:
        # Jangan sampai kegagalan logging memutus alur respons keamanan secara tak terduga
        print(f"[AUDIT DB ERROR] Gagal menyimpan event '{aksi}': {exc}", file=sys.stderr)


def get_recent_audit_logs(limit: int = 10, user_id: int | None = None) -> list[dict[str, Any]]:
    """
    Mengambil daftar log terbaru dari tabel `audit_logs` secara aman (parameterized query).
    Jika `user_id` diberikan, hanya menampilkan log milik pengguna tersebut.
    """
    safe_limit = max(1, min(int(limit), 100))

    if user_id is not None:
        return fetch_all(
            """
            SELECT id, user_id, username, role, aksi, tabel_target, deskripsi, ip_address, created_at
            FROM audit_logs
            WHERE user_id = :user_id
            ORDER BY created_at DESC, id DESC
            LIMIT :limit
            """,
            {"user_id": user_id, "limit": safe_limit},
        )

    return fetch_all(
        """
        SELECT id, user_id, username, role, aksi, tabel_target, deskripsi, ip_address, created_at
        FROM audit_logs
        ORDER BY created_at DESC, id DESC
        LIMIT :limit
        """,
        {"limit": safe_limit},
    )
