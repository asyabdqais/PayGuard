"""
Pilar 3 A5 — Access Control (Allowing, Denying, Limiting, & Revoking Access).

Dependency utama `get_current_active_user` memeriksa 4 gerbang keamanan di setiap request:
  (a) Login        : Memastikan sesi pengguna valid.
  (b) Revoking     : Verifikasi real-time kolom `is_active == 1` langsung ke database MySQL.
                     Jika Admin HRD menonaktifkan akun, sesi langsung putus seketika.
  (c) Lock Screen  : Memeriksa status kunci layar manual maupun idle timeout otomatis.
  (d) Jam Kerja    : Pembatasan waktu operasional khusus role `finance` (baca dari `.env`).
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from dotenv import dotenv_values, load_dotenv
from fastapi import HTTPException, Request

from database import fetch_one
from security.audit import get_wib_now, log_db_event

load_dotenv()

ENV_FILE_PATH = Path(__file__).resolve().parent.parent / ".env"


# ----------------------------------------------------------------------------
# Custom Exceptions untuk ditangani oleh Exception Handler di main.py
# ----------------------------------------------------------------------------
class AuthRequiredException(HTTPException):
    """Dilempar (401) saat pengguna belum login atau akunnya baru saja dicabut (revoked)."""

    def __init__(self, reason: str = "login_required") -> None:
        self.reason = reason
        super().__init__(status_code=401, detail=reason)


class ScreenLockedException(HTTPException):
    """Dilempar (423 Locked) saat layar pengguna sedang terkunci (manual / idle timeout)."""

    def __init__(self, reason: str = "manual") -> None:
        self.reason = reason
        super().__init__(status_code=423, detail=reason)


class WorkingHoursDeniedException(HTTPException):
    """Dilempar (403) khusus role `finance` apabila mengakses sistem di luar jam kerja WIB."""

    def __init__(
        self,
        user: dict[str, Any],
        work_start: int,
        work_end: int,
        current_time_str: str,
    ) -> None:
        self.user = user
        self.work_start = work_start
        self.work_end = work_end
        self.current_time_str = current_time_str
        super().__init__(
            status_code=403,
            detail=f"Akses Finance dibatasi pada jam kerja {work_start:02d}:00–{work_end:02d}:00 WIB.",
        )


# ----------------------------------------------------------------------------
# Helper Pembaca Konfigurasi Dinamis dari .env (mempermudah demo jam kerja & idle)
# ----------------------------------------------------------------------------
def _read_int_setting(key: str, default: int) -> int:
    """Membaca angka konfigurasi dari `.env` secara aktual (fallback ke os.environ & default)."""
    raw_value: str | None = None
    if ENV_FILE_PATH.is_file():
        env_map = dotenv_values(ENV_FILE_PATH)
        raw_value = env_map.get(key)
    if raw_value is None or raw_value == "":
        raw_value = os.getenv(key)
    try:
        return int(raw_value) if raw_value is not None else default
    except ValueError:
        return default


def get_finance_work_hours() -> tuple[int, int]:
    """Mengambil rentang jam kerja Finance (jam mulai, jam selesai) dalam WIB dari `.env`."""
    start_hour = _read_int_setting("FINANCE_WORK_START_HOUR", 8)
    end_hour = _read_int_setting("FINANCE_WORK_END_HOUR", 24)
    return start_hour, end_hour


def get_idle_timeout_seconds() -> int:
    """Mengambil batas idle timeout (detik) dari `.env` (default 1800 detik / 30 menit)."""
    return max(10, _read_int_setting("IDLE_TIMEOUT_SECONDS", 1800))


def _fetch_active_user_or_revoke(request: Request) -> dict[str, Any]:
    """
    Helper internal untuk gerbang (a) Login & (b) Revoking Access real-time ke database.
    Dipakai bersama oleh `get_current_active_user` dan `get_session_user_for_lock`.
    """
    user_id = request.session.get("user_id")
    if not user_id:
        raise AuthRequiredException(reason="login_required")

    # (b) REVOKING ACCESS: Cek langsung ke tabel `users` pada SETIAP request
    db_user = fetch_one(
        """
        SELECT id, username, nama_lengkap, role, is_active
        FROM users
        WHERE id = :id
        """,
        {"id": int(user_id)},
    )

    if db_user is None or int(db_user["is_active"]) != 1:
        # Catat pemutusan sesi paksa lalu bersihkan session cookie seketika
        log_db_event(
            aksi="REVOKE_ACCESS",
            tabel_target="users",
            deskripsi=(
                f"Sesi pengguna '{request.session.get('username', 'unknown')}' diputus otomatis "
                f"(force logout) karena akun berstatus nonaktif di database."
            ),
            user_id=(int(db_user["id"]) if db_user else None),
            username=request.session.get("username"),
            role=request.session.get("role"),
            request=request,
        )
        request.session.clear()
        raise AuthRequiredException(reason="revoked")

    # Sinkronkan data sesi jika Admin mengubah nama lengkap atau role pengguna
    request.session["username"] = db_user["username"]
    request.session["nama_lengkap"] = db_user["nama_lengkap"]
    request.session["role"] = db_user["role"]

    return db_user


def get_session_user_for_lock(request: Request) -> dict[str, Any]:
    """
    Dependency khusus untuk halaman `/lock` (GET/POST):
    Tetap memeriksa (a) login dan (b) Revoking Access real-time, tanpa melempar 423.
    """
    return _fetch_active_user_or_revoke(request)


def get_current_active_user(request: Request) -> dict[str, Any]:
    """
    Dependency utama Access Control (Pilar 3 A5) untuk seluruh halaman terproteksi:
      (a) Cek sesi login
      (b) Cek Revoking Access (`is_active == 1` real-time ke MySQL)
      (c) Cek Lock Screen manual & Idle Timeout otomatis
      (d) Cek pembatasan jam kerja khusus role `finance`
    """
    # (a) & (b) Validasi sesi login + status is_active real-time di database
    db_user = _fetch_active_user_or_revoke(request)

    # (c) LIMITING ACCESS — Lock Screen manual
    if request.session.get("is_locked"):
        raise ScreenLockedException(reason=str(request.session.get("lock_reason", "manual")))

    # (c) LIMITING ACCESS — Auto Lock Screen berdasarkan Idle Timeout
    now_ts = int(time.time())
    idle_limit = get_idle_timeout_seconds()
    last_activity = request.session.get("last_activity")

    if last_activity is not None and (now_ts - int(last_activity)) > idle_limit:
        request.session["is_locked"] = True
        request.session["lock_reason"] = "idle"
        log_db_event(
            aksi="LOCK_SCREEN",
            tabel_target="users",
            deskripsi=(
                f"Layar pengguna '{db_user['username']}' terkunci otomatis karena idle "
                f"melebihi batas {idle_limit} detik."
            ),
            user_id=int(db_user["id"]),
            username=db_user["username"],
            role=db_user["role"],
            request=request,
        )
        raise ScreenLockedException(reason="idle")

    # Perbarui timestamp aktivitas terakhir (sliding idle window)
    request.session["last_activity"] = now_ts

    # (d) LIMITING ACCESS — Pembatasan Jam Kerja khusus role `finance`
    if db_user["role"] == "finance":
        start_hour, end_hour = get_finance_work_hours()
        now_wib = get_wib_now()
        is_allowed_hour = start_hour <= now_wib.hour < end_hour

        if not is_allowed_hour:
            current_time_str = now_wib.strftime("%H:%M:%S WIB")
            log_db_event(
                aksi="WORKING_HOURS_DENIED",
                tabel_target="route_access",
                deskripsi=(
                    f"Akses Staf Finance '{db_user['username']}' ke {request.url.path} ditolak "
                    f"karena di luar jam kerja ({start_hour:02d}:00–{end_hour:02d}:00 WIB; "
                    f"waktu server: {current_time_str})."
                ),
                user_id=int(db_user["id"]),
                username=db_user["username"],
                role=db_user["role"],
                request=request,
            )
            raise WorkingHoursDeniedException(
                user=db_user,
                work_start=start_hour,
                work_end=end_hour,
                current_time_str=current_time_str,
            )

    return db_user


# ----------------------------------------------------------------------------
# Helper Validasi Denying Access (Siap dipakai Anggota 3 pada Tahap 2 Penggajian)
# ----------------------------------------------------------------------------
def validate_non_negative_amount(value: float, field_name: str) -> float:
    """Menolak nominal tunjangan/potongan/gaji negatif (< 0) sesuai Pilar 3 Denying Access."""
    if value < 0:
        raise ValueError(f"Nominal {field_name} tidak boleh bernilai negatif.")
    return value


def ensure_payroll_is_draft(status: str) -> None:
    """Menolak perubahan atau penghapusan slip gaji yang sudah berstatus 'final'."""
    if status == "final":
        raise PermissionError("Slip gaji berstatus FINAL sudah disahkan Direktur dan tidak dapat diubah/dihapus.")
