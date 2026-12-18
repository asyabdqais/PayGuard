"""
Pilar 1 A5 — Authentication (Bcrypt Hashing & Proteksi Brute-Force Lockout 30 Detik).

Fitur utama:
1. Hashing & verifikasi password menggunakan `bcrypt` (salt acak otomatis, menggantikan MD5).
2. Proteksi brute-force berbasis database (`failed_attempts` & `locked_until` pada tabel `users`):
   - 3x salah password berturut-turut -> akun diblokir selama 30 detik di sisi server.
   - Validasi dilakukan ke MySQL sehingga tidak dapat diakali dengan refresh browser.
3. Setiap login berhasil, gagal, maupun lockout dicatat ke `audit_logs`.
"""

from __future__ import annotations

import math
import os
from datetime import datetime, timedelta
from typing import Any

import bcrypt
from dotenv import load_dotenv

from database import execute_query, fetch_one
from security.audit import get_wib_now, log_db_event

load_dotenv()

# Konfigurasi brute-force lockout dari .env (default PRD: 3 kali salah -> blokir 30 detik)
LOCKOUT_MAX_ATTEMPTS: int = int(os.getenv("LOCKOUT_MAX_ATTEMPTS", "3"))
LOCKOUT_DURATION_SECONDS: int = int(os.getenv("LOCKOUT_DURATION_SECONDS", "30"))

# Pemetaan URL dashboard default berdasarkan peran (role)
ROLE_DASHBOARD_MAP: dict[str, str] = {
    "admin": "/admin/dashboard",
    "finance": "/finance/dashboard",
    "direktur": "/direktur/dashboard",
}


def get_dashboard_url(role: str | None) -> str:
    """Mengembalikan path dashboard sesuai peran pengguna."""
    return ROLE_DASHBOARD_MAP.get(role or "", "/login")


def hash_password(plain_password: str) -> str:
    """Menghasilkan hash Bcrypt dengan salt acak otomatis (cost factor 12)."""
    password_bytes = plain_password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Memverifikasi password teks biasa terhadap hash Bcrypt secara constant-time."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def get_user_by_username(username: str) -> dict[str, Any] | None:
    """Mengambil data pengguna berdasarkan username menggunakan Raw SQL berparameter."""
    return fetch_one(
        """
        SELECT id, username, nama_lengkap, password_hash, role,
               is_active, failed_attempts, locked_until, created_at
        FROM users
        WHERE username = :username
        """,
        {"username": username},
    )


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    """Mengambil data pengguna berdasarkan ID menggunakan Raw SQL berparameter."""
    return fetch_one(
        """
        SELECT id, username, nama_lengkap, password_hash, role,
               is_active, failed_attempts, locked_until, created_at
        FROM users
        WHERE id = :id
        """,
        {"id": user_id},
    )


def reset_failed_attempts(user_id: int) -> None:
    """Mereset penghitung gagal login dan menghapus waktu lockout setelah login berhasil / masa blokir habis."""
    execute_query(
        """
        UPDATE users
        SET failed_attempts = 0,
            locked_until = NULL
        WHERE id = :id
        """,
        {"id": user_id},
    )


def check_account_lockout(user: dict[str, Any]) -> int:
    """
    Memeriksa apakah akun sedang dalam masa lockout berdasarkan kolom `locked_until` di database.

    Mengembalikan:
        - Sisa detik blokir (>= 1) apabila akun masih terkunci.
        - 0 apabila akun tidak terkunci (atau masa blokir sudah berakhir dan otomatis direset).
    """
    locked_until = user.get("locked_until")
    if not locked_until:
        return 0

    if isinstance(locked_until, str):
        locked_until = datetime.fromisoformat(locked_until)

    now = get_wib_now()
    if locked_until > now:
        remaining = math.ceil((locked_until - now).total_seconds())
        return max(1, int(remaining))

    # Masa blokir telah lewat -> reset counter di database agar pengguna bisa mencoba lagi
    reset_failed_attempts(int(user["id"]))
    user["failed_attempts"] = 0
    user["locked_until"] = None
    return 0


def record_failed_login(user: dict[str, Any], ip_address: str) -> dict[str, Any]:
    """
    Menambah `failed_attempts` di tabel `users`.
    Jika mencapai batas maksimal (3 kali), mengisi `locked_until` +30 detik dan mencatat event LOCKOUT.
    """
    user_id = int(user["id"])
    new_attempts = int(user.get("failed_attempts") or 0) + 1

    if new_attempts >= LOCKOUT_MAX_ATTEMPTS:
        locked_until = get_wib_now() + timedelta(seconds=LOCKOUT_DURATION_SECONDS)
        execute_query(
            """
            UPDATE users
            SET failed_attempts = :attempts,
                locked_until = :locked_until
            WHERE id = :id
            """,
            {
                "attempts": new_attempts,
                "locked_until": locked_until,
                "id": user_id,
            },
        )
        log_db_event(
            aksi="LOCKOUT",
            tabel_target="users",
            deskripsi=(
                f"Akun '{user['username']}' diblokir selama {LOCKOUT_DURATION_SECONDS} detik "
                f"setelah {new_attempts}x gagal login berturut-turut."
            ),
            user_id=user_id,
            username=user["username"],
            role=user["role"],
            ip_address=ip_address,
        )
        return {
            "locked": True,
            "remaining_seconds": LOCKOUT_DURATION_SECONDS,
            "attempts": new_attempts,
            "remaining_attempts": 0,
        }

    # Belum mencapai batas -> simpan jumlah kegagalan dan tampilkan sisa percobaan
    execute_query(
        """
        UPDATE users
        SET failed_attempts = :attempts
        WHERE id = :id
        """,
        {"attempts": new_attempts, "id": user_id},
    )
    remaining_attempts = LOCKOUT_MAX_ATTEMPTS - new_attempts
    log_db_event(
        aksi="LOGIN_FAILED",
        tabel_target="users",
        deskripsi=(
            f"Password salah untuk akun '{user['username']}' "
            f"(percobaan {new_attempts}/{LOCKOUT_MAX_ATTEMPTS})."
        ),
        user_id=user_id,
        username=user["username"],
        role=user["role"],
        ip_address=ip_address,
    )
    return {
        "locked": False,
        "remaining_seconds": 0,
        "attempts": new_attempts,
        "remaining_attempts": remaining_attempts,
    }


def authenticate_user(username: str, password: str, ip_address: str) -> dict[str, Any]:
    """
    Alur autentikasi lengkap untuk form POST /login:
    1. Cari user berdasarkan username (Raw SQL berparameter -> kebal SQL Injection).
    2. Cek apakah akun aktif (`is_active == 1`).
    3. Cek status brute-force lockout (`locked_until`).
    4. Verifikasi hash Bcrypt password.
    5. Catat hasil ke `audit_logs`.
    """
    clean_username = (username or "").strip()
    if not clean_username or not password:
        return {
            "status": "invalid",
            "message": "Username dan password wajib diisi.",
        }

    user = get_user_by_username(clean_username)
    if user is None:
        # Catat upaya login dengan username tidak dikenal untuk keperluan audit
        log_db_event(
            aksi="LOGIN_FAILED",
            tabel_target="users",
            deskripsi=f"Percobaan login gagal menggunakan username tidak terdaftar: '{clean_username}'.",
            username=clean_username,
            ip_address=ip_address,
        )
        return {
            "status": "invalid",
            "message": "Username atau password tidak valid.",
        }

    # Cek Revoking Access: akun yang dinonaktifkan Admin HRD tidak diizinkan login
    if int(user["is_active"]) != 1:
        log_db_event(
            aksi="LOGIN_FAILED",
            tabel_target="users",
            deskripsi=f"Login ditolak karena akun '{user['username']}' berstatus nonaktif (revoked).",
            user_id=int(user["id"]),
            username=user["username"],
            role=user["role"],
            ip_address=ip_address,
        )
        return {
            "status": "inactive",
            "message": "Akun Anda sedang dinonaktifkan oleh Admin HRD. Hubungi administrator.",
        }

    # Cek apakah akun sedang terkunci akibat brute-force (validasi sisi server / DB)
    remaining_lockout = check_account_lockout(user)
    if remaining_lockout > 0:
        log_db_event(
            aksi="LOCKOUT",
            tabel_target="users",
            deskripsi=(
                f"Percobaan login saat akun '{user['username']}' masih dalam masa lockout "
                f"(sisa {remaining_lockout} detik)."
            ),
            user_id=int(user["id"]),
            username=user["username"],
            role=user["role"],
            ip_address=ip_address,
        )
        return {
            "status": "locked",
            "username": user["username"],
            "remaining_seconds": remaining_lockout,
        }

    # Verifikasi password dengan Bcrypt
    if not verify_password(password, user["password_hash"]):
        fail_result = record_failed_login(user, ip_address)
        if fail_result["locked"]:
            return {
                "status": "locked",
                "username": user["username"],
                "remaining_seconds": fail_result["remaining_seconds"],
            }
        return {
            "status": "invalid",
            "message": (
                f"Password salah! Sisa percobaan: {fail_result['remaining_attempts']} kali "
                f"sebelum akun diblokir {LOCKOUT_DURATION_SECONDS} detik."
            ),
        }

    # Login berhasil -> reset counter gagal dan catat LOGIN_SUCCESS
    reset_failed_attempts(int(user["id"]))
    log_db_event(
        aksi="LOGIN_SUCCESS",
        tabel_target="users",
        deskripsi=f"Pengguna '{user['username']}' ({user['role']}) berhasil login ke sistem.",
        user_id=int(user["id"]),
        username=user["username"],
        role=user["role"],
        ip_address=ip_address,
    )
    return {
        "status": "success",
        "user": user,
    }
