"""
Skrip Seeder Akun Default PayGuard (Hash Bcrypt Asli).

Membuat 3 akun standar sesuai matriks RBAC di PRD.md:
- admin    / admin123    (Role: admin)
- finance  / finance123  (Role: finance)
- direktur / direktur123 (Role: direktur)

Penggunaan di Windows PowerShell:
    python seed_users.py          -> Membuat akun yang belum ada
    python seed_users.py --reset  -> Mereset password, status aktif, dan lockout akun default
"""

from __future__ import annotations

import sys

from database import execute_query, fetch_one
from security.auth import hash_password

DEFAULT_USERS: list[dict[str, str]] = [
    {
        "username": "admin",
        "nama_lengkap": "Rina Kusuma (Admin HRD)",
        "password_plain": "admin123",
        "role": "admin",
    },
    {
        "username": "finance",
        "nama_lengkap": "Budi Santoso (Staf Finance)",
        "password_plain": "finance123",
        "role": "finance",
    },
    {
        "username": "direktur",
        "nama_lengkap": "Hendra Wijaya (Direktur)",
        "password_plain": "direktur123",
        "role": "direktur",
    },
]


def seed_default_users(reset: bool = False) -> None:
    """Menyimpan 3 akun default ke tabel `users` menggunakan hash Bcrypt asli."""
    print("=== PayGuard Seeder Akun Default (Bcrypt) ===")

    for item in DEFAULT_USERS:
        existing = fetch_one(
            "SELECT id, username, role FROM users WHERE username = :username",
            {"username": item["username"]},
        )

        # Hash password dengan Bcrypt (salt acak otomatis di setiap panggilan)
        hashed = hash_password(item["password_plain"])

        if existing is None:
            execute_query(
                """
                INSERT INTO users (username, nama_lengkap, password_hash, role, is_active, failed_attempts, locked_until)
                VALUES (:username, :nama_lengkap, :password_hash, :role, 1, 0, NULL)
                """,
                {
                    "username": item["username"],
                    "nama_lengkap": item["nama_lengkap"],
                    "password_hash": hashed,
                    "role": item["role"],
                },
            )
            print(f"[BARU]   {item['username']:<10} | role={item['role']:<8} | password={item['password_plain']}")
        elif reset:
            execute_query(
                """
                UPDATE users
                SET nama_lengkap = :nama_lengkap,
                    password_hash = :password_hash,
                    role = :role,
                    is_active = 1,
                    failed_attempts = 0,
                    locked_until = NULL
                WHERE id = :id
                """,
                {
                    "id": existing["id"],
                    "nama_lengkap": item["nama_lengkap"],
                    "password_hash": hashed,
                    "role": item["role"],
                },
            )
            print(f"[RESET]  {item['username']:<10} | role={item['role']:<8} | password={item['password_plain']}")
        else:
            print(f"[LEWATI] {item['username']:<10} sudah ada (gunakan --reset untuk memperbarui password)")

    print("Selesai! Silakan jalankan: uvicorn main:app --reload")


if __name__ == "__main__":
    reset_mode = "--reset" in sys.argv
    try:
        seed_default_users(reset=reset_mode)
    except Exception as exc:
        print(f"\n[ERROR] Gagal terhubung atau mengisi database MySQL: {exc}")
        print("Pastikan XAMPP MySQL berjalan, database.sql sudah diimport, dan file .env sudah benar.")
        sys.exit(1)
