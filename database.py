"""
Modul Koneksi Database & Helper Raw SQL Berparameter (Zero ORM).

Seluruh interaksi database di PayGuard WAJIB melewati fungsi helper di file ini
menggunakan `sqlalchemy.text()` dengan placeholder `:param` dan driver `pymysql`
sebagai proteksi utama Anti-SQL Injection (Pilar 5 — Auditing).
"""

from __future__ import annotations

import os
from typing import Any

from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, URL

# Muat variabel konfigurasi dari file .env
load_dotenv()


def _build_database_url() -> URL:
    """Menyusun URL koneksi MySQL (PyMySQL) secara aman dari .env."""
    return URL.create(
        drivername="mysql+pymysql",
        username=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        database=os.getenv("DB_NAME", "db_penggajian"),
        query={"charset": "utf8mb4"},
    )


# Engine SQLAlchemy hanya dipakai untuk connection pooling & eksekusi Raw SQL text()
# (TIDAK menggunakan ORM / declarative models).
engine: Engine = create_engine(
    _build_database_url(),
    pool_pre_ping=True,
    pool_recycle=3600,
    future=True,
)


def fetch_one(query: str, params: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """
    Menjalankan query SELECT berparameter dan mengembalikan satu baris sebagai dict.

    Contoh aman:
        fetch_one("SELECT * FROM users WHERE username = :username", {"username": uname})
    """
    with engine.connect() as conn:
        result = conn.execute(text(query), params or {})
        row = result.mappings().first()
        return dict(row) if row is not None else None


def fetch_all(query: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """
    Menjalankan query SELECT berparameter dan mengembalikan seluruh baris sebagai list of dict.

    Contoh aman:
        fetch_all("SELECT * FROM karyawan WHERE status = :status", {"status": "aktif"})
    """
    with engine.connect() as conn:
        result = conn.execute(text(query), params or {})
        return [dict(row) for row in result.mappings().all()]


def execute_query(query: str, params: dict[str, Any] | None = None) -> int:
    """
    Menjalankan query INSERT, UPDATE, atau DELETE berparameter di dalam transaksi atomik.

    Mengembalikan `lastrowid` jika operasi INSERT menghasilkan ID baru,
    atau `rowcount` (jumlah baris terdampak) untuk UPDATE/DELETE.
    """
    with engine.begin() as conn:
        result = conn.execute(text(query), params or {})
        if result.lastrowid:
            return int(result.lastrowid)
        return int(result.rowcount or 0)
