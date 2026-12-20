"""
Router Modul Admin HRD (`routes/admin_routes.py`).

Seluruh endpoint di file ini diproteksi oleh `require_roles(["admin"])`,
menggunakan Raw SQL berparameter (`database.py`), dan mencatat setiap
aksi CRUD/Revoke ke tabel `audit_logs` melalui `log_db_event()`.

Fitur Modul Admin HRD:
1. Dashboard Admin (`/admin/dashboard`)
2. Kelola Akun & Revoking Access (`/admin/users`)
3. CRUD Master Karyawan + Pencarian Aman (`/admin/karyawan?q=...`)
4. Activity Log Viewer (`/admin/logs?aksi=...`)
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import Any

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.exc import IntegrityError

from database import execute_query, fetch_all, fetch_one
from security.audit import get_recent_audit_logs, get_wib_now, log_db_event
from security.auth import hash_password
from security.rbac import require_roles

router = APIRouter(prefix="/admin", tags=["Admin HRD"])

ALLOWED_ROLES = ("admin", "finance", "direktur")
ALLOWED_KARYAWAN_STATUS = ("aktif", "nonaktif")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")
MAX_GAJI_POKOK = Decimal("999999999999.99")


def _set_flash(request: Request, flash_type: str, message: str) -> None:
    """Menyimpan pesan notifikasi sementara di sesi (aman dari Reflected XSS)."""
    request.session["admin_flash"] = {
        "type": flash_type,
        "text": message,
    }


def _pop_flash(request: Request) -> dict[str, str] | None:
    """Mengambil dan menghapus pesan notifikasi sementara dari sesi."""
    flash = request.session.pop("admin_flash", None)
    if isinstance(flash, dict) and "text" in flash:
        return {
            "type": str(flash.get("type", "info")),
            "text": str(flash.get("text", "")),
        }
    return None


def _parse_positive_salary(raw_value: str) -> Decimal | None:
    """Memvalidasi input gaji_pokok agar berupa angka valid dan bernilai > 0."""
    cleaned = (raw_value or "").strip().replace(",", ".")
    if not cleaned:
        return None
    try:
        amount = Decimal(cleaned)
    except InvalidOperation:
        return None
    if amount.is_nan() or amount.is_infinite():
        return None
    if amount <= Decimal("0") or amount > MAX_GAJI_POKOK:
        return None
    return amount.quantize(Decimal("0.01"))


@router.get("/dashboard", response_class=HTMLResponse)
async def admin_dashboard(
    request: Request,
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Dashboard ringkasan untuk peran Admin HRD."""
    # Ambil statistik real-time menggunakan Raw SQL berparameter
    user_stats = fetch_one(
        """
        SELECT
            COUNT(*) AS total_users,
            COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS active_users,
            COALESCE(SUM(CASE WHEN is_active = 0 THEN 1 ELSE 0 END), 0) AS revoked_users
        FROM users
        """
    ) or {"total_users": 0, "active_users": 0, "revoked_users": 0}

    karyawan_stats = fetch_one(
        """
        SELECT
            COUNT(*) AS total_karyawan,
            COALESCE(SUM(CASE WHEN status = 'aktif' THEN 1 ELSE 0 END), 0) AS karyawan_aktif
        FROM karyawan
        """
    ) or {"total_karyawan": 0, "karyawan_aktif": 0}

    payroll_stats = fetch_one(
        """
        SELECT
            COUNT(*) AS total_penggajian,
            COALESCE(SUM(CASE WHEN status = 'draft' THEN 1 ELSE 0 END), 0) AS total_draft
        FROM penggajian
        """
    ) or {"total_penggajian": 0, "total_draft": 0}

    security_stats = fetch_one(
        """
        SELECT COUNT(*) AS security_alerts
        FROM audit_logs
        WHERE aksi IN (:a1, :a2, :a3)
        """,
        {"a1": "ILLEGAL_ACCESS_403", "a2": "LOCKOUT", "a3": "REVOKE_ACCESS"},
    ) or {"security_alerts": 0}

    recent_logs = get_recent_audit_logs(limit=10)

    stats_cards = [
        {
            "label": "Akun Pengguna Aktif",
            "value": f"{int(user_stats['active_users'])} / {int(user_stats['total_users'])}",
            "hint": f"{int(user_stats['revoked_users'])} akun dicabut (revoked)",
            "accent": "emerald",
        },
        {
            "label": "Karyawan Aktif",
            "value": f"{int(karyawan_stats['karyawan_aktif'])}",
            "hint": f"Dari total {int(karyawan_stats['total_karyawan'])} data master",
            "accent": "sky",
        },
        {
            "label": "Slip Gaji Terdaftar",
            "value": f"{int(payroll_stats['total_penggajian'])}",
            "hint": f"{int(payroll_stats['total_draft'])} masih berstatus draft",
            "accent": "amber",
        },
        {
            "label": "Kejadian Keamanan A5",
            "value": f"{int(security_stats['security_alerts'])}",
            "hint": "Lockout, 403 Illegal Access & Revoke",
            "accent": "rose",
        },
    ]

    upcoming_modules = [
        {
            "title": "Manajemen Akun & Revoking Access",
            "route": "/admin/users",
            "description": "Tambah akun pengguna Bcrypt dan aktifkan/nonaktifkan akses (is_active) secara real-time.",
            "owner": "Anggota 2 (feat/admin-crud)",
            "pillar": "Authentication & Revoking Access",
            "ready": True,
        },
        {
            "title": "Data Master Karyawan & Pencarian Aman",
            "route": "/admin/karyawan",
            "description": "Kelola NIP, jabatan, gaji pokok, rekening, serta pencarian ?q= aman terhadap SQLMap.",
            "owner": "Anggota 2 (feat/admin-crud)",
            "pillar": "Anti-SQLi & Anti-XSS",
            "ready": True,
        },
        {
            "title": "Activity Log Viewer",
            "route": "/admin/logs",
            "description": "Pantau rekam jejak tabel audit_logs dan filter aktivitas keamanan seluruh pengguna.",
            "owner": "Anggota 2 (feat/admin-crud)",
            "pillar": "Accountability (Dual Logging)",
            "ready": True,
        },
    ]

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/dashboard.html",
        context={
            "user": current_user,
            "page_title": "Dashboard Admin HRD",
            "page_subtitle": "Manajemen akun pengguna, data master karyawan, dan pemantauan keamanan akses.",
            "active_menu": "dashboard",
            "stats": stats_cards,
            "upcoming_modules": upcoming_modules,
            "recent_logs": recent_logs,
            "work_hours_info": None,
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )


# ==============================================================================
# 1. KELOLA AKUN & REVOKING ACCESS (`/admin/users`)
# ==============================================================================
@router.get("/users", response_class=HTMLResponse)
async def admin_users_page(
    request: Request,
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Menampilkan daftar seluruh akun pengguna beserta status aktif/nonaktif."""
    users = fetch_all(
        """
        SELECT id, username, nama_lengkap, role, is_active,
               failed_attempts, locked_until, created_at
        FROM users
        ORDER BY id ASC
        """
    )

    total_users = len(users)
    active_users = sum(1 for u in users if int(u["is_active"]) == 1)
    revoked_users = total_users - active_users

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/admin_users.html",
        context={
            "user": current_user,
            "page_title": "Kelola Akun & Revoking Access",
            "page_subtitle": "Tambah akun baru ber-hash Bcrypt dan cabut/aktifkan akses pengguna secara real-time.",
            "active_menu": "users",
            "users": users,
            "summary": {
                "total": total_users,
                "active": active_users,
                "revoked": revoked_users,
            },
            "flash": _pop_flash(request),
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )


@router.post("/users/create", response_class=RedirectResponse)
async def admin_create_user(
    request: Request,
    username: str = Form(""),
    nama_lengkap: str = Form(""),
    password: str = Form(""),
    role: str = Form(""),
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Menambahkan akun pengguna baru dengan password yang di-hash menggunakan Bcrypt."""
    clean_username = username.strip()
    clean_nama = nama_lengkap.strip()
    clean_role = role.strip().lower()

    if not USERNAME_PATTERN.match(clean_username):
        _set_flash(
            request,
            "error",
            "Username wajib 3–50 karakter dan hanya boleh berisi huruf, angka, titik, strip, atau underscore.",
        )
        return RedirectResponse(url="/admin/users", status_code=303)

    if not clean_nama or len(clean_nama) > 100:
        _set_flash(request, "error", "Nama lengkap wajib diisi (maksimal 100 karakter).")
        return RedirectResponse(url="/admin/users", status_code=303)

    if len(password) < 6:
        _set_flash(request, "error", "Password minimal terdiri dari 6 karakter.")
        return RedirectResponse(url="/admin/users", status_code=303)

    if clean_role not in ALLOWED_ROLES:
        _set_flash(request, "error", "Role tidak valid. Pilih admin, finance, atau direktur.")
        return RedirectResponse(url="/admin/users", status_code=303)

    existing = fetch_one(
        """
        SELECT id
        FROM users
        WHERE username = :username
        """,
        {"username": clean_username},
    )
    if existing is not None:
        _set_flash(request, "error", f"Username '{clean_username}' sudah terdaftar.")
        return RedirectResponse(url="/admin/users", status_code=303)

    # Pilar 1 Authentication: Wajib hash password dengan Bcrypt (salt otomatis)
    password_hash = hash_password(password)

    try:
        new_user_id = execute_query(
            """
            INSERT INTO users
                (username, nama_lengkap, password_hash, role, is_active, failed_attempts, locked_until)
            VALUES
                (:username, :nama_lengkap, :password_hash, :role, 1, 0, NULL)
            """,
            {
                "username": clean_username,
                "nama_lengkap": clean_nama,
                "password_hash": password_hash,
                "role": clean_role,
            },
        )
    except IntegrityError:
        _set_flash(request, "error", f"Username '{clean_username}' sudah digunakan.")
        return RedirectResponse(url="/admin/users", status_code=303)

    log_db_event(
        aksi="CREATE_USER",
        tabel_target="users",
        deskripsi=(
            f"Admin '{current_user['username']}' membuat akun baru '{clean_username}' "
            f"(ID #{new_user_id}, nama: {clean_nama}, role: {clean_role})."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(
        request,
        "success",
        f"Akun '{clean_username}' ({clean_role}) berhasil dibuat dengan hash Bcrypt.",
    )
    return RedirectResponse(url="/admin/users", status_code=303)


def _update_user_active_status(
    request: Request,
    target_user_id: int,
    current_user: dict[str, Any],
    desired_status: int | None = None,
) -> RedirectResponse:
    """
    Helper terpusat untuk mengubah status `is_active` pengguna (1 <-> 0).
    Mencegah Admin menonaktifkan akunnya sendiri dan mencatat event REVOKE_ACCESS / ACTIVATE_USER.
    """
    target_user = fetch_one(
        """
        SELECT id, username, nama_lengkap, role, is_active
        FROM users
        WHERE id = :id
        """,
        {"id": target_user_id},
    )
    if target_user is None:
        _set_flash(request, "error", "Akun pengguna tidak ditemukan.")
        return RedirectResponse(url="/admin/users", status_code=303)

    current_status = int(target_user["is_active"])
    new_status = (0 if current_status == 1 else 1) if desired_status is None else desired_status

    # Cegah Admin menonaktifkan akunnya sendiri
    if int(target_user["id"]) == int(current_user["id"]) and new_status == 0:
        _set_flash(
            request,
            "error",
            "Tindakan ditolak: Anda tidak dapat menonaktifkan akun Anda sendiri.",
        )
        return RedirectResponse(url="/admin/users", status_code=303)

    if new_status == 0:
        execute_query(
            """
            UPDATE users
            SET is_active = :is_active
            WHERE id = :id
            """,
            {"is_active": 0, "id": target_user_id},
        )
        log_db_event(
            aksi="REVOKE_ACCESS",
            tabel_target="users",
            deskripsi=(
                f"Admin '{current_user['username']}' mencabut akses (revoke) akun "
                f"'{target_user['username']}' (ID #{target_user_id}, role: {target_user['role']})."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(
            request,
            "success",
            f"Akses akun '{target_user['username']}' berhasil dinonaktifkan (Revoked).",
        )
    else:
        execute_query(
            """
            UPDATE users
            SET is_active = :is_active,
                failed_attempts = 0,
                locked_until = NULL
            WHERE id = :id
            """,
            {"is_active": 1, "id": target_user_id},
        )
        log_db_event(
            aksi="ACTIVATE_USER",
            tabel_target="users",
            deskripsi=(
                f"Admin '{current_user['username']}' mengaktifkan kembali akun "
                f"'{target_user['username']}' (ID #{target_user_id}, role: {target_user['role']})."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(
            request,
            "success",
            f"Akun '{target_user['username']}' berhasil diaktifkan kembali.",
        )

    return RedirectResponse(url="/admin/users", status_code=303)


@router.post("/users/{user_id}/toggle", response_class=RedirectResponse)
async def admin_toggle_user_status(
    user_id: int,
    request: Request,
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Toggle status aktif/nonaktif akun pengguna (is_active 1 <-> 0)."""
    return _update_user_active_status(request, user_id, current_user, desired_status=None)


@router.post("/users/{user_id}/revoke", response_class=RedirectResponse)
async def admin_revoke_user(
    user_id: int,
    request: Request,
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Menonaktifkan akun pengguna secara eksplisit (Revoking Access -> is_active = 0)."""
    return _update_user_active_status(request, user_id, current_user, desired_status=0)


@router.post("/users/{user_id}/activate", response_class=RedirectResponse)
async def admin_activate_user(
    user_id: int,
    request: Request,
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Mengaktifkan kembali akun pengguna yang dinonaktifkan (is_active = 1)."""
    return _update_user_active_status(request, user_id, current_user, desired_status=1)


# ==============================================================================
# 2. CRUD MASTER KARYAWAN + PENCARIAN AMAN (`/admin/karyawan`)
# ==============================================================================
@router.get("/karyawan", response_class=HTMLResponse)
async def admin_karyawan_page(
    request: Request,
    q: str = Query(default=""),
    edit_id: int | None = Query(default=None),
    current_user: dict = Depends(require_roles(["admin"])),
):
    """
    Menampilkan daftar master karyawan dengan pencarian GET `?q=...`
    menggunakan Raw SQL berparameter (`LIKE :q`) agar kebal SQL Injection (SQLMap).
    """
    search_query = q.strip()

    if search_query:
        # Pilar 5 Auditing: WAJIB parameterized query `LIKE :q` untuk uji SQLMap
        karyawan_list = fetch_all(
            """
            SELECT id, nip, nama, jabatan, gaji_pokok, no_rekening, status, created_at
            FROM karyawan
            WHERE nip LIKE :q
               OR nama LIKE :q
               OR jabatan LIKE :q
               OR no_rekening LIKE :q
            ORDER BY id DESC
            """,
            {"q": f"%{search_query}%"},
        )
    else:
        karyawan_list = fetch_all(
            """
            SELECT id, nip, nama, jabatan, gaji_pokok, no_rekening, status, created_at
            FROM karyawan
            ORDER BY id DESC
            """
        )

    edit_karyawan = None
    if edit_id is not None:
        edit_karyawan = fetch_one(
            """
            SELECT id, nip, nama, jabatan, gaji_pokok, no_rekening, status
            FROM karyawan
            WHERE id = :id
            """,
            {"id": edit_id},
        )

    stats = fetch_one(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN status = 'aktif' THEN 1 ELSE 0 END), 0) AS aktif,
            COALESCE(SUM(CASE WHEN status = 'nonaktif' THEN 1 ELSE 0 END), 0) AS nonaktif
        FROM karyawan
        """
    ) or {"total": 0, "aktif": 0, "nonaktif": 0}

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/admin_karyawan.html",
        context={
            "user": current_user,
            "page_title": "Data Master Karyawan",
            "page_subtitle": "Kelola data NIP, jabatan, gaji pokok, rekening, status, serta pencarian aman Anti-SQLi.",
            "active_menu": "karyawan",
            "karyawan_list": karyawan_list,
            "q": search_query,
            "edit_karyawan": edit_karyawan,
            "summary": {
                "total": int(stats["total"]),
                "aktif": int(stats["aktif"]),
                "nonaktif": int(stats["nonaktif"]),
                "displayed": len(karyawan_list),
            },
            "flash": _pop_flash(request),
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )


@router.post("/karyawan/create", response_class=RedirectResponse)
async def admin_create_karyawan(
    request: Request,
    nip: str = Form(""),
    nama: str = Form(""),
    jabatan: str = Form(""),
    gaji_pokok: str = Form(""),
    no_rekening: str = Form(""),
    status: str = Form("aktif"),
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Menambahkan data master karyawan baru dengan validasi `gaji_pokok > 0`."""
    clean_nip = nip.strip()
    clean_nama = nama.strip()
    clean_jabatan = jabatan.strip()
    clean_rekening = no_rekening.strip()
    clean_status = status.strip().lower()

    if not clean_nip or len(clean_nip) > 30:
        _set_flash(request, "error", "NIP wajib diisi (maksimal 30 karakter).")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    if not clean_nama or len(clean_nama) > 100:
        _set_flash(request, "error", "Nama karyawan wajib diisi (maksimal 100 karakter).")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    if not clean_jabatan or len(clean_jabatan) > 100:
        _set_flash(request, "error", "Jabatan wajib diisi (maksimal 100 karakter).")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    if not clean_rekening or len(clean_rekening) > 50:
        _set_flash(request, "error", "Nomor rekening wajib diisi (maksimal 50 karakter).")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    if clean_status not in ALLOWED_KARYAWAN_STATUS:
        _set_flash(request, "error", "Status karyawan tidak valid (pilih aktif atau nonaktif).")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    salary_val = _parse_positive_salary(gaji_pokok)
    if salary_val is None:
        _set_flash(request, "error", "Gaji pokok harus berupa angka valid dan bernilai lebih dari 0.")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    existing = fetch_one(
        """
        SELECT id
        FROM karyawan
        WHERE nip = :nip
        """,
        {"nip": clean_nip},
    )
    if existing is not None:
        _set_flash(request, "error", f"NIP '{clean_nip}' sudah terdaftar pada karyawan lain.")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    try:
        new_id = execute_query(
            """
            INSERT INTO karyawan (nip, nama, jabatan, gaji_pokok, no_rekening, status)
            VALUES (:nip, :nama, :jabatan, :gaji_pokok, :no_rekening, :status)
            """,
            {
                "nip": clean_nip,
                "nama": clean_nama,
                "jabatan": clean_jabatan,
                "gaji_pokok": salary_val,
                "no_rekening": clean_rekening,
                "status": clean_status,
            },
        )
    except IntegrityError:
        _set_flash(request, "error", f"NIP '{clean_nip}' sudah terdaftar.")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    log_db_event(
        aksi="CREATE_KARYAWAN",
        tabel_target="karyawan",
        deskripsi=(
            f"Admin '{current_user['username']}' menambahkan karyawan baru '{clean_nama}' "
            f"(ID #{new_id}, NIP: {clean_nip}, Jabatan: {clean_jabatan}, "
            f"Gaji Pokok: Rp {salary_val:,.0f}, Status: {clean_status})."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(request, "success", f"Karyawan '{clean_nama}' (NIP: {clean_nip}) berhasil ditambahkan.")
    return RedirectResponse(url="/admin/karyawan", status_code=303)


@router.post("/karyawan/{karyawan_id}/edit", response_class=RedirectResponse)
async def admin_edit_karyawan(
    karyawan_id: int,
    request: Request,
    nip: str = Form(""),
    nama: str = Form(""),
    jabatan: str = Form(""),
    gaji_pokok: str = Form(""),
    no_rekening: str = Form(""),
    status: str = Form("aktif"),
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Memperbarui data master karyawan dengan validasi `gaji_pokok > 0`."""
    existing_row = fetch_one(
        """
        SELECT id, nip, nama, jabatan, gaji_pokok, no_rekening, status
        FROM karyawan
        WHERE id = :id
        """,
        {"id": karyawan_id},
    )
    if existing_row is None:
        _set_flash(request, "error", "Data karyawan tidak ditemukan.")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    clean_nip = nip.strip()
    clean_nama = nama.strip()
    clean_jabatan = jabatan.strip()
    clean_rekening = no_rekening.strip()
    clean_status = status.strip().lower()

    if not clean_nip or len(clean_nip) > 30:
        _set_flash(request, "error", "NIP wajib diisi (maksimal 30 karakter).")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    if not clean_nama or len(clean_nama) > 100:
        _set_flash(request, "error", "Nama karyawan wajib diisi (maksimal 100 karakter).")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    if not clean_jabatan or len(clean_jabatan) > 100:
        _set_flash(request, "error", "Jabatan wajib diisi (maksimal 100 karakter).")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    if not clean_rekening or len(clean_rekening) > 50:
        _set_flash(request, "error", "Nomor rekening wajib diisi (maksimal 50 karakter).")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    if clean_status not in ALLOWED_KARYAWAN_STATUS:
        _set_flash(request, "error", "Status karyawan tidak valid (pilih aktif atau nonaktif).")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    salary_val = _parse_positive_salary(gaji_pokok)
    if salary_val is None:
        _set_flash(request, "error", "Gaji pokok harus berupa angka valid dan bernilai lebih dari 0.")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    duplicate_nip = fetch_one(
        """
        SELECT id
        FROM karyawan
        WHERE nip = :nip AND id != :id
        """,
        {"nip": clean_nip, "id": karyawan_id},
    )
    if duplicate_nip is not None:
        _set_flash(request, "error", f"NIP '{clean_nip}' sudah digunakan oleh karyawan lain.")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    try:
        execute_query(
            """
            UPDATE karyawan
            SET nip = :nip,
                nama = :nama,
                jabatan = :jabatan,
                gaji_pokok = :gaji_pokok,
                no_rekening = :no_rekening,
                status = :status
            WHERE id = :id
            """,
            {
                "nip": clean_nip,
                "nama": clean_nama,
                "jabatan": clean_jabatan,
                "gaji_pokok": salary_val,
                "no_rekening": clean_rekening,
                "status": clean_status,
                "id": karyawan_id,
            },
        )
    except IntegrityError:
        _set_flash(request, "error", f"NIP '{clean_nip}' sudah digunakan.")
        return RedirectResponse(url=f"/admin/karyawan?edit_id={karyawan_id}", status_code=303)

    log_db_event(
        aksi="UPDATE_KARYAWAN",
        tabel_target="karyawan",
        deskripsi=(
            f"Admin '{current_user['username']}' memperbarui karyawan ID #{karyawan_id} "
            f"'{clean_nama}' (NIP: {clean_nip}, Jabatan: {clean_jabatan}, "
            f"Gaji Pokok: Rp {salary_val:,.0f}, Status: {clean_status})."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(request, "success", f"Data karyawan '{clean_nama}' berhasil diperbarui.")
    return RedirectResponse(url="/admin/karyawan", status_code=303)


@router.post("/karyawan/{karyawan_id}/status", response_class=RedirectResponse)
async def admin_toggle_karyawan_status(
    karyawan_id: int,
    request: Request,
    current_user: dict = Depends(require_roles(["admin"])),
):
    """Mengubah status karyawan secara aman (`aktif` <-> `nonaktif`) tanpa merusak riwayat penggajian."""
    target = fetch_one(
        """
        SELECT id, nip, nama, status
        FROM karyawan
        WHERE id = :id
        """,
        {"id": karyawan_id},
    )
    if target is None:
        _set_flash(request, "error", "Data karyawan tidak ditemukan.")
        return RedirectResponse(url="/admin/karyawan", status_code=303)

    old_status = str(target["status"])
    new_status = "nonaktif" if old_status == "aktif" else "aktif"

    execute_query(
        """
        UPDATE karyawan
        SET status = :status
        WHERE id = :id
        """,
        {"status": new_status, "id": karyawan_id},
    )

    log_db_event(
        aksi="UPDATE_STATUS_KARYAWAN",
        tabel_target="karyawan",
        deskripsi=(
            f"Admin '{current_user['username']}' mengubah status karyawan '{target['nama']}' "
            f"(ID #{karyawan_id}, NIP: {target['nip']}) dari '{old_status}' menjadi '{new_status}'."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(
        request,
        "success",
        f"Status karyawan '{target['nama']}' berhasil diubah menjadi '{new_status}'.",
    )
    return RedirectResponse(url="/admin/karyawan", status_code=303)


# ==============================================================================
# 3. ACTIVITY LOG VIEWER (`/admin/logs`)
# ==============================================================================
@router.get("/logs", response_class=HTMLResponse)
async def admin_logs_page(
    request: Request,
    aksi: str = Query(default=""),
    current_user: dict = Depends(require_roles(["admin"])),
):
    """
    Menampilkan seluruh catatan tabel `audit_logs` terbaru beserta
    filter GET `?aksi=...` menggunakan Raw SQL berparameter.
    """
    selected_aksi = aksi.strip()

    aksi_rows = fetch_all(
        """
        SELECT DISTINCT aksi
        FROM audit_logs
        ORDER BY aksi ASC
        """
    )
    aksi_options = [str(row["aksi"]) for row in aksi_rows if row.get("aksi")]

    if selected_aksi:
        logs = fetch_all(
            """
            SELECT id, user_id, username, role, aksi, tabel_target, deskripsi, ip_address, created_at
            FROM audit_logs
            WHERE aksi = :aksi
            ORDER BY created_at DESC, id DESC
            """,
            {"aksi": selected_aksi},
        )
    else:
        logs = fetch_all(
            """
            SELECT id, user_id, username, role, aksi, tabel_target, deskripsi, ip_address, created_at
            FROM audit_logs
            ORDER BY created_at DESC, id DESC
            """
        )

    security_aksi = {"ILLEGAL_ACCESS_403", "LOCKOUT", "REVOKE_ACCESS", "WORKING_HOURS_DENIED"}
    security_count = sum(1 for item in logs if item.get("aksi") in security_aksi)
    auth_count = sum(
        1 for item in logs if item.get("aksi") in {"LOGIN_SUCCESS", "LOGIN_FAILED", "LOGOUT"}
    )

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/admin_logs.html",
        context={
            "user": current_user,
            "page_title": "Activity Log Viewer",
            "page_subtitle": "Rekam jejak seluruh aktivitas bisnis dan kejadian keamanan pada tabel audit_logs.",
            "active_menu": "logs",
            "logs": logs,
            "aksi_options": aksi_options,
            "selected_aksi": selected_aksi,
            "summary": {
                "displayed": len(logs),
                "security_alerts": security_count,
                "auth_events": auth_count,
                "unique_actions": len(aksi_options),
            },
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )
