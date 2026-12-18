"""
Router Modul Admin HRD (`routes/admin_routes.py`).

Seluruh endpoint di file ini diproteksi oleh `require_roles(["admin"])`.
Tahap 1: Dashboard skeleton (ringkasan statistik live + audit log terbaru).
Tahap 2: Anggota 2 melengkapi blok # TODO CRUD Users (termasuk Revoke), CRUD Karyawan, dan Activity Logs.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from database import fetch_one
from security.audit import get_recent_audit_logs, get_wib_now
from security.rbac import require_roles

router = APIRouter(prefix="/admin", tags=["Admin HRD"])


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
            "description": "Tambah/edit akun pengguna Bcrypt dan nonaktifkan akses (is_active = 0) secara real-time.",
            "owner": "Anggota 2 (feat/admin-crud)",
            "pillar": "Authentication & Revoking Access",
        },
        {
            "title": "Data Master Karyawan & Pencarian Aman",
            "route": "/admin/karyawan",
            "description": "Kelola NIP, jabatan, gaji pokok, rekening, serta pencarian ?q= aman terhadap SQLMap.",
            "owner": "Anggota 2 (feat/admin-crud)",
            "pillar": "Anti-SQLi & Anti-XSS",
        },
        {
            "title": "Activity Log Viewer",
            "route": "/admin/logs",
            "description": "Pantau rekam jejak tabel audit_logs dan aktivitas login/keamanan seluruh pengguna.",
            "owner": "Anggota 2 (feat/admin-crud)",
            "pillar": "Accountability (Dual Logging)",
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
# TODO TAHAP 2 — ANGGOTA 2 (Branch: feat/admin-crud)
# Pastikan SEMUA route di bawah dilindungi `Depends(require_roles(["admin"]))`,
# menggunakan Raw SQL berparameter (`fetch_one`, `fetch_all`, `execute_query`),
# dan mencatat setiap perubahan ke `log_db_event()`.
# ==============================================================================

# TODO [Anggota 2]: GET  /admin/users                -> Daftar akun pengguna + status aktif/revoked
# TODO [Anggota 2]: POST /admin/users/create         -> Tambah akun baru dengan hash_password() Bcrypt + log CREATE
# TODO [Anggota 2]: POST /admin/users/{id}/revoke    -> Set is_active = 0 (Revoking Access) + log REVOKE_ACCESS
# TODO [Anggota 2]: POST /admin/users/{id}/activate  -> Aktifkan kembali akun (is_active = 1) + reset failed_attempts

# TODO [Anggota 2]: GET  /admin/karyawan?q=...       -> Daftar & pencarian karyawan (LIKE :keyword aman dari SQLMap)
# TODO [Anggota 2]: POST /admin/karyawan/create      -> Tambah karyawan baru + validasi gaji_pokok >= 0 + log CREATE
# TODO [Anggota 2]: POST /admin/karyawan/{id}/edit   -> Update data karyawan + log UPDATE
# TODO [Anggota 2]: POST /admin/karyawan/{id}/delete -> Hapus/nonaktifkan karyawan + log DELETE

# TODO [Anggota 2]: GET  /admin/logs                 -> Halaman tabel audit_logs lengkap + filter aksi/role
