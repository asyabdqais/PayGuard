"""
Router Modul Direktur (`routes/direktur_routes.py`).

Seluruh endpoint di file ini diproteksi oleh `require_roles(["direktur"])`,
menjaga prinsip Separation of Duties (Direktur hanya meninjau laporan, mengesahkan
draft menjadi Final, dan memantau Audit Trail — tanpa hak ubah nominal gaji atau kelola user).

Fitur Modul Direktur:
1. Dashboard Direktur (`/direktur/dashboard`)
2. Laporan Penggajian & Approval Final (`/direktur/laporan`, `POST /direktur/penggajian/{id}/approve`)
3. Audit Trail Lengkap & Cuplikan Dual Logging (`/direktur/audit`)
"""

from __future__ import annotations

import re
from collections import deque
from decimal import Decimal
from typing import Any

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from database import execute_query, fetch_all, fetch_one
from security.audit import (
    ACTIVITY_LOG_PATH,
    get_recent_audit_logs,
    get_wib_now,
    log_db_event,
)
from security.rbac import require_roles

router = APIRouter(prefix="/direktur", tags=["Direktur"])

PERIODE_PATTERN = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")


def _set_flash(request: Request, flash_type: str, message: str) -> None:
    """Menyimpan pesan notifikasi sementara pada sesi (aman dari Reflected XSS)."""
    request.session["direktur_flash"] = {
        "type": flash_type,
        "text": message,
    }


def _pop_flash(request: Request) -> dict[str, str] | None:
    """Mengambil dan menghapus pesan notifikasi sementara dari sesi."""
    flash = request.session.pop("direktur_flash", None)
    if isinstance(flash, dict) and "text" in flash:
        return {
            "type": str(flash.get("type", "info")),
            "text": str(flash.get("text", "")),
        }
    return None


def _read_recent_activity_log_lines(limit: int = 30) -> list[str]:
    """
    Membaca maksimal `limit` baris terakhir dari file `logs/activity.log` secara read-only
    sebagai bukti Dual Logging (Pilar 4 Accountability).
    """
    if not ACTIVITY_LOG_PATH.is_file():
        return []
    try:
        with ACTIVITY_LOG_PATH.open("r", encoding="utf-8", errors="replace") as fh:
            recent = deque((line.rstrip("\r\n") for line in fh if line.strip()), maxlen=limit)
        return list(recent)
    except OSError:
        return []


@router.get("/dashboard", response_class=HTMLResponse)
async def direktur_dashboard(
    request: Request,
    current_user: dict = Depends(require_roles(["direktur"])),
):
    """Dashboard eksekutif & pengawasan audit untuk peran Direktur."""
    payroll_stats = fetch_one(
        """
        SELECT
            COALESCE(SUM(CASE WHEN status = 'draft' THEN 1 ELSE 0 END), 0) AS menunggu_approval,
            COALESCE(SUM(CASE WHEN status = 'final' THEN 1 ELSE 0 END), 0) AS sudah_final,
            COALESCE(SUM(CASE WHEN status = 'final' THEN total_gaji ELSE 0 END), 0) AS total_disetujui
        FROM penggajian
        """
    ) or {"menunggu_approval": 0, "sudah_final": 0, "total_disetujui": 0}

    audit_stats = fetch_one(
        """
        SELECT
            COUNT(*) AS total_logs,
            COALESCE(SUM(CASE WHEN aksi IN (:a1, :a2, :a3) THEN 1 ELSE 0 END), 0) AS insiden_keamanan
        FROM audit_logs
        """,
        {"a1": "ILLEGAL_ACCESS_403", "a2": "LOCKOUT", "a3": "WORKING_HOURS_DENIED"},
    ) or {"total_logs": 0, "insiden_keamanan": 0}

    recent_logs = get_recent_audit_logs(limit=10)

    def _fmt_rp(val: float) -> str:
        return f"Rp {float(val or 0):,.0f}".replace(",", ".")

    stats_cards = [
        {
            "label": "Menunggu Pengesahan",
            "value": f"{int(payroll_stats['menunggu_approval'])}",
            "hint": "Slip berstatus draft siap ditinjau",
            "accent": "amber",
        },
        {
            "label": "Penggajian Disahkan (Final)",
            "value": f"{int(payroll_stats['sudah_final'])}",
            "hint": "Terkunci dari perubahan Finance",
            "accent": "emerald",
        },
        {
            "label": "Total Pengeluaran Final",
            "value": _fmt_rp(payroll_stats["total_disetujui"]),
            "hint": "Akumulasi slip gaji berstatus Final",
            "accent": "sky",
        },
        {
            "label": "Insiden Keamanan Tercatat",
            "value": f"{int(audit_stats['insiden_keamanan'])}",
            "hint": f"Dari total {int(audit_stats['total_logs'])} baris audit trail",
            "accent": "rose",
        },
    ]

    upcoming_modules = [
        {
            "title": "Rekap Laporan & Approval Final",
            "route": "/direktur/laporan",
            "description": "Tinjau rekap penggajian per periode dan sahkan (Approve) draft menjadi status Final.",
            "owner": "Anggota 3 (feat/direktur-audit)",
            "pillar": "Separation of Duties & Approval",
            "ready": True,
        },
        {
            "title": "Audit Trail Keamanan Sistem",
            "route": "/direktur/audit",
            "description": "Inspeksi menyeluruh seluruh aksi pengguna, upaya bypass 403, lockout, revoke, dan log file.",
            "owner": "Anggota 3 (feat/direktur-audit)",
            "pillar": "Accountability & Auditing",
            "ready": True,
        },
    ]

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/dashboard.html",
        context={
            "user": current_user,
            "page_title": "Dashboard Direktur",
            "page_subtitle": "Pengesahan laporan penggajian (Approval) dan pengawasan Audit Trail sistem.",
            "active_menu": "dashboard",
            "stats": stats_cards,
            "upcoming_modules": upcoming_modules,
            "recent_logs": recent_logs,
            "work_hours_info": None,
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )


# ==============================================================================
# 1. LAPORAN PENGGAJIAN & APPROVAL FINAL (`/direktur/laporan`)
# ==============================================================================
@router.get("/laporan", response_class=HTMLResponse)
async def direktur_laporan_page(
    request: Request,
    periode: str = Query(default=""),
    current_user: dict = Depends(require_roles(["direktur"])),
):
    """
    Menampilkan ringkasan pengeluaran gaji (Draft vs Final), filter `?periode=YYYY-MM`,
    dan tabel laporan penggajian (JOIN `karyawan` & `users`) dalam mode read-only + Approve Final.
    """
    selected_periode = periode.strip()
    if selected_periode and not PERIODE_PATTERN.match(selected_periode):
        selected_periode = ""

    params: dict[str, Any] = {}
    where_sql = ""
    if selected_periode:
        where_sql = "WHERE p.periode_bulan = :periode"
        params["periode"] = selected_periode

    payroll_rows = fetch_all(
        f"""
        SELECT
            p.id, p.karyawan_id, p.periode_bulan,
            p.gaji_pokok, p.tunjangan, p.potongan, p.total_gaji,
            p.status, p.diproses_oleh, p.disetujui_oleh, p.created_at,
            k.nip, k.nama AS nama_karyawan, k.jabatan, k.no_rekening,
            u_proc.nama_lengkap AS diproses_nama,
            u_proc.username AS diproses_username,
            u_app.nama_lengkap AS disetujui_nama,
            u_app.username AS disetujui_username
        FROM penggajian p
        INNER JOIN karyawan k ON k.id = p.karyawan_id
        LEFT JOIN users u_proc ON u_proc.id = p.diproses_oleh
        LEFT JOIN users u_app ON u_app.id = p.disetujui_oleh
        {where_sql}
        ORDER BY p.periode_bulan DESC, p.id DESC
        """,
        params,
    )

    summary_row = fetch_one(
        f"""
        SELECT
            COUNT(*) AS total_slip,
            COALESCE(SUM(CASE WHEN p.status = 'draft' THEN 1 ELSE 0 END), 0) AS count_draft,
            COALESCE(SUM(CASE WHEN p.status = 'final' THEN 1 ELSE 0 END), 0) AS count_final,
            COALESCE(SUM(CASE WHEN p.status = 'draft' THEN p.total_gaji ELSE 0 END), 0) AS total_draft,
            COALESCE(SUM(CASE WHEN p.status = 'final' THEN p.total_gaji ELSE 0 END), 0) AS total_final,
            COALESCE(SUM(p.total_gaji), 0) AS total_keseluruhan
        FROM penggajian p
        {where_sql}
        """,
        params,
    ) or {
        "total_slip": 0,
        "count_draft": 0,
        "count_final": 0,
        "total_draft": Decimal("0"),
        "total_final": Decimal("0"),
        "total_keseluruhan": Decimal("0"),
    }

    periode_rows = fetch_all(
        """
        SELECT DISTINCT periode_bulan
        FROM penggajian
        ORDER BY periode_bulan DESC
        """
    )
    periode_options = [str(r["periode_bulan"]) for r in periode_rows if r.get("periode_bulan")]

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/direktur_laporan.html",
        context={
            "user": current_user,
            "page_title": "Laporan Penggajian & Approval Final",
            "page_subtitle": "Tinjau rekap pengeluaran gaji per periode dan sahkan draft menjadi Final (read-only + approve).",
            "active_menu": "laporan",
            "payroll_rows": payroll_rows,
            "selected_periode": selected_periode,
            "periode_options": periode_options,
            "summary": {
                "total_slip": int(summary_row["total_slip"]),
                "count_draft": int(summary_row["count_draft"]),
                "count_final": int(summary_row["count_final"]),
                "total_draft": summary_row["total_draft"],
                "total_final": summary_row["total_final"],
                "total_keseluruhan": summary_row["total_keseluruhan"],
            },
            "flash": _pop_flash(request),
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )


@router.post("/penggajian/{payroll_id}/approve", response_class=RedirectResponse)
async def direktur_approve_penggajian(
    payroll_id: int,
    request: Request,
    next_periode: str = Form(""),
    current_user: dict = Depends(require_roles(["direktur"])),
):
    """
    Mengesahkan draft penggajian menjadi berstatus `final`, mengisi `disetujui_oleh`,
    dan mencatat event `APPROVE_PAYROLL` ke tabel `audit_logs`.
    """
    clean_periode = next_periode.strip()
    redirect_url = (
        f"/direktur/laporan?periode={clean_periode}"
        if PERIODE_PATTERN.match(clean_periode)
        else "/direktur/laporan"
    )

    target = fetch_one(
        """
        SELECT p.id, p.periode_bulan, p.total_gaji, p.status,
               k.nip, k.nama AS nama_karyawan
        FROM penggajian p
        INNER JOIN karyawan k ON k.id = p.karyawan_id
        WHERE p.id = :id
        """,
        {"id": payroll_id},
    )
    if target is None:
        _set_flash(request, "error", "Data penggajian tidak ditemukan.")
        return RedirectResponse(url=redirect_url, status_code=303)

    if str(target["status"]) == "final":
        _set_flash(
            request,
            "info",
            f"Slip gaji #{payroll_id} ({target['nama_karyawan']}, {target['periode_bulan']}) sudah berstatus FINAL.",
        )
        return RedirectResponse(url=redirect_url, status_code=303)

    affected = execute_query(
        """
        UPDATE penggajian
        SET status = :status,
            disetujui_oleh = :disetujui_oleh
        WHERE id = :id AND status = 'draft'
        """,
        {
            "status": "final",
            "disetujui_oleh": int(current_user["id"]),
            "id": payroll_id,
        },
    )
    if affected == 0:
        _set_flash(
            request,
            "error",
            f"Pengesahan slip gaji #{payroll_id} gagal: data mungkin sudah berstatus FINAL atau dihapus.",
        )
        return RedirectResponse(url=redirect_url, status_code=303)

    log_db_event(
        aksi="APPROVE_PAYROLL",
        tabel_target="penggajian",
        deskripsi=(
            f"Direktur '{current_user['username']}' mengesahkan (APPROVE FINAL) slip gaji #{payroll_id} "
            f"milik '{target['nama_karyawan']}' (NIP: {target['nip']}, periode: {target['periode_bulan']}, "
            f"total gaji: Rp {float(target['total_gaji']):,.0f})."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(
        request,
        "success",
        f"Slip gaji #{payroll_id} milik '{target['nama_karyawan']}' ({target['periode_bulan']}) "
        f"berhasil disahkan menjadi FINAL dan terkunci dari perubahan.",
    )
    return RedirectResponse(url=redirect_url, status_code=303)


# ==============================================================================
# 2. AUDIT TRAIL LENGKAP & DUAL LOGGING (`/direktur/audit`)
# ==============================================================================
@router.get("/audit", response_class=HTMLResponse)
async def direktur_audit_page(
    request: Request,
    aksi: str = Query(default=""),
    role: str = Query(default=""),
    current_user: dict = Depends(require_roles(["direktur"])),
):
    """
    Menampilkan seluruh catatan `audit_logs` secara read-only dengan filter GET `?aksi=...`
    dan `?role=...` (Raw SQL berparameter), ditambah cuplikan 30 baris terakhir `logs/activity.log`.
    """
    selected_aksi = aksi.strip()
    selected_role = role.strip().lower()

    aksi_rows = fetch_all(
        """
        SELECT DISTINCT aksi
        FROM audit_logs
        WHERE aksi IS NOT NULL AND aksi != ''
        ORDER BY aksi ASC
        """
    )
    aksi_options = [str(r["aksi"]) for r in aksi_rows]

    role_rows = fetch_all(
        """
        SELECT DISTINCT role
        FROM audit_logs
        WHERE role IS NOT NULL AND role != ''
        ORDER BY role ASC
        """
    )
    role_options = [str(r["role"]) for r in role_rows]

    where_clauses: list[str] = []
    params: dict[str, Any] = {}
    if selected_aksi:
        where_clauses.append("aksi = :aksi")
        params["aksi"] = selected_aksi
    if selected_role:
        where_clauses.append("role = :role")
        params["role"] = selected_role

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

    logs = fetch_all(
        f"""
        SELECT id, user_id, username, role, aksi, tabel_target, deskripsi, ip_address, created_at
        FROM audit_logs
        {where_sql}
        ORDER BY created_at DESC, id DESC
        """,
        params,
    )

    # Baca 30 baris terakhir dari file logs/activity.log (read-only) untuk bukti Dual Logging
    file_log_lines = _read_recent_activity_log_lines(limit=30)

    security_actions = {
        "ILLEGAL_ACCESS_403",
        "LOCKOUT",
        "REVOKE_ACCESS",
        "WORKING_HOURS_DENIED",
        "DENY_DUPLICATE_PAYROLL",
        "DENY_NEGATIVE_AMOUNT",
        "DENY_EDIT_FINAL_PAYROLL",
        "DENY_DELETE_FINAL_PAYROLL",
    }
    security_count = sum(1 for item in logs if item.get("aksi") in security_actions)
    approval_count = sum(1 for item in logs if item.get("aksi") == "APPROVE_PAYROLL")

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/direktur_audit.html",
        context={
            "user": current_user,
            "page_title": "Audit Trail Lengkap (Dual Logging)",
            "page_subtitle": "Pengawasan menyeluruh catatan database audit_logs dan file logs/activity.log (read-only).",
            "active_menu": "audit",
            "logs": logs,
            "aksi_options": aksi_options,
            "role_options": role_options,
            "selected_aksi": selected_aksi,
            "selected_role": selected_role,
            "file_log_lines": file_log_lines,
            "summary": {
                "displayed": len(logs),
                "security_events": security_count,
                "approval_events": approval_count,
                "file_lines": len(file_log_lines),
            },
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )
