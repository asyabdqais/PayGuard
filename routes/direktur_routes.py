"""
Router Modul Direktur (`routes/direktur_routes.py`).

Seluruh endpoint di file ini diproteksi oleh `require_roles(["direktur"])`.
Tahap 1: Dashboard skeleton (ringkasan pengesahan penggajian + audit trail sistem terbaru).
Tahap 2: Anggota 3 melengkapi blok # TODO laporan rekap, approval Draft -> Final, dan Audit Trail Viewer.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from database import fetch_one
from security.audit import get_recent_audit_logs, get_wib_now
from security.rbac import require_roles

router = APIRouter(prefix="/direktur", tags=["Direktur"])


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
        },
        {
            "title": "Audit Trail Keamanan Sistem",
            "route": "/direktur/audit",
            "description": "Inspeksi menyeluruh seluruh aksi pengguna, upaya bypass 403, lockout, dan revoke.",
            "owner": "Anggota 3 (feat/direktur-audit)",
            "pillar": "Accountability & Auditing",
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
# TODO TAHAP 2 — ANGGOTA 3 (Branch: feat/direktur-audit)
# Pastikan SEMUA route dilindungi `Depends(require_roles(["direktur"]))`,
# menjaga Separation of Duties (Direktur tidak mengubah nominal langsung, hanya Approve),
# dan mencatat event `APPROVE_PAYROLL` ke `audit_logs`.
# ==============================================================================

# TODO [Anggota 3]: GET  /direktur/laporan               -> Rekap laporan penggajian & filter periode/status
# TODO [Anggota 3]: POST /direktur/laporan/{id}/approve  -> Ubah status draft -> final + isi disetujui_oleh + log APPROVE_PAYROLL
# TODO [Anggota 3]: GET  /direktur/audit                 -> Halaman inspeksi Audit Trail lengkap + filter aksi/tanggal
