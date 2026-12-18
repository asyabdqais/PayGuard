"""
Router Modul Staf Finance (`routes/finance_routes.py`).

Seluruh endpoint di file ini diproteksi oleh `require_roles(["finance"])`
sekaligus pembatasan jam kerja WIB (`FINANCE_WORK_START_HOUR` s.d. `FINANCE_WORK_END_HOUR`)
yang otomatis dijalankan oleh `security/access_control.py`.

Tahap 1: Dashboard skeleton (ringkasan statistik payroll + info jam kerja + log pribadi).
Tahap 2: Anggota 3 melengkapi blok # TODO daftar karyawan read-only & CRUD draft penggajian.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from database import fetch_one
from security.access_control import get_finance_work_hours
from security.audit import get_recent_audit_logs, get_wib_now
from security.rbac import require_roles

router = APIRouter(prefix="/finance", tags=["Staf Finance"])


@router.get("/dashboard", response_class=HTMLResponse)
async def finance_dashboard(
    request: Request,
    current_user: dict = Depends(require_roles(["finance"])),
):
    """Dashboard ringkasan untuk peran Staf Finance (terbatas jam kerja WIB)."""
    karyawan_stats = fetch_one(
        """
        SELECT
            COUNT(*) AS karyawan_aktif,
            COALESCE(SUM(gaji_pokok), 0) AS estimasi_gaji_pokok
        FROM karyawan
        WHERE status = :status
        """,
        {"status": "aktif"},
    ) or {"karyawan_aktif": 0, "estimasi_gaji_pokok": 0}

    payroll_stats = fetch_one(
        """
        SELECT
            COALESCE(SUM(CASE WHEN status = 'draft' THEN 1 ELSE 0 END), 0) AS total_draft,
            COALESCE(SUM(CASE WHEN status = 'final' THEN 1 ELSE 0 END), 0) AS total_final,
            COALESCE(SUM(total_gaji), 0) AS total_nominal_penggajian
        FROM penggajian
        """
    ) or {"total_draft": 0, "total_final": 0, "total_nominal_penggajian": 0}

    # Staf Finance melihat 10 aktivitas terbarunya sendiri pada dashboard
    recent_logs = get_recent_audit_logs(limit=10, user_id=int(current_user["id"]))

    work_start, work_end = get_finance_work_hours()
    now_wib = get_wib_now()

    def _fmt_rp(val: float) -> str:
        return f"Rp {float(val or 0):,.0f}".replace(",", ".")

    stats_cards = [
        {
            "label": "Karyawan Aktif (Read-Only)",
            "value": f"{int(karyawan_stats['karyawan_aktif'])}",
            "hint": f"Total gaji pokok: {_fmt_rp(karyawan_stats['estimasi_gaji_pokok'])}",
            "accent": "sky",
        },
        {
            "label": "Draft Penggajian",
            "value": f"{int(payroll_stats['total_draft'])}",
            "hint": "Dapat diedit sebelum disahkan Direktur",
            "accent": "amber",
        },
        {
            "label": "Penggajian Final",
            "value": f"{int(payroll_stats['total_final'])}",
            "hint": "Terkunci permanen (Denying Access)",
            "accent": "emerald",
        },
        {
            "label": "Akumulasi Total Gaji",
            "value": _fmt_rp(payroll_stats["total_nominal_penggajian"]),
            "hint": "Gabungan seluruh periode tersimpan",
            "accent": "slate",
        },
    ]

    upcoming_modules = [
        {
            "title": "Daftar Karyawan (Read-Only)",
            "route": "/finance/karyawan",
            "description": "Melihat daftar NIP, jabatan, gaji pokok, dan nomor rekening karyawan tanpa hak ubah.",
            "owner": "Anggota 3 (feat/finance-payroll)",
            "pillar": "Separation of Duties (RBAC)",
        },
        {
            "title": "Proses & Draft Penggajian Bulanan",
            "route": "/finance/penggajian",
            "description": "Input/edit draft gaji dengan validasi anti-duplikat periode, anti-nominal negatif, dan kunci status Final.",
            "owner": "Anggota 3 (feat/finance-payroll)",
            "pillar": "Denying & Limiting Access",
        },
        {
            "title": "Rincian & Cetak Slip Gaji",
            "route": "/finance/penggajian/{id}/slip",
            "description": "Tampilan rincian slip gaji resmi per karyawan dan periode bulan siap cetak.",
            "owner": "Anggota 3 (feat/finance-payroll)",
            "pillar": "Accountability",
        },
    ]

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/dashboard.html",
        context={
            "user": current_user,
            "page_title": "Dashboard Staf Finance",
            "page_subtitle": "Operasional transaksi penggajian bulanan dalam batas jam kerja resmi.",
            "active_menu": "dashboard",
            "stats": stats_cards,
            "upcoming_modules": upcoming_modules,
            "recent_logs": recent_logs,
            "work_hours_info": {
                "start": work_start,
                "end": work_end,
                "current_time": now_wib.strftime("%H:%M WIB"),
            },
            "current_wib": now_wib.strftime("%d %b %Y, %H:%M WIB"),
        },
    )


# ==============================================================================
# TODO TAHAP 2 — ANGGOTA 3 (Branch: feat/finance-payroll)
# Pastikan SEMUA route dilindungi `Depends(require_roles(["finance"]))`,
# menggunakan helper Denying Access (`validate_non_negative_amount`, `ensure_payroll_is_draft`),
# menangani IntegrityError UNIQUE(karyawan_id, periode_bulan), dan mencatat `log_db_event()`.
# ==============================================================================

# TODO [Anggota 3]: GET  /finance/karyawan                     -> Daftar karyawan aktif (read-only)
# TODO [Anggota 3]: GET  /finance/penggajian                   -> Daftar transaksi penggajian & filter periode
# TODO [Anggota 3]: POST /finance/penggajian/create            -> Input draft gaji (cek duplikat periode & nominal >= 0)
# TODO [Anggota 3]: POST /finance/penggajian/{id}/edit         -> Edit draft gaji (tolak jika status == 'final')
# TODO [Anggota 3]: POST /finance/penggajian/{id}/delete       -> Hapus draft gaji (tolak jika status == 'final')
# TODO [Anggota 3]: GET  /finance/penggajian/{id}/slip         -> Halaman cetak rincian slip gaji
