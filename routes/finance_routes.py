"""
Router Modul Staf Finance (`routes/finance_routes.py`).

Seluruh endpoint di file ini diproteksi oleh `require_roles(["finance"])`
sekaligus pembatasan jam kerja WIB (`FINANCE_WORK_START_HOUR` s.d. `FINANCE_WORK_END_HOUR`)
yang otomatis dijalankan oleh `security/access_control.py`.

Fitur Modul Staf Finance:
1. Dashboard Finance (`/finance/dashboard`)
2. Daftar Karyawan Read-Only (`/finance/karyawan`)
3. Proses Penggajian Bulanan + 3 Aturan Denying Access (`/finance/penggajian`)
4. Rincian & Cetak Slip Gaji (`/finance/penggajian/{id}/slip`)
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.exc import IntegrityError

from database import execute_query, fetch_all, fetch_one
from security.access_control import (
    ensure_payroll_is_draft,
    get_finance_work_hours,
    validate_non_negative_amount,
)
from security.audit import get_recent_audit_logs, get_wib_now, log_db_event
from security.rbac import require_roles

router = APIRouter(prefix="/finance", tags=["Staf Finance"])

PERIODE_PATTERN = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
ALLOWED_PAYROLL_STATUS = ("draft", "final")
MAX_AMOUNT = Decimal("999999999999.99")


def _set_flash(request: Request, flash_type: str, message: str) -> None:
    """Menyimpan pesan notifikasi sementara pada sesi (aman dari Reflected XSS)."""
    request.session["finance_flash"] = {
        "type": flash_type,
        "text": message,
    }


def _pop_flash(request: Request) -> dict[str, str] | None:
    """Mengambil dan menghapus pesan notifikasi sementara dari sesi."""
    flash = request.session.pop("finance_flash", None)
    if isinstance(flash, dict) and "text" in flash:
        return {
            "type": str(flash.get("type", "info")),
            "text": str(flash.get("text", "")),
        }
    return None


def _parse_decimal_input(raw_value: str, field_name: str) -> Decimal:
    """Mengonversi input string nominal menjadi Decimal valid (bisa negatif untuk dicek Denying Access)."""
    cleaned = (raw_value or "").strip().replace(",", ".")
    if cleaned == "":
        return Decimal("0.00")
    try:
        amount = Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValueError(f"Nominal {field_name} harus berupa angka yang valid.") from exc

    if amount.is_nan() or amount.is_infinite():
        raise ValueError(f"Nominal {field_name} tidak valid.")
    if amount > MAX_AMOUNT:
        raise ValueError(f"Nominal {field_name} melebihi batas maksimum sistem.")
    return amount.quantize(Decimal("0.01"))


def _validate_non_negative_payroll_amounts(
    request: Request,
    current_user: dict[str, Any],
    gaji_pokok: Decimal,
    tunjangan_raw: str,
    potongan_raw: str,
    context_label: str,
) -> tuple[Decimal | None, Decimal | None, Decimal | None, str | None]:
    """
    Menerapkan aturan DENYING ACCESS (Pilar 3):
    Menolak tunjangan < 0, potongan < 0, atau total_gaji < 0, serta mencatatnya ke `audit_logs`.
    """
    try:
        tunjangan_val = _parse_decimal_input(tunjangan_raw, "tunjangan")
        potongan_val = _parse_decimal_input(potongan_raw, "potongan")
    except ValueError as exc:
        return None, None, None, str(exc)

    try:
        validate_non_negative_amount(float(tunjangan_val), "tunjangan")
        if tunjangan_val < Decimal("0"):
            raise ValueError("Nominal tunjangan tidak boleh bernilai negatif.")
        validate_non_negative_amount(float(potongan_val), "potongan")
        if potongan_val < Decimal("0"):
            raise ValueError("Nominal potongan tidak boleh bernilai negatif.")
    except ValueError as exc:
        log_db_event(
            aksi="DENY_NEGATIVE_AMOUNT",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access: Staf Finance '{current_user['username']}' mencoba {context_label} "
                f"dengan nominal negatif (tunjangan={tunjangan_val}, potongan={potongan_val})."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        return (
            None,
            None,
            None,
            f"Akses ditolak (Denying Access): {exc}",
        )

    total_gaji = (gaji_pokok + tunjangan_val - potongan_val).quantize(Decimal("0.01"))
    if total_gaji < Decimal("0"):
        log_db_event(
            aksi="DENY_NEGATIVE_AMOUNT",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access: Staf Finance '{current_user['username']}' mencoba {context_label} "
                f"yang menghasilkan total_gaji negatif (Rp {total_gaji:,.0f}; "
                f"gaji_pokok={gaji_pokok}, tunjangan={tunjangan_val}, potongan={potongan_val})."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        return (
            None,
            None,
            None,
            "Akses ditolak (Denying Access): Total gaji tidak boleh bernilai negatif "
            "(potongan melebihi gaji pokok + tunjangan).",
        )

    return tunjangan_val, potongan_val, total_gaji, None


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
            "ready": True,
        },
        {
            "title": "Proses & Draft Penggajian Bulanan",
            "route": "/finance/penggajian",
            "description": "Input/edit draft gaji dengan validasi anti-duplikat periode, anti-nominal negatif, dan kunci status Final.",
            "owner": "Anggota 3 (feat/finance-payroll)",
            "pillar": "Denying & Limiting Access",
            "ready": True,
        },
        {
            "title": "Rincian & Cetak Slip Gaji",
            "route": "/finance/penggajian",
            "description": "Buka daftar penggajian lalu klik tombol Slip Gaji untuk melihat dan mencetak rincian resmi.",
            "owner": "Anggota 3 (feat/finance-payroll)",
            "pillar": "Accountability",
            "ready": True,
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
# 1. DAFTAR KARYAWAN READ-ONLY (`/finance/karyawan`)
# ==============================================================================
@router.get("/karyawan", response_class=HTMLResponse)
async def finance_karyawan_page(
    request: Request,
    q: str = Query(default=""),
    current_user: dict = Depends(require_roles(["finance"])),
):
    """Menampilkan daftar master karyawan secara read-only untuk referensi penggajian."""
    search_query = q.strip()

    if search_query:
        karyawan_list = fetch_all(
            """
            SELECT id, nip, nama, jabatan, gaji_pokok, no_rekening, status, created_at
            FROM karyawan
            WHERE nip LIKE :q
               OR nama LIKE :q
               OR jabatan LIKE :q
            ORDER BY status ASC, nama ASC
            """,
            {"q": f"%{search_query}%"},
        )
    else:
        karyawan_list = fetch_all(
            """
            SELECT id, nip, nama, jabatan, gaji_pokok, no_rekening, status, created_at
            FROM karyawan
            ORDER BY status ASC, nama ASC
            """
        )

    aktif_count = sum(1 for k in karyawan_list if k.get("status") == "aktif")
    total_gaji_pokok = sum(
        Decimal(str(k.get("gaji_pokok") or 0))
        for k in karyawan_list
        if k.get("status") == "aktif"
    )

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/finance_karyawan.html",
        context={
            "user": current_user,
            "page_title": "Daftar Karyawan (Read-Only)",
            "page_subtitle": "Referensi NIP, jabatan, gaji pokok, dan nomor rekening untuk pemrosesan payroll.",
            "active_menu": "karyawan",
            "karyawan_list": karyawan_list,
            "q": search_query,
            "summary": {
                "displayed": len(karyawan_list),
                "aktif": aktif_count,
                "total_gaji_pokok": total_gaji_pokok,
            },
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )


# ==============================================================================
# 2. PROSES PENGGAJIAN BULANAN (`/finance/penggajian`)
# ==============================================================================
@router.get("/penggajian", response_class=HTMLResponse)
async def finance_penggajian_page(
    request: Request,
    periode: str = Query(default=""),
    status_filter: str = Query(default="", alias="status"),
    edit_id: int | None = Query(default=None),
    current_user: dict = Depends(require_roles(["finance"])),
):
    """
    Menampilkan daftar penggajian bulanan (JOIN `penggajian` & `karyawan`),
    form input/edit draft penggajian, serta tautan lihat/cetak slip gaji.
    """
    selected_periode = periode.strip()
    selected_status = status_filter.strip().lower()
    if selected_status not in ALLOWED_PAYROLL_STATUS:
        selected_status = ""

    # Jika pengguna mengakses ?edit_id=... pada data berstatus FINAL, tolak dengan Denying Access
    edit_payroll = None
    if edit_id is not None:
        edit_payroll = fetch_one(
            """
            SELECT p.id, p.karyawan_id, p.periode_bulan, p.gaji_pokok,
                   p.tunjangan, p.potongan, p.total_gaji, p.status,
                   k.nip, k.nama AS nama_karyawan, k.jabatan
            FROM penggajian p
            INNER JOIN karyawan k ON k.id = p.karyawan_id
            WHERE p.id = :id
            """,
            {"id": edit_id},
        )
        if edit_payroll is None:
            _set_flash(request, "error", "Data penggajian yang ingin diedit tidak ditemukan.")
            return RedirectResponse(url="/finance/penggajian", status_code=303)

        try:
            ensure_payroll_is_draft(str(edit_payroll["status"]))
        except PermissionError as exc:
            log_db_event(
                aksi="DENY_EDIT_FINAL_PAYROLL",
                tabel_target="penggajian",
                deskripsi=(
                    f"Denying Access: Staf Finance '{current_user['username']}' mencoba membuka form edit "
                    f"slip gaji #{edit_id} ({edit_payroll['nama_karyawan']}, periode {edit_payroll['periode_bulan']}) "
                    f"yang sudah berstatus FINAL."
                ),
                user_id=int(current_user["id"]),
                username=current_user["username"],
                role=current_user["role"],
                request=request,
            )
            _set_flash(request, "error", f"Akses ditolak (Denying Access): {exc}")
            return RedirectResponse(url="/finance/penggajian", status_code=303)

    # Susun filter query secara aman (semua nilai melalui parameter :param)
    where_clauses: list[str] = []
    params: dict[str, Any] = {}
    if selected_periode:
        where_clauses.append("p.periode_bulan = :periode")
        params["periode"] = selected_periode
    if selected_status:
        where_clauses.append("p.status = :status")
        params["status"] = selected_status

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

    payroll_list = fetch_all(
        f"""
        SELECT
            p.id, p.karyawan_id, p.periode_bulan,
            p.gaji_pokok, p.tunjangan, p.potongan, p.total_gaji,
            p.status, p.diproses_oleh, p.disetujui_oleh, p.created_at,
            k.nip, k.nama AS nama_karyawan, k.jabatan, k.no_rekening,
            u_proc.nama_lengkap AS diproses_nama,
            u_app.nama_lengkap AS disetujui_nama
        FROM penggajian p
        INNER JOIN karyawan k ON k.id = p.karyawan_id
        LEFT JOIN users u_proc ON u_proc.id = p.diproses_oleh
        LEFT JOIN users u_app ON u_app.id = p.disetujui_oleh
        {where_sql}
        ORDER BY p.periode_bulan DESC, p.id DESC
        """,
        params,
    )

    # Daftar karyawan aktif untuk pilihan dropdown form input/edit
    active_karyawan = fetch_all(
        """
        SELECT id, nip, nama, jabatan, gaji_pokok
        FROM karyawan
        WHERE status = :status
        ORDER BY nama ASC
        """,
        {"status": "aktif"},
    )

    # Jika sedang mengedit draft milik karyawan yang kini berstatus nonaktif, tetap tampilkan di dropdown
    if edit_payroll is not None:
        active_ids = {int(k["id"]) for k in active_karyawan}
        if int(edit_payroll["karyawan_id"]) not in active_ids:
            extra_karyawan = fetch_one(
                """
                SELECT id, nip, nama, jabatan, gaji_pokok
                FROM karyawan
                WHERE id = :id
                """,
                {"id": int(edit_payroll["karyawan_id"])},
            )
            if extra_karyawan is not None:
                active_karyawan.append(extra_karyawan)

    periode_rows = fetch_all(
        """
        SELECT DISTINCT periode_bulan
        FROM penggajian
        ORDER BY periode_bulan DESC
        """
    )
    periode_options = [str(r["periode_bulan"]) for r in periode_rows if r.get("periode_bulan")]

    draft_count = sum(1 for item in payroll_list if item.get("status") == "draft")
    final_count = sum(1 for item in payroll_list if item.get("status") == "final")
    total_nominal = sum(Decimal(str(item.get("total_gaji") or 0)) for item in payroll_list)

    now_wib = get_wib_now()
    work_start, work_end = get_finance_work_hours()

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/finance_penggajian.html",
        context={
            "user": current_user,
            "page_title": "Proses Penggajian Bulanan",
            "page_subtitle": "Kelola draft gaji karyawan dengan proteksi Denying Access (Anti-Duplikat, Anti-Negatif, Kunci Final).",
            "active_menu": "penggajian",
            "payroll_list": payroll_list,
            "active_karyawan": active_karyawan,
            "periode_options": periode_options,
            "selected_periode": selected_periode,
            "selected_status": selected_status,
            "edit_payroll": edit_payroll,
            "default_periode": now_wib.strftime("%Y-%m"),
            "summary": {
                "total_rows": len(payroll_list),
                "draft": draft_count,
                "final": final_count,
                "total_nominal": total_nominal,
            },
            "work_hours_info": {
                "start": work_start,
                "end": work_end,
            },
            "flash": _pop_flash(request),
            "current_wib": now_wib.strftime("%d %b %Y, %H:%M WIB"),
        },
    )


@router.post("/penggajian/create", response_class=RedirectResponse)
async def finance_create_penggajian(
    request: Request,
    karyawan_id: str = Form(""),
    periode_bulan: str = Form(""),
    tunjangan: str = Form("0"),
    potongan: str = Form("0"),
    current_user: dict = Depends(require_roles(["finance"])),
):
    """
    Membuat draft penggajian baru.
    Menerapkan Denying Access:
    - Menolak duplikat (karyawan_id, periode_bulan)
    - Menolak tunjangan < 0, potongan < 0, atau total_gaji < 0
    - Mengambil gaji_pokok langsung dari tabel karyawan (server-side)
    """
    clean_periode = periode_bulan.strip()
    try:
        emp_id = int(karyawan_id.strip())
    except ValueError:
        _set_flash(request, "error", "Silakan pilih karyawan aktif yang valid.")
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    if not PERIODE_PATTERN.match(clean_periode):
        _set_flash(
            request,
            "error",
            "Format periode bulan tidak valid. Gunakan format YYYY-MM (contoh: 2026-12).",
        )
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    # Ambil data karyawan & gaji_pokok langsung dari database
    karyawan = fetch_one(
        """
        SELECT id, nip, nama, jabatan, gaji_pokok, status
        FROM karyawan
        WHERE id = :id
        """,
        {"id": emp_id},
    )
    if karyawan is None:
        _set_flash(request, "error", "Data karyawan tidak ditemukan.")
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    if str(karyawan["status"]) != "aktif":
        _set_flash(
            request,
            "error",
            f"Karyawan '{karyawan['nama']}' berstatus nonaktif sehingga tidak dapat diproses penggajiannya.",
        )
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    gaji_pokok = Decimal(str(karyawan["gaji_pokok"])).quantize(Decimal("0.01"))

    # Aturan Denying Access #2: Tolak tunjangan < 0, potongan < 0, atau total_gaji < 0
    tunjangan_val, potongan_val, total_gaji, err_msg = _validate_non_negative_payroll_amounts(
        request=request,
        current_user=current_user,
        gaji_pokok=gaji_pokok,
        tunjangan_raw=tunjangan,
        potongan_raw=potongan,
        context_label=f"input gaji '{karyawan['nama']}' periode {clean_periode}",
    )
    if err_msg is not None or tunjangan_val is None or potongan_val is None or total_gaji is None:
        _set_flash(request, "error", err_msg or "Nominal penggajian tidak valid.")
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    # Aturan Denying Access #1: Tolak kombinasi duplikat (karyawan_id, periode_bulan)
    duplicate = fetch_one(
        """
        SELECT id, status
        FROM penggajian
        WHERE karyawan_id = :karyawan_id AND periode_bulan = :periode_bulan
        """,
        {"karyawan_id": emp_id, "periode_bulan": clean_periode},
    )
    if duplicate is not None:
        log_db_event(
            aksi="DENY_DUPLICATE_PAYROLL",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access: Staf Finance '{current_user['username']}' mencoba menginput "
                f"gaji ganda untuk karyawan '{karyawan['nama']}' (NIP: {karyawan['nip']}) "
                f"pada periode {clean_periode} (sudah ada pada ID #{duplicate['id']})."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(
            request,
            "error",
            f"Akses ditolak (Denying Access): Gaji untuk '{karyawan['nama']}' pada periode "
            f"{clean_periode} sudah pernah diinput.",
        )
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    try:
        new_id = execute_query(
            """
            INSERT INTO penggajian
                (karyawan_id, periode_bulan, gaji_pokok, tunjangan, potongan, total_gaji,
                 status, diproses_oleh, disetujui_oleh)
            VALUES
                (:karyawan_id, :periode_bulan, :gaji_pokok, :tunjangan, :potongan, :total_gaji,
                 :status, :diproses_oleh, NULL)
            """,
            {
                "karyawan_id": emp_id,
                "periode_bulan": clean_periode,
                "gaji_pokok": gaji_pokok,
                "tunjangan": tunjangan_val,
                "potongan": potongan_val,
                "total_gaji": total_gaji,
                "status": "draft",
                "diproses_oleh": int(current_user["id"]),
            },
        )
    except IntegrityError:
        log_db_event(
            aksi="DENY_DUPLICATE_PAYROLL",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access (DB UNIQUE): Duplikasi penggajian untuk karyawan '{karyawan['nama']}' "
                f"pada periode {clean_periode} oleh '{current_user['username']}'."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(
            request,
            "error",
            f"Akses ditolak (Denying Access): Penggajian '{karyawan['nama']}' periode {clean_periode} sudah terdaftar.",
        )
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    log_db_event(
        aksi="CREATE_PAYROLL",
        tabel_target="penggajian",
        deskripsi=(
            f"Staf Finance '{current_user['username']}' membuat draft gaji #{new_id} untuk "
            f"'{karyawan['nama']}' (NIP: {karyawan['nip']}, periode: {clean_periode}, "
            f"gaji pokok: Rp {gaji_pokok:,.0f}, tunjangan: Rp {tunjangan_val:,.0f}, "
            f"potongan: Rp {potongan_val:,.0f}, total: Rp {total_gaji:,.0f})."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(
        request,
        "success",
        f"Draft penggajian '{karyawan['nama']}' periode {clean_periode} berhasil disimpan.",
    )
    return RedirectResponse(url="/finance/penggajian", status_code=303)


@router.post("/penggajian/{payroll_id}/edit", response_class=RedirectResponse)
async def finance_edit_penggajian(
    payroll_id: int,
    request: Request,
    karyawan_id: str = Form(""),
    periode_bulan: str = Form(""),
    tunjangan: str = Form("0"),
    potongan: str = Form("0"),
    current_user: dict = Depends(require_roles(["finance"])),
):
    """
    Memperbarui draft penggajian.
    Menolak perubahan jika status sudah `final`, nominal negatif, atau periode duplikat.
    """
    existing = fetch_one(
        """
        SELECT p.id, p.karyawan_id, p.periode_bulan, p.status,
               k.nip, k.nama AS nama_karyawan
        FROM penggajian p
        INNER JOIN karyawan k ON k.id = p.karyawan_id
        WHERE p.id = :id
        """,
        {"id": payroll_id},
    )
    if existing is None:
        _set_flash(request, "error", "Data penggajian tidak ditemukan.")
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    # Aturan Denying Access #3: Tolak edit apabila status sudah FINAL
    try:
        ensure_payroll_is_draft(str(existing["status"]))
    except PermissionError as exc:
        log_db_event(
            aksi="DENY_EDIT_FINAL_PAYROLL",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access: Staf Finance '{current_user['username']}' mencoba mengubah "
                f"slip gaji #{payroll_id} ({existing['nama_karyawan']}, periode {existing['periode_bulan']}) "
                f"yang sudah berstatus FINAL."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(request, "error", f"Akses ditolak (Denying Access): {exc}")
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    clean_periode = periode_bulan.strip()
    try:
        emp_id = int(karyawan_id.strip())
    except ValueError:
        _set_flash(request, "error", "Karyawan tidak valid.")
        return RedirectResponse(url=f"/finance/penggajian?edit_id={payroll_id}", status_code=303)

    if not PERIODE_PATTERN.match(clean_periode):
        _set_flash(
            request,
            "error",
            "Format periode bulan tidak valid. Gunakan format YYYY-MM (contoh: 2026-12).",
        )
        return RedirectResponse(url=f"/finance/penggajian?edit_id={payroll_id}", status_code=303)

    karyawan = fetch_one(
        """
        SELECT id, nip, nama, jabatan, gaji_pokok, status
        FROM karyawan
        WHERE id = :id
        """,
        {"id": emp_id},
    )
    if karyawan is None:
        _set_flash(request, "error", "Data karyawan tidak ditemukan.")
        return RedirectResponse(url=f"/finance/penggajian?edit_id={payroll_id}", status_code=303)

    # Jika mengganti ke karyawan lain, wajib karyawan tersebut berstatus aktif
    if emp_id != int(existing["karyawan_id"]) and str(karyawan["status"]) != "aktif":
        _set_flash(
            request,
            "error",
            f"Karyawan '{karyawan['nama']}' berstatus nonaktif sehingga tidak dapat dipilih.",
        )
        return RedirectResponse(url=f"/finance/penggajian?edit_id={payroll_id}", status_code=303)

    gaji_pokok = Decimal(str(karyawan["gaji_pokok"])).quantize(Decimal("0.01"))

    # Aturan Denying Access #2: Tolak tunjangan < 0, potongan < 0, atau total_gaji < 0
    tunjangan_val, potongan_val, total_gaji, err_msg = _validate_non_negative_payroll_amounts(
        request=request,
        current_user=current_user,
        gaji_pokok=gaji_pokok,
        tunjangan_raw=tunjangan,
        potongan_raw=potongan,
        context_label=f"edit draft gaji #{payroll_id} ({karyawan['nama']}, periode {clean_periode})",
    )
    if err_msg is not None or tunjangan_val is None or potongan_val is None or total_gaji is None:
        _set_flash(request, "error", err_msg or "Nominal penggajian tidak valid.")
        return RedirectResponse(url=f"/finance/penggajian?edit_id={payroll_id}", status_code=303)

    # Aturan Denying Access #1: Tolak kombinasi duplikat (karyawan_id, periode_bulan)
    duplicate = fetch_one(
        """
        SELECT id
        FROM penggajian
        WHERE karyawan_id = :karyawan_id
          AND periode_bulan = :periode_bulan
          AND id != :id
        """,
        {"karyawan_id": emp_id, "periode_bulan": clean_periode, "id": payroll_id},
    )
    if duplicate is not None:
        log_db_event(
            aksi="DENY_DUPLICATE_PAYROLL",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access: Staf Finance '{current_user['username']}' mencoba mengubah draft #{payroll_id} "
                f"menjadi duplikat ({karyawan['nama']}, periode {clean_periode}; bentrok dengan ID #{duplicate['id']})."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(
            request,
            "error",
            f"Akses ditolak (Denying Access): Penggajian untuk '{karyawan['nama']}' pada periode "
            f"{clean_periode} sudah terdaftar.",
        )
        return RedirectResponse(url=f"/finance/penggajian?edit_id={payroll_id}", status_code=303)

    try:
        affected = execute_query(
            """
            UPDATE penggajian
            SET karyawan_id = :karyawan_id,
                periode_bulan = :periode_bulan,
                gaji_pokok = :gaji_pokok,
                tunjangan = :tunjangan,
                potongan = :potongan,
                total_gaji = :total_gaji,
                diproses_oleh = :diproses_oleh
            WHERE id = :id AND status = 'draft'
            """,
            {
                "karyawan_id": emp_id,
                "periode_bulan": clean_periode,
                "gaji_pokok": gaji_pokok,
                "tunjangan": tunjangan_val,
                "potongan": potongan_val,
                "total_gaji": total_gaji,
                "diproses_oleh": int(current_user["id"]),
                "id": payroll_id,
            },
        )
    except IntegrityError:
        log_db_event(
            aksi="DENY_DUPLICATE_PAYROLL",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access (DB UNIQUE): Bentrok periode saat edit draft #{payroll_id} "
                f"({karyawan['nama']}, periode {clean_periode}) oleh '{current_user['username']}'."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(
            request,
            "error",
            f"Akses ditolak (Denying Access): Penggajian '{karyawan['nama']}' periode {clean_periode} sudah ada.",
        )
        return RedirectResponse(url=f"/finance/penggajian?edit_id={payroll_id}", status_code=303)

    if affected == 0:
        _set_flash(
            request,
            "error",
            "Perubahan dibatalkan: slip gaji tidak ditemukan atau baru saja disahkan menjadi FINAL.",
        )
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    log_db_event(
        aksi="UPDATE_PAYROLL",
        tabel_target="penggajian",
        deskripsi=(
            f"Staf Finance '{current_user['username']}' memperbarui draft gaji #{payroll_id} "
            f"('{karyawan['nama']}', periode: {clean_periode}, gaji pokok: Rp {gaji_pokok:,.0f}, "
            f"tunjangan: Rp {tunjangan_val:,.0f}, potongan: Rp {potongan_val:,.0f}, "
            f"total: Rp {total_gaji:,.0f})."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(
        request,
        "success",
        f"Draft penggajian #{payroll_id} ('{karyawan['nama']}', {clean_periode}) berhasil diperbarui.",
    )
    return RedirectResponse(url="/finance/penggajian", status_code=303)


@router.post("/penggajian/{payroll_id}/delete", response_class=RedirectResponse)
async def finance_delete_penggajian(
    payroll_id: int,
    request: Request,
    current_user: dict = Depends(require_roles(["finance"])),
):
    """
    Menghapus draft penggajian.
    Aturan Denying Access #3: Menolak penghapusan apabila status sudah `final`.
    """
    existing = fetch_one(
        """
        SELECT p.id, p.periode_bulan, p.total_gaji, p.status,
               k.nip, k.nama AS nama_karyawan
        FROM penggajian p
        INNER JOIN karyawan k ON k.id = p.karyawan_id
        WHERE p.id = :id
        """,
        {"id": payroll_id},
    )
    if existing is None:
        _set_flash(request, "error", "Data penggajian tidak ditemukan.")
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    # Aturan Denying Access #3: Tolak hapus apabila status sudah FINAL
    try:
        ensure_payroll_is_draft(str(existing["status"]))
    except PermissionError as exc:
        log_db_event(
            aksi="DENY_DELETE_FINAL_PAYROLL",
            tabel_target="penggajian",
            deskripsi=(
                f"Denying Access: Staf Finance '{current_user['username']}' mencoba menghapus "
                f"slip gaji #{payroll_id} ({existing['nama_karyawan']}, periode {existing['periode_bulan']}) "
                f"yang sudah berstatus FINAL."
            ),
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        _set_flash(request, "error", f"Akses ditolak (Denying Access): {exc}")
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    affected = execute_query(
        """
        DELETE FROM penggajian
        WHERE id = :id AND status = 'draft'
        """,
        {"id": payroll_id},
    )
    if affected == 0:
        _set_flash(
            request,
            "error",
            "Penghapusan dibatalkan: slip gaji mungkin baru saja disahkan menjadi FINAL.",
        )
        return RedirectResponse(url="/finance/penggajian", status_code=303)

    log_db_event(
        aksi="DELETE_PAYROLL",
        tabel_target="penggajian",
        deskripsi=(
            f"Staf Finance '{current_user['username']}' menghapus draft gaji #{payroll_id} "
            f"milik '{existing['nama_karyawan']}' (NIP: {existing['nip']}, "
            f"periode: {existing['periode_bulan']}, total: Rp {float(existing['total_gaji']):,.0f})."
        ),
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )

    _set_flash(
        request,
        "success",
        f"Draft penggajian #{payroll_id} ('{existing['nama_karyawan']}', {existing['periode_bulan']}) berhasil dihapus.",
    )
    return RedirectResponse(url="/finance/penggajian", status_code=303)


# ==============================================================================
# 3. RINCIAN & CETAK SLIP GAJI (`/finance/penggajian/{id}/slip`)
# ==============================================================================
@router.get("/penggajian/{payroll_id}/slip", response_class=HTMLResponse)
async def finance_slip_gaji_page(
    payroll_id: int,
    request: Request,
    current_user: dict = Depends(require_roles(["finance"])),
):
    """Menampilkan halaman rincian slip gaji resmi siap cetak untuk satu transaksi penggajian."""
    slip = fetch_one(
        """
        SELECT
            p.id, p.karyawan_id, p.periode_bulan,
            p.gaji_pokok, p.tunjangan, p.potongan, p.total_gaji,
            p.status, p.created_at,
            k.nip, k.nama AS nama_karyawan, k.jabatan, k.no_rekening,
            u_proc.nama_lengkap AS diproses_nama,
            u_proc.username AS diproses_username,
            u_app.nama_lengkap AS disetujui_nama,
            u_app.username AS disetujui_username
        FROM penggajian p
        INNER JOIN karyawan k ON k.id = p.karyawan_id
        LEFT JOIN users u_proc ON u_proc.id = p.diproses_oleh
        LEFT JOIN users u_app ON u_app.id = p.disetujui_oleh
        WHERE p.id = :id
        """,
        {"id": payroll_id},
    )
    if slip is None:
        raise HTTPException(status_code=404, detail="Slip gaji tidak ditemukan.")

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="pages/finance_slip.html",
        context={
            "user": current_user,
            "page_title": f"Slip Gaji #{slip['id']} — {slip['periode_bulan']}",
            "page_subtitle": f"Rincian pembayaran gaji karyawan {slip['nama_karyawan']} ({slip['nip']}).",
            "active_menu": "penggajian",
            "slip": slip,
            "current_wib": get_wib_now().strftime("%d %b %Y, %H:%M WIB"),
        },
    )
