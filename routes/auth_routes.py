"""
Router Autentikasi & Manajemen Sesi PayGuard (`routes/auth_routes.py`).

Endpoint lengkap Tahap 1:
- GET  /         : Arahkan ke dashboard sesuai role jika sudah login, atau ke /login.
- GET  /login    : Tampilkan halaman login.
- POST /login    : Proses login Bcrypt + proteksi brute-force 3x salah -> /lockout.
- GET  /lockout  : Halaman blokir 30 detik dengan countdown berbasis waktu database.
- GET  /lock     : Kunci layar secara manual (Pilar 3 Limiting Access).
- POST /lock     : Buka kunci layar dengan verifikasi password akun aktif.
- GET/POST /logout : Hapus sesi secara aman dan catat event LOGOUT ke audit_logs.
"""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from security.access_control import get_session_user_for_lock
from security.audit import get_client_ip, log_db_event
from security.auth import (
    authenticate_user,
    check_account_lockout,
    get_dashboard_url,
    get_user_by_id,
    get_user_by_username,
    verify_password,
)

router = APIRouter(tags=["Authentication"])

# Whitelist pesan notifikasi di halaman /login (tidak pernah menampilkan query mentah -> anti-XSS)
LOGIN_MESSAGES: dict[str, tuple[str, str]] = {
    "login_required": ("warning", "Silakan login terlebih dahulu untuk mengakses halaman tersebut."),
    "revoked": (
        "error",
        "Sesi Anda dihentikan otomatis karena akun telah dinonaktifkan oleh Admin HRD.",
    ),
    "logout": ("success", "Anda telah berhasil keluar dari sistem PayGuard."),
    "lockout_ended": ("info", "Masa blokir sementara telah berakhir. Silakan coba login kembali."),
}


@router.get("/", response_class=RedirectResponse)
async def root_redirect(request: Request) -> RedirectResponse:
    """Mengalihkan root URL ke dashboard masing-masing role atau ke halaman login."""
    if request.session.get("user_id"):
        if request.session.get("is_locked"):
            return RedirectResponse(url="/lock", status_code=303)
        return RedirectResponse(
            url=get_dashboard_url(request.session.get("role")),
            status_code=303,
        )
    return RedirectResponse(url="/login", status_code=303)


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, msg: str | None = None):
    """Menampilkan halaman login PayGuard."""
    # Jika sesi masih aktif, arahkan langsung ke layar kunci atau dashboard
    if request.session.get("user_id"):
        if request.session.get("is_locked"):
            return RedirectResponse(url="/lock", status_code=303)
        return RedirectResponse(
            url=get_dashboard_url(request.session.get("role")),
            status_code=303,
        )

    notice_type: str | None = None
    notice_text: str | None = None
    if msg and msg in LOGIN_MESSAGES:
        notice_type, notice_text = LOGIN_MESSAGES[msg]

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "error": notice_text if notice_type == "error" else None,
            "notice_type": notice_type if notice_type != "error" else None,
            "notice_text": notice_text if notice_type != "error" else None,
            "username": "",
        },
    )


@router.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
):
    """Memproses kredensial login dengan Bcrypt dan proteksi brute-force lockout 30 detik."""
    ip_address = get_client_ip(request)
    result = authenticate_user(username=username, password=password, ip_address=ip_address)

    if result["status"] == "locked":
        # Simpan username yang sedang terkunci di session agar /lockout cek sisa waktu dari DB
        request.session["lockout_username"] = result["username"]
        return RedirectResponse(url="/lockout", status_code=303)

    if result["status"] in ("invalid", "inactive"):
        status_code = 403 if result["status"] == "inactive" else 401
        templates = request.app.state.templates
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error": result["message"],
                "notice_type": None,
                "notice_text": None,
                "username": username.strip(),
            },
            status_code=status_code,
        )

    # Autentikasi sukses -> bersihkan sesi lama (mitigasi Session Fixation) dan isi sesi baru
    user = result["user"]
    request.session.clear()
    request.session["user_id"] = int(user["id"])
    request.session["username"] = user["username"]
    request.session["nama_lengkap"] = user["nama_lengkap"]
    request.session["role"] = user["role"]
    request.session["is_locked"] = False
    request.session["last_activity"] = int(time.time())

    return RedirectResponse(url=get_dashboard_url(user["role"]), status_code=303)


@router.get("/lockout", response_class=HTMLResponse)
async def lockout_page(request: Request):
    """
    Menampilkan halaman blokir brute-force beserta hitung mundur 30 detik.
    Sisa waktu selalu dihitung dari kolom `users.locked_until` di database (anti-bypass refresh).
    """
    locked_username = request.session.get("lockout_username")
    if not locked_username:
        return RedirectResponse(url="/login", status_code=303)

    user = get_user_by_username(str(locked_username))
    if user is None:
        request.session.pop("lockout_username", None)
        return RedirectResponse(url="/login", status_code=303)

    remaining_seconds = check_account_lockout(user)
    if remaining_seconds <= 0:
        request.session.pop("lockout_username", None)
        return RedirectResponse(url="/login?msg=lockout_ended", status_code=303)

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="lockout.html",
        context={
            "username": user["username"],
            "remaining_seconds": remaining_seconds,
        },
        status_code=429,
    )


@router.get("/lock", response_class=HTMLResponse)
async def lock_screen_page(
    request: Request,
    current_user: dict = Depends(get_session_user_for_lock),
):
    """Mengunci layar sesi aktif (manual maupun akibat idle timeout)."""
    if not request.session.get("is_locked"):
        request.session["is_locked"] = True
        request.session["lock_reason"] = "manual"
        log_db_event(
            aksi="LOCK_SCREEN",
            tabel_target="users",
            deskripsi=f"Pengguna '{current_user['username']}' mengunci layar secara manual.",
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="lock.html",
        context={
            "user": current_user,
            "lock_reason": request.session.get("lock_reason", "manual"),
            "error": None,
        },
    )


@router.post("/lock", response_class=HTMLResponse)
async def unlock_screen_submit(
    request: Request,
    password: str = Form(""),
    current_user: dict = Depends(get_session_user_for_lock),
):
    """Membuka kembali kunci layar setelah verifikasi Bcrypt password akun yang sedang aktif."""
    db_user = get_user_by_id(int(current_user["id"]))
    if db_user is None or not verify_password(password, db_user["password_hash"]):
        log_db_event(
            aksi="UNLOCK_FAILED",
            tabel_target="users",
            deskripsi=f"Percobaan buka kunci layar gagal (password salah) oleh '{current_user['username']}'.",
            user_id=int(current_user["id"]),
            username=current_user["username"],
            role=current_user["role"],
            request=request,
        )
        templates = request.app.state.templates
        return templates.TemplateResponse(
            request=request,
            name="lock.html",
            context={
                "user": current_user,
                "lock_reason": request.session.get("lock_reason", "manual"),
                "error": "Password salah. Silakan masukkan password akun Anda dengan benar.",
            },
            status_code=401,
        )

    # Password cocok -> buka kunci layar dan reset timer idle
    request.session["is_locked"] = False
    request.session.pop("lock_reason", None)
    request.session["last_activity"] = int(time.time())

    log_db_event(
        aksi="UNLOCK_SCREEN",
        tabel_target="users",
        deskripsi=f"Pengguna '{current_user['username']}' berhasil membuka kunci layar.",
        user_id=int(current_user["id"]),
        username=current_user["username"],
        role=current_user["role"],
        request=request,
    )
    return RedirectResponse(url=get_dashboard_url(current_user["role"]), status_code=303)


def _perform_logout(request: Request) -> RedirectResponse:
    """Helper terpusat untuk mencatat event LOGOUT dan membersihkan session cookie."""
    user_id = request.session.get("user_id")
    username = request.session.get("username")
    role = request.session.get("role")

    if user_id:
        log_db_event(
            aksi="LOGOUT",
            tabel_target="users",
            deskripsi=f"Pengguna '{username}' ({role}) keluar dari sistem.",
            user_id=int(user_id),
            username=username,
            role=role,
            request=request,
        )

    request.session.clear()
    return RedirectResponse(url="/login?msg=logout", status_code=303)


@router.post("/logout", response_class=RedirectResponse)
async def logout_post(request: Request) -> RedirectResponse:
    """Endpoint POST logout (digunakan tombol Keluar pada sidebar & lock screen)."""
    return _perform_logout(request)


@router.get("/logout", response_class=RedirectResponse)
async def logout_get(request: Request) -> RedirectResponse:
    """Endpoint GET logout untuk kemudahan navigasi langsung."""
    return _perform_logout(request)
