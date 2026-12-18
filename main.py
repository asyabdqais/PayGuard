"""
Entrypoint Utama Aplikasi Web PayGuard (FastAPI + Jinja2 + Keamanan Informasi A5).

Fitur keamanan terpusat pada `main.py`:
1. Menonaktifkan endpoint dokumentasi publik (`/docs`, `/redoc`, `/openapi.json`).
2. `SessionMiddleware` dengan Signed Cookie (`HttpOnly`, `SameSite=Lax`, `SECRET_KEY` dari `.env`).
3. HTTP Middleware untuk menyisipkan Security Headers (`X-Content-Type-Options`, `X-Frame-Options`,
   `Referrer-Policy`) dan mencatat seluruh request ke `logs/activity.log`.
4. Custom Exception Handlers untuk:
   - 401 (belum login / sesi dicabut Revoking Access -> redirect `/login`)
   - 403 Role (akses lintas role ilegal -> `errors/403.html` auto-redirect 5 detik)
   - 403 Jam Kerja (khusus Finance di luar jam kerja -> `errors/403_jam_kerja.html`)
   - 404 (URL tidak valid / akses file sensitif -> `errors/404.html`)
   - 423 (Layar terkunci manual / idle timeout -> redirect `/lock`)
"""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from routes import admin_router, auth_router, direktur_router, finance_router
from security.access_control import (
    AuthRequiredException,
    ScreenLockedException,
    WorkingHoursDeniedException,
)
from security.audit import get_client_ip, log_file_activity
from security.auth import get_dashboard_url
from security.rbac import RoleForbiddenException

# Muat variabel konfigurasi dari file .env
load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

SECRET_KEY = os.getenv("SECRET_KEY", "payguard-dev-secret-key-harap-ganti-di-file-env-32char")
SESSION_HTTPS_ONLY = os.getenv("SESSION_HTTPS_ONLY", "false").strip().lower() == "true"

# ----------------------------------------------------------------------------
# Inisialisasi Aplikasi FastAPI (Nonaktifkan /docs, /redoc, & /openapi.json)
# ----------------------------------------------------------------------------
app = FastAPI(
    title="PayGuard — Sistem Penggajian A5",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Hanya folder static/ yang diekspos secara publik (file lain seperti .env & security/* ditolak 404)
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Konfigurasi Jinja2 Templates (autoescape aktif secara default -> Anti-XSS)
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def _format_rupiah(value: Any) -> str:
    """Filter Jinja2 untuk memformat angka menjadi mata uang Rupiah."""
    try:
        amount = float(value or 0)
    except (ValueError, TypeError):
        amount = 0.0
    return f"Rp {amount:,.0f}".replace(",", ".")


def _format_datetime(value: Any) -> str:
    """Filter Jinja2 untuk memformat datetime MySQL menjadi tampilan rapi."""
    if value is None:
        return "-"
    if isinstance(value, datetime):
        return value.strftime("%d/%m/%Y %H:%M:%S")
    return str(value)


templates.env.filters["rupiah"] = _format_rupiah
templates.env.filters["dt_wib"] = _format_datetime

# Simpan instance templates di app.state agar dapat diakses seluruh router tanpa circular import
app.state.templates = templates


# ----------------------------------------------------------------------------
# HTTP Middleware: Security Headers (Pilar 5) & File Activity Logging (Pilar 4)
# Catatan urutan Starlette (LIFO): Middleware ini didaftarkan SEBELUM SessionMiddleware
# agar SessionMiddleware membungkus di sisi paling luar sehingga `request.scope["session"]`
# sudah tersedia saat middleware ini berjalan.
# ----------------------------------------------------------------------------
@app.middleware("http")
async def security_headers_and_activity_log_middleware(request: Request, call_next):
    session_before = dict(request.scope.get("session", {}))

    response = await call_next(request)

    # Pilar 5 Auditing — Wajib menyisipkan Security Headers pada seluruh response
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    # Cegah browser menyimpan cache halaman sensitif (agar tombol Back pasca logout aman)
    if not request.url.path.startswith("/static"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"

    # Ambil identitas pengguna dari session (dukung transisi login & logout secara akurat)
    session_after = dict(request.scope.get("session", {}))
    username = session_after.get("username") or session_before.get("username") or "anonymous"
    role = session_after.get("role") or session_before.get("role") or "guest"

    # Pilar 4 Accountability — Catat seluruh HTTP request ke file logs/activity.log
    log_file_activity(
        user=str(username),
        role=str(role),
        ip=get_client_ip(request),
        method=request.method,
        status=response.status_code,
        referer=request.headers.get("referer"),
        url=str(request.url),
        user_agent=request.headers.get("user-agent"),
    )

    return response


# Pilar 1 Authentication — Signed Session Cookie (Starlette SessionMiddleware otomatis menyertakan HttpOnly)
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="payguard_session",
    max_age=60 * 60 * 8,  # 8 jam
    same_site="lax",
    https_only=SESSION_HTTPS_ONLY,
)


# ----------------------------------------------------------------------------
# Custom Exception Handlers (401, 403 Role, 403 Jam Kerja, 404, 423 Lock)
# ----------------------------------------------------------------------------
@app.exception_handler(AuthRequiredException)
async def auth_required_handler(request: Request, exc: AuthRequiredException) -> RedirectResponse:
    """Handler 401: Arahkan pengguna yang belum login atau baru di-revoke ke halaman /login."""
    reason = exc.reason if exc.reason in ("login_required", "revoked") else "login_required"
    return RedirectResponse(url=f"/login?msg={reason}", status_code=303)


@app.exception_handler(ScreenLockedException)
async def screen_locked_handler(request: Request, exc: ScreenLockedException) -> RedirectResponse:
    """Handler 423 Locked: Arahkan sesi yang terkunci (manual / idle) ke halaman /lock."""
    return RedirectResponse(url="/lock", status_code=303)


@app.exception_handler(RoleForbiddenException)
async def role_forbidden_handler(request: Request, exc: RoleForbiddenException) -> HTMLResponse:
    """Handler 403 Role: Tampilkan halaman errors/403.html dengan auto-redirect 5 detik ke dashboard."""
    dashboard_url = get_dashboard_url(exc.user.get("role"))
    return templates.TemplateResponse(
        request=request,
        name="errors/403.html",
        context={
            "user": exc.user,
            "attempted_path": exc.attempted_path,
            "required_roles": exc.required_roles,
            "dashboard_url": dashboard_url,
        },
        status_code=403,
    )


@app.exception_handler(WorkingHoursDeniedException)
async def working_hours_denied_handler(
    request: Request,
    exc: WorkingHoursDeniedException,
) -> HTMLResponse:
    """Handler 403 Jam Kerja: Tampilkan errors/403_jam_kerja.html khusus untuk role Finance."""
    return templates.TemplateResponse(
        request=request,
        name="errors/403_jam_kerja.html",
        context={
            "user": exc.user,
            "work_start": exc.work_start,
            "work_end": exc.work_end,
            "current_time": exc.current_time_str,
        },
        status_code=403,
    )


@app.exception_handler(StarletteHTTPException)
async def generic_http_exception_handler(request: Request, exc: StarletteHTTPException):
    """Handler umum untuk HTTP 404 (URL tidak valid / file sensitif) dan fallback 401/403/423."""
    if exc.status_code == 404:
        role = request.scope.get("session", {}).get("role")
        home_url = get_dashboard_url(role) if role else "/login"
        return templates.TemplateResponse(
            request=request,
            name="errors/404.html",
            context={
                "requested_path": str(request.url.path),
                "home_url": home_url,
            },
            status_code=404,
        )

    if exc.status_code == 401:
        return RedirectResponse(url="/login?msg=login_required", status_code=303)

    if exc.status_code == 423:
        return RedirectResponse(url="/lock", status_code=303)

    if exc.status_code == 403:
        session_data = request.scope.get("session", {})
        role = session_data.get("role")
        return templates.TemplateResponse(
            request=request,
            name="errors/403.html",
            context={
                "user": {
                    "username": session_data.get("username", "anonymous"),
                    "nama_lengkap": session_data.get("nama_lengkap", "Pengguna"),
                    "role": role or "guest",
                },
                "attempted_path": str(request.url.path),
                "required_roles": [],
                "dashboard_url": get_dashboard_url(role),
            },
            status_code=403,
        )

    # Fallback aman untuk kode HTTP lain (tidak membocorkan detail internal server)
    return templates.TemplateResponse(
        request=request,
        name="errors/404.html",
        context={
            "requested_path": str(request.url.path),
            "home_url": "/",
        },
        status_code=exc.status_code,
    )


# ----------------------------------------------------------------------------
# Registrasi Seluruh Router Aplikasi
# ----------------------------------------------------------------------------
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(finance_router)
app.include_router(direktur_router)
