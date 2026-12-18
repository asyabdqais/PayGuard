"""
Pilar 2 A5 — Authorization (Role-Based Access Control / RBAC).

Menyediakan dependency factory `require_roles(allowed_roles)` untuk melindungi
setiap route berdasarkan peran (`admin`, `finance`, `direktur`).
Apabila pengguna memaksa mengakses URL milik peran lain, sistem:
  1. Mencatat event `ILLEGAL_ACCESS_403` ke tabel `audit_logs`.
  2. Melempar HTTP 403 (`RoleForbiddenException`) agar ditampilkan halaman custom `errors/403.html`.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from fastapi import Depends, HTTPException, Request

from security.access_control import get_current_active_user
from security.audit import log_db_event


class RoleForbiddenException(HTTPException):
    """Dilempar (403 Forbidden) ketika role pengguna tidak memiliki hak akses ke route tujuan."""

    def __init__(
        self,
        user: dict[str, Any],
        required_roles: list[str],
        attempted_path: str,
    ) -> None:
        self.user = user
        self.required_roles = required_roles
        self.attempted_path = attempted_path
        super().__init__(
            status_code=403,
            detail="Anda tidak memiliki hak akses untuk membuka halaman ini.",
        )


def require_roles(allowed_roles: Sequence[str]) -> Callable[..., dict[str, Any]]:
    """
    Dependency FastAPI untuk memastikan pengguna aktif memiliki salah satu role yang diizinkan.

    Contoh penggunaan di router:
        @router.get("/dashboard")
        async def dashboard(current_user: dict = Depends(require_roles(["admin"]))):
            ...
    """
    allowed_set = tuple(allowed_roles)

    def _role_guard(
        request: Request,
        current_user: dict[str, Any] = Depends(get_current_active_user),
    ) -> dict[str, Any]:
        user_role = current_user.get("role")
        if user_role not in allowed_set:
            attempted_path = str(request.url.path)
            # Pilar 4 Accountability: Rekam percobaan bypass URL lintas role ke database
            log_db_event(
                aksi="ILLEGAL_ACCESS_403",
                tabel_target="route_access",
                deskripsi=(
                    f"Percobaan akses ilegal ke '{attempted_path}' oleh '{current_user['username']}' "
                    f"(role: {user_role}; role diizinkan: {', '.join(allowed_set)})."
                ),
                user_id=int(current_user["id"]),
                username=current_user["username"],
                role=user_role,
                request=request,
            )
            raise RoleForbiddenException(
                user=current_user,
                required_roles=list(allowed_set),
                attempted_path=attempted_path,
            )

        return current_user

    return _role_guard
