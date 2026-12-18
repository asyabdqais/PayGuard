"""
Paket Router PayGuard (`routes/`).

Berisi pemisahan endpoint berdasarkan peran agar mudah dikembangkan secara paralel lewat GitHub:
- `auth_routes.py`     : Autentikasi, Lockout 30 detik, Lock Screen, Logout (Anggota 1)
- `admin_routes.py`    : Dashboard & modul CRUD Admin HRD (Anggota 2)
- `finance_routes.py`  : Dashboard & modul Penggajian Staf Finance (Anggota 3)
- `direktur_routes.py` : Dashboard, Approval Laporan & Audit Trail Direktur (Anggota 3)
"""

from routes.admin_routes import router as admin_router
from routes.auth_routes import router as auth_router
from routes.direktur_routes import router as direktur_router
from routes.finance_routes import router as finance_router

__all__ = [
    "admin_router",
    "auth_router",
    "direktur_router",
    "finance_router",
]
