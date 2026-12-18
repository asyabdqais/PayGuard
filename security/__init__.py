"""
Paket Keamanan Informasi A5 PayGuard (`security/`).

Terisolasi menjadi 4 modul utama agar mudah diaudit dan dijelaskan saat wawancara individu:
- `security/auth.py`           : Pilar 1 (Authentication — Bcrypt & Brute-Force Lockout 30 detik)
- `security/rbac.py`           : Pilar 2 (Authorization — RBAC `require_roles` & log `ILLEGAL_ACCESS_403`)
- `security/access_control.py` : Pilar 3 (Access Control — Login, Revoking real-time, Lock Screen, Jam Kerja)
- `security/audit.py`          : Pilar 4 (Accountability — Dual Logging DB `audit_logs` & `logs/activity.log`)
"""

from security.access_control import (
    AuthRequiredException,
    ScreenLockedException,
    WorkingHoursDeniedException,
    ensure_payroll_is_draft,
    get_current_active_user,
    get_finance_work_hours,
    get_idle_timeout_seconds,
    get_session_user_for_lock,
    validate_non_negative_amount,
)
from security.audit import (
    get_client_ip,
    get_recent_audit_logs,
    get_wib_now,
    log_db_event,
    log_file_activity,
)
from security.auth import (
    authenticate_user,
    check_account_lockout,
    get_dashboard_url,
    get_user_by_id,
    get_user_by_username,
    hash_password,
    verify_password,
)
from security.rbac import RoleForbiddenException, require_roles

__all__ = [
    "AuthRequiredException",
    "RoleForbiddenException",
    "ScreenLockedException",
    "WorkingHoursDeniedException",
    "authenticate_user",
    "check_account_lockout",
    "ensure_payroll_is_draft",
    "get_client_ip",
    "get_current_active_user",
    "get_dashboard_url",
    "get_finance_work_hours",
    "get_idle_timeout_seconds",
    "get_recent_audit_logs",
    "get_session_user_for_lock",
    "get_user_by_id",
    "get_user_by_username",
    "get_wib_now",
    "hash_password",
    "log_db_event",
    "log_file_activity",
    "require_roles",
    "validate_non_negative_amount",
    "verify_password",
]
