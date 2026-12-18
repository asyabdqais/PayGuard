## Ringkasan Perubahan
<!-- Jelaskan singkat fitur/perbaikan yang dikerjakan di PR ini -->
- 

## Branch & Modul
- [ ] Target branch PR ini adalah **`dev`** (bukan `main`)
- [ ] Hanya mengubah file di area modul sendiri (cek `CONTRIBUTING.md`)

## Checklist Anti-Konflik & Keamanan A5
- [ ] Sudah menjalankan `git pull origin dev` terbaru ke branch ini sebelum membuat PR
- [ ] Tidak ikut meng-commit file lokal (`.env`, `venv/`, `logs/activity.log`, `.vscode/`)
- [ ] Semua route baru memakai `Depends(require_roles([...]))`
- [ ] Semua query SQL memakai Raw SQL berparameter (`:param` via `database.py`), tanpa f-string/concatenation
- [ ] Semua aksi penting dicatat dengan `log_db_event()` ke `audit_logs`
- [ ] Template Jinja2 tidak menggunakan `| safe` untuk input pengguna (Anti-XSS)
- [ ] Sudah diuji berjalan normal di lokal (`uvicorn main:app --reload`)
