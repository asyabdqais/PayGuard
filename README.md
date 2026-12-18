# PayGuard — Sistem Penggajian Karyawan Berbasis Keamanan Informasi A5

**PayGuard** adalah aplikasi web Sistem Penggajian (*Payroll Management System*) berbasis **FastAPI + Jinja2 + Tailwind CSS (Poppins) + MySQL (XAMPP)** dengan pendekatan **Zero ORM (100% Raw SQL Berparameter)** dan penerapan penuh **5 Pilar Keamanan Informasi (A5)**:

1. **Authentication** (`security/auth.py`): Bcrypt hashing + salt otomatis, Signed HttpOnly Session Cookie, serta proteksi brute-force 3x salah password → lockout 30 detik berbasis database.
2. **Authorization** (`security/rbac.py` & `main.py`): Server-side RBAC guard (`require_roles`), halaman custom error `403` (auto-redirect 5 detik) dan `404`, serta penonaktifan `/docs` dan `/redoc`.
3. **Access Control** (`security/access_control.py`): Allowing, Denying, Limiting (pembatasan jam kerja khusus Finance + Lock Screen manual & idle timeout), dan Revoking Access (pengecekan `is_active` real-time ke database di setiap request).
4. **Accountability** (`security/audit.py` & `main.py`): Dual Logging ke tabel `audit_logs` di MySQL dan file teks `logs/activity.log`.
5. **Auditing**: Anti-SQL Injection (`SQLAlchemy text()` dengan `:param`), Anti-XSS (auto-escape Jinja2 tanpa `| safe`), dan Security Headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).

---

## Struktur Proyek

```text
payguard/
├── main.py                     # Entrypoint FastAPI, middleware security headers & logging, exception handlers
├── database.py                 # Koneksi MySQL (PyMySQL) + helper Raw SQL text() berparameter
├── database.sql                # Skema database db_penggajian + 4 data contoh karyawan
├── seed_users.py               # Seeder 3 akun default (admin, finance, direktur) dengan hash Bcrypt asli
├── requirements.txt            # Daftar dependensi Python
├── .env.example                # Template konfigurasi environment
├── .gitignore                  # Daftar file yang diabaikan Git
├── .gitattributes              # Normalisasi line ending LF/CRLF lintas laptop
├── .editorconfig               # Standar indentasi & encoding editor
├── CONTRIBUTING.md             # Panduan kolaborasi Git & peta file anti-konflik
├── .github/
│   └── PULL_REQUEST_TEMPLATE.md # Checklist PR anti-konflik & keamanan A5
├── logs/
│   └── .gitkeep                # Folder output logs/activity.log
├── static/
│   └── .gitkeep                # Aset statis publik (CSS/JS/gambar bila diperlukan)
├── security/                   # Modul inti 5 Pilar Keamanan A5 (terisolasi untuk wawancara)
│   ├── __init__.py
│   ├── auth.py                 # Pilar 1: Bcrypt & Brute-Force Lockout 30 detik
│   ├── rbac.py                 # Pilar 2: Role-Based Access Control + log ILLEGAL_ACCESS_403
│   ├── access_control.py       # Pilar 3: Login, Revoke real-time, Lock Screen/Idle, Jam Kerja Finance
│   └── audit.py                # Pilar 4: Dual Logging (DB audit_logs & file logs/activity.log)
├── routes/                     # Router per peran (Tahap 1: Auth lengkap + Dashboard skeleton & TODO CRUD)
│   ├── __init__.py
│   ├── auth_routes.py          # /, /login, /lockout, /lock, /logout
│   ├── admin_routes.py         # /admin/dashboard (+ TODO CRUD Users, Karyawan, Logs)
│   ├── finance_routes.py       # /finance/dashboard (+ TODO Karyawan read-only & Penggajian)
│   └── direktur_routes.py      # /direktur/dashboard (+ TODO Approval Laporan & Audit Trail)
└── templates/                  # Antarmuka kustom Tailwind CSS + Google Fonts Poppins
    ├── base.html               # Layout utama (core — jangan diubah sepihak)
    ├── login.html              # Halaman login
    ├── lockout.html            # Halaman blokir brute-force + countdown 30 detik
    ├── lock.html               # Halaman Lock Screen (buka kunci dengan password)
    ├── partials/               # Menu sidebar terpisah per role (anti-konflik!)
    │   ├── nav_admin.html      # Sidebar Admin HRD (Anggota 2)
    │   ├── nav_finance.html    # Sidebar Staf Finance (Anggota 3)
    │   └── nav_direktur.html   # Sidebar Direktur (Anggota 3)
    ├── admin/                  # Halaman HTML khusus Admin HRD (Anggota 2)
    ├── finance/                # Halaman HTML khusus Staf Finance (Anggota 3)
    ├── direktur/               # Halaman HTML khusus Direktur (Anggota 3)
    ├── pages/
    │   └── dashboard.html      # Dashboard ringkasan statistik & log terbaru
    └── errors/
        ├── 403.html            # Error 403 akses role ilegal (auto-redirect 5 detik)
        ├── 403_jam_kerja.html  # Error 403 khusus Finance di luar jam kerja
        └── 404.html            # Error 404 halaman/file tidak ditemukan
```

---

## Panduan Setup Lokal (XAMPP + Windows PowerShell)

### 1. Siapkan Database MySQL di XAMPP
1. Buka **XAMPP Control Panel**, lalu klik **Start** pada layanan **Apache** dan **MySQL**.
2. Buka browser ke `http://localhost/phpmyadmin`.
3. Klik tab **Import** (atau tab **SQL**), pilih file `database.sql` dari folder proyek ini, lalu klik **Go / Import**.
4. Pastikan database `db_penggajian` terbentuk beserta 4 tabel (`users`, `karyawan`, `penggajian`, `audit_logs`) dan 4 data contoh pada tabel `karyawan`.

### 2. Buat Virtual Environment & Install Dependensi (PowerShell)
Buka **Windows PowerShell** di direktori proyek (`d:\Development\payguard`), lalu jalankan perintah berikut satu per satu:

```powershell
# 1. Buat virtual environment Python
python -m venv venv

# 2. Aktifkan virtual environment
.\venv\Scripts\Activate.ps1

# (Jika PowerShell menolak eksekusi script, jalankan perintah ini sekali lalu ulangi aktivasi)
# Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned

# 3. Install seluruh dependensi
pip install -r requirements.txt
```

### 3. Konfigurasi File `.env`
Salin `.env.example` menjadi `.env`:

```powershell
Copy-Item .env.example .env
```

Buka file `.env` dan sesuaikan jika diperlukan:
- `DB_USER=root` dan `DB_PASSWORD=` (default XAMPP biasanya kosong).
- `SECRET_KEY`: ubah menjadi string acak minimal 32 karakter.
- `FINANCE_WORK_START_HOUR=8` dan `FINANCE_WORK_END_HOUR=17` (WIB). Untuk menguji penolakan jam kerja Finance, ubah rentang jam agar di luar jam saat ini.
- `IDLE_TIMEOUT_SECONDS=1800` (30 menit). Untuk demo cepat, ubah misalnya ke `30`.

### 4. Generate 3 Akun Default (Hash Bcrypt Asli)
Jalankan skrip seeder berikut agar akun default tersimpan dengan hash Bcrypt asli:

```powershell
python seed_users.py
```

Daftar akun default yang dibuat:

| Role | Username | Password | Dashboard |
| :--- | :--- | :--- | :--- |
| **Admin HRD** (`admin`) | `admin` | `admin123` | `/admin/dashboard` |
| **Staf Finance** (`finance`) | `finance` | `finance123` | `/finance/dashboard` |
| **Direktur** (`direktur`) | `direktur` | `direktur123` | `/direktur/dashboard` |

> Untuk mereset ulang password dan status lockout akun default saat pengujian, jalankan: `python seed_users.py --reset`

### 5. Jalankan Server FastAPI

```powershell
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

Buka browser dan akses: **`http://127.0.0.1:8000`**

> Catatan keamanan: Endpoint `/docs` dan `/redoc` sengaja dinonaktifkan (`None`) dan akses file langsung seperti `/.env` atau `/security/auth.py` akan menghasilkan halaman kustom `404 Not Found`.

---

## Panduan Kolaborasi GitHub & Anti-Konflik (Tahap 2 — Fitur CRUD Tim)

> Baca panduan lengkap beserta **Peta Kepemilikan File Anti-Konflik** di [`CONTRIBUTING.md`](CONTRIBUTING.md).

Gunakan skema *branching* sesuai `PRD.md`:
- `main`: Branch stabil untuk demo & pengumpulan (**jangan push langsung**).
- `dev`: Branch integrasi fitur seluruh anggota tim (**terima perubahan lewat Pull Request**).
- Branch fitur masing-masing anggota (buat dari `dev`):
  - `feat/admin-crud` — Anggota 2: edit hanya `routes/admin_routes.py`, `templates/partials/nav_admin.html`, dan `templates/admin/*`.
  - `feat/finance-payroll` — Anggota 3: edit hanya `routes/finance_routes.py`, `templates/partials/nav_finance.html`, dan `templates/finance/*`.
  - `feat/direktur-audit` — Anggota 3: edit hanya `routes/direktur_routes.py`, `templates/partials/nav_direktur.html`, dan `templates/direktur/*`.
  - `feat/docs-testing` — Semua Anggota: pengujian SQLMap, XSS, 403, Jam Kerja, Revoke, serta dokumen laporan A5.

Contoh memulai branch fitur setelah `git clone` di PowerShell:

```powershell
git checkout dev
git pull origin dev
git checkout -b feat/admin-crud
```
