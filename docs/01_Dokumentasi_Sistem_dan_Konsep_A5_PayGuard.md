# DOKUMENTASI SISTEM LENGKAP & PENJELASAN KONSEP KEAMANAN INFORMASI 5 PILAR (A5)
## PayGuard — Sistem Penggajian Karyawan Berbasis Keamanan Informasi A5

| Keterangan | Detail |
| :--- | :--- |
| **Nama Aplikasi** | **PayGuard** — Sistem Penggajian Karyawan (*Payroll Management System*) |
| **Mata Kuliah** | Keamanan Informasi (Tugas Besar UTS & UAS) |
| **Arsitektur & Tech Stack** | FastAPI (Python) + Jinja2 SSR + Tailwind CSS & Alpine.js + MySQL (XAMPP) + Raw SQL (`SQLAlchemy text()` + `PyMySQL`) |
| **Kelompok / Kelas** | `[Isi Nama Kelompok / Kelas]` |
| **Dosen Pengampu** | `[Isi Nama Dosen Pengampu]` |
| **Anggota Kelompok** | 1. `[Isi Nama Anggota 1 — NIM]` (Lead / Core Security & Auth)<br>2. `[Isi Nama Anggota 2 — NIM]` (Modul Admin HRD)<br>3. `[Isi Nama Anggota 3 — NIM]` (Modul Staf Finance & Direktur) |
| **Repository GitHub** | `https://github.com/asyabdqais/PayGuard` |

---

## Daftar Isi

### BAGIAN I — DOKUMENTASI SISTEM LENGKAP & ARSITEKTUR KEAMANAN
- **Bab 1.** Pendahuluan (Latar Belakang & Tujuan Sistem)
- **Bab 2.** Arsitektur Sistem & Teknologi (Diagram Arsitektur SSR, Tech Stack, Struktur Direktori)
- **Bab 3.** Desain Basis Data (Diagram ERD 4 Tabel & Kamus Data)
- **Bab 4.** Matriks Hak Akses (RBAC) & Flowchart 4 Gerbang Access Control
- **Bab 5.** Spesifikasi Lengkap *Endpoint* HTTP (25 *Endpoint*)
- **Bab 6.** Rangkuman Arsitektur Keamanan (*Security Summary*)

### BAGIAN II — PENJELASAN KONSEP KEAMANAN INFORMASI 5 PILAR (A5) PADA SETIAP PROSES
- **Bab 7.** Pilar 1 — *Authentication* (Login Multi-Peran, Bcrypt Hashing, Brute-Force Lockout 30 Detik DB, Signed HttpOnly Cookie)
- **Bab 8.** Pilar 2 — *Authorization* (Modul Admin HRD, Staf Finance, Direktur, RBAC Strict Guard 403, Proteksi Direktori/File Sensitif, Custom 404)
- **Bab 9.** Pilar 3 — *Access Control* (*Allowing*, *Denying* 3 Aturan Penggajian, *Limiting* Jam Kerja & Lock/Idle Screen, *Revoking Access Real-Time*)
- **Bab 10.** Pilar 4 — *Accountability* (*Dual Logging*: Database `audit_logs` & Berkas `logs/activity.log` + Anti *Log Injection*)
- **Bab 11.** Pilar 5 — *Auditing* (Anti-SQL Injection *Parameterized Raw SQL*, Anti-XSS *Auto-Escaping*, HTTP *Security Headers*, Rekap 13/13 Pengujian Lulus)

### BAGIAN III — PANDUAN OPERASIONAL
- **Bab 12.** Panduan Instalasi, Konfigurasi, & Menjalankan Aplikasi

---

<!-- PAGEBREAK -->
## BAGIAN I — DOKUMENTASI SISTEM LENGKAP & ARSITEKTUR KEAMANAN

## 1. Pendahuluan

### 1.1 Latar Belakang
Proses pengelolaan penggajian karyawan melibatkan data finansial yang sangat sensitif, mulai dari gaji pokok, tunjangan, potongan, nomor rekening, hingga persetujuan pencairan dana. Tanpa pengendalian akses dan pencatatan audit yang baik, sistem penggajian rentan terhadap penyalahgunaan wewenang (*privilege abuse*), manipulasi nominal gaji pasca pengesahan, akses di luar jam operasional, serangan *brute-force* kredensial, hingga eksploitasi *SQL Injection* dan *Cross-Site Scripting (XSS)*.

**PayGuard** dibangun sebagai aplikasi web penggajian yang menerapkan **Separation of Duties (Pemisahan Tugas)** di antara tiga peran utama (**Admin HRD**, **Staf Finance**, dan **Direktur**) serta mengimplementasikan seluruh **5 Pilar Keamanan Informasi (A5)**: *Authentication, Authorization, Access Control, Accountability,* dan *Auditing*.

### 1.2 Tujuan Sistem
1. Menyediakan alur operasional penggajian end-to-end: pengelolaan akun & master karyawan (Admin HRD) → perhitungan draft & cetak slip gaji (Staf Finance) → peninjauan laporan & pengesahan final (Direktur).
2. Mengisolasi seluruh mekanisme keamanan 5 Pilar A5 ke dalam paket terstruktur (`security/`) agar mudah diaudit, dipelihara, dan diverifikasi.
3. Menjamin integritas transaksi penggajian dengan aturan penolakan (*Denying Access*) di tingkat aplikasi dan skema database.

---

## 2. Arsitektur Sistem & Teknologi

### 2.1 Arsitektur Aplikasi (*Single-Server SSR*)
PayGuard menggunakan arsitektur **Server-Side Rendering (SSR)** berbasis FastAPI dan Jinja2 sehingga seluruh logika keamanan, validasi peran, kueri SQL, dan *escaping* tampilan dieksekusi di sisi server.

```mermaid
flowchart LR
    Browser["Browser Pengguna<br/>(Admin / Finance / Direktur)"]
    MW["HTTP Middleware (main.py)<br/>Security Headers + File Log"]
    Sess["SessionMiddleware<br/>Signed HttpOnly Cookie"]
    AC["Access Control (access_control.py)<br/>1. Login  2. Revoke DB  3. Lock/Idle  4. Jam Kerja"]
    RBAC["RBAC Guard (rbac.py)<br/>require_roles([...]) -> 403"]
    Routes["Route Handlers<br/>auth / admin / finance / direktur"]
    DB["database.py<br/>Parameterized Raw SQL text()"]
    MySQL[("MySQL db_penggajian<br/>users, karyawan, penggajian, audit_logs")]
    LogFile[("logs/activity.log")]

    Browser -->|HTTP Request| Sess --> MW --> AC --> RBAC --> Routes
    Routes --> DB --> MySQL
    MW --> LogFile
    Routes -->|log_db_event| MySQL
```

### 2.2 Spesifikasi *Tech Stack*
| Komponen | Teknologi | Alasan Pemilihan & Aspek Keamanan |
| :--- | :--- | :--- |
| **Backend Framework** | FastAPI + Uvicorn (Python 3) | Mendukung *Dependency Injection* (`Depends`) untuk penegakan RBAC & Access Control secara konsisten di setiap *route*. |
| **Template Engine** | Jinja2 (SSR) | *Auto-escaping* aktif secara default sebagai pertahanan utama Anti-XSS. |
| **Antarmuka UI** | Tailwind CSS + Alpine.js + Inter & JetBrains Mono | Antarmuka enterprise yang responsif, bersih, dengan Slide-over Drawer dan modal konfirmasi tanpa kompleksitas SPA terpisah. |
| **Database & Driver** | MySQL (XAMPP) + `SQLAlchemy Core (text)` + `PyMySQL` | Pendekatan **Zero ORM** dengan 100% *Parameterized Raw SQL* (`:param`) agar struktur kueri transparan dan kebal *SQL Injection*. |
| **Password Hashing** | `bcrypt` (cost factor 12) | Hash adaptif dengan *salt* acak otomatis, menggantikan MD5/SHA-1. |
| **Konfigurasi** | `python-dotenv` (`.env`) | Memisahkan rahasia (`SECRET_KEY`, kredensial DB, jam kerja, *idle timeout*) dari kode sumber dan dikecualikan lewat `.gitignore`. |

### 2.3 Struktur Direktori Proyek
```text
payguard/
├── main.py                      # Entrypoint FastAPI, middleware security headers & file log, exception handlers
├── database.py                  # Connection pool & helper Raw SQL berparameter (fetch_one, fetch_all, execute_query)
├── database.sql                 # Skema database db_penggajian + data contoh
├── seed_users.py                # Seeder 3 akun default dengan hash Bcrypt asli
├── requirements.txt             # Daftar pustaka Python
├── .env.example                 # Template variabel lingkungan (tanpa rahasia produksi)
├── security/                    # Isolasi 5 Pilar Keamanan A5
│   ├── auth.py                  # Pilar 1: Bcrypt hashing & brute-force lockout 30 detik berbasis DB
│   ├── rbac.py                  # Pilar 2: Server-side RBAC guard + pencatatan ILLEGAL_ACCESS_403
│   ├── access_control.py        # Pilar 3: Verifikasi login, revoke real-time, lock/idle, jam kerja, helper denying
│   └── audit.py                 # Pilar 4: Dual Logging (MySQL audit_logs & logs/activity.log + anti log injection)
├── routes/
│   ├── auth_routes.py           # /, /login, /lockout, /lock, /logout
│   ├── admin_routes.py          # /admin/dashboard, /admin/users, /admin/karyawan, /admin/logs
│   ├── finance_routes.py        # /finance/dashboard, /finance/karyawan, /finance/penggajian, /slip
│   └── direktur_routes.py       # /direktur/dashboard, /direktur/laporan, /approve, /direktur/audit
├── templates/                   # 19 template SSR (base, partials/nav_*, pages/*, login, lock, lockout, errors/*)
├── logs/                        # Output berkas logs/activity.log
└── docs/                        # Dokumentasi lengkap tugas besar + screenshots
```

---

## 3. Desain Basis Data (ERD & Kamus Data)

### 3.1 Entity Relationship Diagram (ERD)
```mermaid
erDiagram
    USERS ||--o{ PENGGAJIAN : "diproses_oleh"
    USERS ||--o{ PENGGAJIAN : "disetujui_oleh"
    KARYAWAN ||--o{ PENGGAJIAN : "memiliki"
    USERS ||--o{ AUDIT_LOGS : "mencatat"

    USERS {
        int id PK
        varchar username UK
        varchar nama_lengkap
        varchar password_hash
        enum role "admin | finance | direktur"
        tinyint is_active "1=aktif, 0=revoked"
        int failed_attempts
        datetime locked_until
        datetime created_at
    }

    KARYAWAN {
        int id PK
        varchar nip UK
        varchar nama
        varchar jabatan
        decimal gaji_pokok
        varchar no_rekening
        enum status "aktif | nonaktif"
        datetime created_at
    }

    PENGGAJIAN {
        int id PK
        int karyawan_id FK "UNIQUE(karyawan_id, periode_bulan)"
        varchar periode_bulan "YYYY-MM"
        decimal gaji_pokok
        decimal tunjangan
        decimal potongan
        decimal total_gaji
        enum status "draft | final"
        int diproses_oleh FK
        int disetujui_oleh FK
        datetime created_at
    }

    AUDIT_LOGS {
        int id PK
        int user_id FK
        varchar username
        varchar role
        varchar aksi
        varchar tabel_target
        text deskripsi
        varchar ip_address
        datetime created_at
    }
```

### 3.2 Kamus Data & Integritas Relasional
1. **`users`**: Menyimpan kredensial ter-hash Bcrypt, peran RBAC (`ENUM`), status aktif (`is_active` untuk *Revoking Access*), serta penghitung brute-force (`failed_attempts`, `locked_until`). *Constraint*: `UNIQUE(username)`.
2. **`karyawan`**: Menyimpan data master karyawan dan `gaji_pokok` (`DECIMAL(15,2)`). *Constraint*: `UNIQUE(nip)`. Menggunakan *soft deactivation* (`status = 'nonaktif'`) agar riwayat slip gaji tidak rusak oleh `ON DELETE RESTRICT`.
3. **`penggajian`**: Menyimpan transaksi gaji bulanan. *Constraint*: `UNIQUE(karyawan_id, periode_bulan)` mencegah duplikasi gaji di periode sama; FK `karyawan_id` (`ON DELETE RESTRICT`), `diproses_oleh` (`ON DELETE RESTRICT`), `disetujui_oleh` (`ON DELETE SET NULL`).
4. **`audit_logs`**: Menyimpan rekam jejak keamanan & transaksi. Diindeks pada `created_at` dan `aksi` untuk mempercepat pemfilteran di halaman audit.

---

## 4. Matriks Hak Akses (RBAC) & Alur Keamanan

### 4.1 Matriks Pemisahan Tugas (*Separation of Duties*)
| Fitur / Endpoint | Admin HRD (`admin`) | Staf Finance (`finance`) | Direktur (`direktur`) |
| :--- | :---: | :---: | :---: |
| Kelola Akun & Revoking Access (`/admin/users`) | **Ya (CRUD + Revoke)** | Ditolak (403) | Ditolak (403) |
| Kelola Master Karyawan (`/admin/karyawan`) | **Ya (CRUD + Search)** | Ditolak (403) | Ditolak (403) |
| Lihat Daftar Karyawan (`/finance/karyawan`) | Ditolak (403) | **Ya (Read-Only)** | Ditolak (403) |
| Proses & Edit Draft Penggajian (`/finance/penggajian`) | Ditolak (403) | **Ya (Jam Kerja WIB)** | Ditolak (403) |
| Cetak Rincian Slip Gaji (`/finance/penggajian/{id}/slip`) | Ditolak (403) | **Ya (Jam Kerja WIB)** | Ditolak (403) |
| Laporan & Pengesahan Final (`/direktur/laporan`) | Ditolak (403) | Ditolak (403) | **Ya (Read-Only + Approve)** |
| Activity Log (`/admin/logs`) & Audit Trail (`/direktur/audit`) | **Ya (`/admin/logs`)** | Hanya 10 log pribadi di dashboard | **Ya (`/direktur/audit` + Log File)** |

### 4.2 Flowchart 4 Gerbang Access Control & Siklus Penggajian
```mermaid
flowchart TD
    Req["HTTP Request ke Route Terproteksi"] --> G1{"Gerbang 1: Ada sesi user_id?"}
    G1 -- Tidak --> R1["401 -> Redirect /login?msg=login_required"]
    G1 -- Ya --> G2{"Gerbang 2: Cek DB users.is_active == 1?"}
    G2 -- "Tidak (0)" --> R2["Log REVOKE_ACCESS -> Clear Session -> /login?msg=revoked"]
    G2 -- Ya --> G3{"Gerbang 3: is_locked == True atau Idle > batas?"}
    G3 -- Ya --> R3["423 -> Redirect /lock (Verifikasi Password)"]
    G3 -- Tidak --> G4{"Gerbang 4: Role == finance di luar jam kerja WIB?"}
    G4 -- Ya --> R4["Log WORKING_HOURS_DENIED -> 403 (403_jam_kerja.html)"]
    G4 -- Tidak --> G5{"RBAC Guard: Role diizinkan?"}
    G5 -- Tidak --> R5["Log ILLEGAL_ACCESS_403 -> 403 (Auto-Redirect 5 detik)"]
    G5 -- Ya --> OK["Eksekusi Handler Route & Render Template"]
```

---

## 5. Spesifikasi Lengkap *Endpoint* HTTP

| Method | Path | Peran | Deskripsi & Pencatatan Audit |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Publik | Redirect ke `/login`, `/lock`, atau dashboard sesuai sesi |
| `GET/POST` | `/login` | Publik | Form & verifikasi login Bcrypt + proteksi brute-force 3x (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOCKOUT`) |
| `GET` | `/lockout` | Publik | Halaman blokir 30 detik berbasis `users.locked_until` (HTTP `429`) |
| `GET/POST` | `/lock` | Semua login | Kunci layar manual & verifikasi password pembuka (`LOCK_SCREEN`, `UNLOCK_SCREEN`, `UNLOCK_FAILED`) |
| `GET/POST` | `/logout` | Semua login | Hapus sesi aman (`LOGOUT`) |
| `GET` | `/admin/dashboard` | `admin` | Ringkasan metrik sistem & 10 log terbaru |
| `GET` | `/admin/users` | `admin` | Daftar akun & status aktif/nonaktif |
| `POST` | `/admin/users/create` | `admin` | Tambah akun baru dengan `hash_password()` Bcrypt (`CREATE_USER`) |
| `POST` | `/admin/users/{id}/toggle` (`/revoke`, `/activate`) | `admin` | Ubah `is_active` 1↔0, tolak *self-revoke* (`REVOKE_ACCESS`, `ACTIVATE_USER`) |
| `GET` | `/admin/karyawan?q=...` | `admin` | Daftar & pencarian berparameter `LIKE :q` |
| `POST` | `/admin/karyawan/create` | `admin` | Tambah karyawan, validasi `gaji_pokok > 0` (`CREATE_KARYAWAN`) |
| `POST` | `/admin/karyawan/{id}/edit` | `admin` | Ubah data karyawan, validasi `gaji_pokok > 0` (`UPDATE_KARYAWAN`) |
| `POST` | `/admin/karyawan/{id}/status` | `admin` | Toggle status `aktif`↔`nonaktif` (`UPDATE_STATUS_KARYAWAN`) |
| `GET` | `/admin/logs?aksi=...` | `admin` | Daftar `audit_logs` + filter aksi berparameter |
| `GET` | `/finance/dashboard` | `finance` | Ringkasan payroll, jam operasional, & 10 log pribadi |
| `GET` | `/finance/karyawan?q=...` | `finance` | Daftar karyawan *read-only* |
| `GET` | `/finance/penggajian?periode=&status=` | `finance` | Daftar penggajian (JOIN `karyawan` & `users`) + filter |
| `POST` | `/finance/penggajian/create` | `finance` | Input draft gaji + cek duplikat & non-negatif (`CREATE_PAYROLL`, `DENY_*`) |
| `POST` | `/finance/penggajian/{id}/edit` | `finance` | Edit draft gaji, tolak jika `final` (`UPDATE_PAYROLL`, `DENY_*`) |
| `POST` | `/finance/penggajian/{id}/delete` | `finance` | Hapus draft gaji, tolak jika `final` (`DELETE_PAYROLL`, `DENY_DELETE_FINAL_PAYROLL`) |
| `GET` | `/finance/penggajian/{id}/slip` | `finance` | Rincian & cetak slip gaji resmi (`print:hidden`) |
| `GET` | `/direktur/dashboard` | `direktur` | Ringkasan pengesahan & insiden keamanan |
| `GET` | `/direktur/laporan?periode=YYYY-MM` | `direktur` | Rekap pengeluaran Draft vs Final (*read-only* + tombol Approve) |
| `POST` | `/direktur/penggajian/{id}/approve` | `direktur` | Sahkan draft → `final`, isi `disetujui_oleh` (`APPROVE_PAYROLL`) |
| `GET` | `/direktur/audit?aksi=&role=` | `direktur` | Audit `audit_logs` + cuplikan 30 baris terakhir `logs/activity.log` |

---

## 6. Rangkuman Arsitektur Keamanan (*Security Summary*)

| Ancaman / Risiko | Mekanisme Mitigasi di PayGuard | Lokasi Implementasi |
| :--- | :--- | :--- |
| Kebocoran kata sandi / *Rainbow Table* | Bcrypt hashing (`rounds=12`) + *salt* acak unik + `checkpw` *constant-time* | `security/auth.py` |
| *Brute-Force* Login | Lockout 30 detik berbasis DB MySQL setelah 3x gagal (anti-bypass refresh/cookie) | `security/auth.py`, `routes/auth_routes.py` |
| *Privilege Escalation* / Bypass URL | `Depends(require_roles([...]))` + Custom `403` + log `ILLEGAL_ACCESS_403` | `security/rbac.py`, `main.py` |
| Pengaksesan Berkas Sensitif / Docs | `/docs`, `/redoc`, `/openapi.json` nonaktif; hanya `/static` publik; Custom `404` | `main.py` |
| Penyalahgunaan Akun Pasca Resign | *Revoking Access real-time* (cek `is_active` ke DB di setiap request → *force logout*) | `security/access_control.py` |
| Akses Tidak Sah di Luar Jam Kerja | Pembatasan jam kerja WIB khusus Staf Finance (`FINANCE_WORK_START/END_HOUR`) | `security/access_control.py` |
| Sesi Ditinggal Tanpa Pengawasan | Lock Screen manual (`/lock`) & otomatis (*Idle Timeout*) wajib password ulang | `security/access_control.py`, `routes/auth_routes.py` |
| Manipulasi Transaksi Gaji | 3 aturan *Denying Access*: `UNIQUE(karyawan_id, periode_bulan)`, anti-negatif, kunci `final` | `routes/finance_routes.py`, `database.sql` |
| *SQL Injection* | 100% *Prepared Statements* (`SQLAlchemy text(:param)`), Zero ORM, tanpa interpolasi string | `database.py`, seluruh `routes/*.py` |
| *Cross-Site Scripting (XSS)* | *Auto-escaping* bawaan Jinja2 di seluruh 19 template, 0 penggunaan `| safe` | Seluruh `templates/**/*.html` |
| *Clickjacking*, *MIME Sniffing*, Cache | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` | `main.py` |
| *Log Injection* & Penghilangan Jejak | **Dual Logging** (`audit_logs` MySQL + `logs/activity.log`) + sanitasi `\r`, `\n`, `|` | `security/audit.py`, `main.py` |

---

<!-- PAGEBREAK -->
## BAGIAN II — PENJELASAN KONSEP KEAMANAN INFORMASI 5 PILAR (A5)

## 7. Authentication

*Authentication* adalah proses verifikasi dan pengesahan identitas pengguna sebelum diizinkan mengakses sumber daya di dalam sistem. Pada aplikasi **PayGuard**, seluruh proses autentikasi dipusatkan di modul `security/auth.py` dan router `routes/auth_routes.py`. Setiap pengguna wajib membuktikan identitasnya melalui kombinasi `username` dan `password` yang dicocokkan terhadap hash Bcrypt yang tersimpan pada tabel `users` di database MySQL `db_penggajian`.

### 7.1 Antarmuka Login Multi-Peran

PayGuard melayani **3 peran pengguna** dengan prinsip pemisahan tugas (*Separation of Duties*) yang ketat:

| Peran (`role`) | Username | Password | Status Akun | Halaman Tujuan Setelah Login |
| :--- | :--- | :--- | :--- | :--- |
| **Admin HRD** (`admin`) | `admin` | `admin123` | Aktif | `/admin/dashboard` |
| **Staf Finance** (`finance`) | `finance` | `finance123` | Aktif | `/finance/dashboard` |
| **Direktur** (`direktur`) | `direktur` | `direktur123` | Aktif | `/direktur/dashboard` |
| **Staf Finance** (`finance`) | `staff_audit` | `finance123` | Aktif | `/finance/dashboard` *(akun operasional tambahan)* |
| **Staf Finance** (`finance`) | `finance_eks` | `finance123` | Nonaktif (Revoked) | Ditolak login *(contoh implementasi Revoking Access)* |

![Halaman Login PayGuard](screenshots/01_login.png)
*Gambar 1.1 Antarmuka Login Utama PayGuard (`/login`)*

Apabila pengguna memasukkan kombinasi `username` atau `password` yang tidak sesuai, server menolak akses dengan kode status HTTP `401 Unauthorized`, menampilkan pesan peringatan sisa percobaan secara jelas, serta merekam kejadian `LOGIN_FAILED` ke `audit_logs`.

![Peringatan Login Gagal dan Sisa Percobaan](screenshots/02_login_failed.png)
*Gambar 1.2 Peringatan Password Salah Beserta Penghitung Sisa Percobaan Brute-Force*

### 7.2 *Security System* pada Proses *Authentication*

#### 7.2.1 Hashing Password Menggunakan Bcrypt (Menggantikan MD5)

Berbeda dengan pendekatan lama yang menggunakan MD5 (rentan terhadap *rainbow table* dan *collision attack*), PayGuard mengamankan seluruh kata sandi menggunakan algoritma **Bcrypt** (`cost factor = 12`) dengan *salt* acak unik pada setiap kata sandi. Pencocokan saat login dilakukan secara *constant-time* menggunakan `bcrypt.checkpw()` untuk mencegah *timing attack*.

**Potongan Kode (`security/auth.py`):**

```python
def hash_password(plain_password: str) -> str:
    """Menghasilkan hash Bcrypt dengan salt acak otomatis (cost factor 12)."""
    password_bytes = plain_password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Memverifikasi password teks biasa terhadap hash Bcrypt secara constant-time."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False
```

Keunggulan implementasi ini:
1. Dua pengguna dengan kata sandi yang sama sekalipun tetap menghasilkan string `password_hash` yang berbeda di database karena *salt* dibangkitkan secara acak oleh `bcrypt.gensalt(rounds=12)`.
2. Fungsi `hash_password()` wajib dipakai di seluruh titik pembuatan akun, baik pada `seed_users.py` maupun form tambah akun di `routes/admin_routes.py`.

#### 7.2.2 Proteksi Brute-Force 3x Salah Password (Lockout 30 Detik Berbasis Database)

Untuk menahan serangan *brute-force*, PayGuard mencatat setiap kegagalan login ke kolom `failed_attempts` dan `locked_until` pada tabel `users` di database MySQL (bukan hanya di *session* browser).

Alur proteksinya:
1. Kesalahan ke-1 dan ke-2 menambah nilai `failed_attempts` di MySQL, mencatat aksi `LOGIN_FAILED` ke `audit_logs`, dan menginformasikan sisa percobaan ke pengguna.
2. Pada kesalahan ke-3 berturut-turut (`LOCKOUT_MAX_ATTEMPTS = 3`), sistem mengisi `locked_until = waktu_sekarang_WIB + 30 detik`, mencatat aksi `LOCKOUT` ke `audit_logs`, dan mengalihkan pengguna ke halaman `/lockout` (HTTP `429 Too Many Requests`).
3. Karena status blokir disimpan di database, pengguna **tidak dapat mengakali lockout** dengan cara menekan *Refresh*, menghapus *cookie*, atau membuka jendela *Incognito* — bahkan jika kata sandi yang benar dimasukkan selama masa blokir belum habis, server tetap mengarahkan ke `/lockout`.
4. Setelah 30 detik berakhir, fungsi `check_account_lockout()` otomatis mereset `failed_attempts = 0` dan `locked_until = NULL`.

![Halaman Lockout 30 Detik Setelah 3x Salah Password](screenshots/03_lockout_30s.png)
*Gambar 1.3 Halaman Blokir Brute-Force (`/lockout`) dengan Hitung Mundur Real-Time Berbasis Database*

**Potongan Kode (`security/auth.py`):**

```python
def record_failed_login(user: dict[str, Any], ip_address: str) -> dict[str, Any]:
    user_id = int(user["id"])
    new_attempts = int(user.get("failed_attempts") or 0) + 1

    if new_attempts >= LOCKOUT_MAX_ATTEMPTS:
        locked_until = get_wib_now() + timedelta(seconds=LOCKOUT_DURATION_SECONDS)
        execute_query(
            """
            UPDATE users
            SET failed_attempts = :attempts,
                locked_until = :locked_until
            WHERE id = :id
            """,
            {"attempts": new_attempts, "locked_until": locked_until, "id": user_id},
        )
        log_db_event(
            aksi="LOCKOUT",
            tabel_target="users",
            deskripsi=(
                f"Akun '{user['username']}' diblokir selama {LOCKOUT_DURATION_SECONDS} detik "
                f"setelah {new_attempts}x gagal login berturut-turut."
            ),
            user_id=user_id,
            username=user["username"],
            role=user["role"],
            ip_address=ip_address,
        )
        return {"locked": True, "remaining_seconds": LOCKOUT_DURATION_SECONDS, ...}
```

#### 7.2.3 Manajemen Sesi Aman (*Signed HttpOnly Cookie* & Anti *Session Fixation*)

Sesi login dikelola melalui `SessionMiddleware` pada `main.py` dengan konfigurasi `secret_key` dari `.env`, cookie bertanda tangan kriptografis (`payguard_session`), atribut `HttpOnly` (tidak dapat dibaca JavaScript), dan `SameSite=Lax` (mitigasi CSRF). Pada saat autentikasi berhasil di `routes/auth_routes.py`, sistem terlebih dahulu memanggil `request.session.clear()` sebelum menulis identitas baru untuk mencegah serangan *Session Fixation*.

---

## 8. Authorization

*Authorization* adalah proses pemeriksaan wewenang untuk memastikan bahwa pengguna yang sudah terautentikasi hanya dapat mengakses halaman, menu, dan operasi yang sesuai dengan perannya (*Role-Based Access Control / RBAC*). PayGuard memisahkan menu dan *endpoint* secara tegas untuk tiga peran agar tidak terjadi tumpang tindih kewenangan pada data keuangan sensitif.

### 8.1 Admin HRD (`admin`)

Admin HRD bertanggung jawab mengelola akun pengguna sistem, data master karyawan (termasuk gaji pokok dan rekening), serta memantau log aktivitas. Admin HRD **tidak memiliki izin** memproses slip gaji maupun mengesahkan pembayaran.

Menu yang dapat diakses Admin HRD:
1. **Ringkasan (`/admin/dashboard`)**: Menampilkan statistik akun aktif, karyawan aktif, slip terdaftar, jumlah kejadian keamanan, serta 10 log aktivitas terbaru.
2. **Akun Pengguna (`/admin/users`)**: Melihat daftar akun, menambah akun baru dengan hash Bcrypt, serta menonaktifkan (*Revoke*) atau mengaktifkan kembali akun pengguna.
3. **Data Karyawan (`/admin/karyawan`)**: Mengelola data master NIP, nama, jabatan, gaji pokok (`> 0`), nomor rekening, status karyawan, serta fitur pencarian `?q=...` yang aman.
4. **Log Aktivitas (`/admin/logs`)**: Melihat seluruh riwayat `audit_logs` beserta filter berdasarkan jenis aksi (`?aksi=...`).

![Dashboard Admin HRD](screenshots/04_admin_dashboard.png)
*Gambar 2.1 Antarmuka Dashboard Admin HRD (`/admin/dashboard`)*

![Halaman Akun Pengguna Admin HRD](screenshots/05_admin_users.png)
*Gambar 2.2 Antarmuka Pengelolaan Akun Pengguna & Revoking Access (`/admin/users`)*

![Halaman Data Karyawan Admin HRD](screenshots/06_admin_karyawan.png)
*Gambar 2.3 Antarmuka Data Master Karyawan & Pencarian Berparameter (`/admin/karyawan`)*

![Halaman Log Aktivitas Admin HRD](screenshots/07_admin_logs.png)
*Gambar 2.4 Antarmuka Log Aktivitas Admin HRD (`/admin/logs`)*

### 8.2 Staf Finance (`finance`)

Staf Finance bertanggung jawab atas operasional perhitungan dan penyusunan draft penggajian bulanan dalam jam kerja resmi (`08:00–17:00 WIB`). Staf Finance **tidak dapat** mengubah data master karyawan, tidak dapat mengelola akun pengguna, dan tidak dapat mengesahkan slip menjadi Final.

Menu yang dapat diakses Staf Finance:
1. **Ringkasan (`/finance/dashboard`)**: Menampilkan statistik karyawan aktif, jumlah draft vs final, akumulasi nominal gaji, indikator jam kerja operasional, dan 10 log pribadi terbaru.
2. **Proses Penggajian (`/finance/penggajian`)**: Menyusun, mengedit, dan menghapus draft penggajian bulanan dengan pratinjau perhitungan otomatis (`gaji_pokok + tunjangan - potongan`) dan penegakan 3 aturan *Denying Access*.
3. **Rincian & Cetak Slip Gaji (`/finance/penggajian/{id}/slip`)**: Menampilkan rincian resmi slip gaji karyawan siap cetak (`window.print()`).
4. **Data Karyawan (`/finance/karyawan`)**: Melihat data master karyawan secara *read-only* sebagai referensi nominal gaji pokok dan nomor rekening.

![Dashboard Staf Finance](screenshots/08_finance_dashboard.png)
*Gambar 2.5 Antarmuka Dashboard Staf Finance dengan Indikator Jam Kerja (`/finance/dashboard`)*

![Halaman Proses Penggajian Staf Finance](screenshots/09_finance_penggajian.png)
*Gambar 2.6 Antarmuka Proses Penggajian Bulanan (`/finance/penggajian`)*

![Halaman Rincian Slip Gaji](screenshots/11_finance_slip.png)
*Gambar 2.7 Antarmuka Rincian & Cetak Slip Gaji Karyawan (`/finance/penggajian/{id}/slip`)*

![Halaman Data Karyawan Read-Only Staf Finance](screenshots/12_finance_karyawan.png)
*Gambar 2.8 Antarmuka Data Karyawan Mode Read-Only Staf Finance (`/finance/karyawan`)*

### 8.3 Direktur (`direktur`)

Direktur berperan sebagai pengesah akhir (*approver*) dan pengawas audit menyeluruh. Sesuai prinsip *Separation of Duties*, Direktur **tidak memiliki tombol tambah/edit nominal gaji** maupun manajemen akun pengguna.

Menu yang dapat diakses Direktur:
1. **Ringkasan (`/direktur/dashboard`)**: Menampilkan ringkasan slip menunggu pengesahan, slip sudah final, total pengeluaran final, insiden keamanan tercatat, dan 10 log audit terbaru.
2. **Laporan Penggajian (`/direktur/laporan`)**: Menampilkan perbandingan total pengeluaran Draft vs Final, filter periode (`?periode=YYYY-MM`), serta tombol **Setujui (Final)** khusus untuk slip berstatus `draft`.
3. **Audit Sistem (`/direktur/audit`)**: Memeriksa seluruh catatan `audit_logs` dengan filter aksi & peran (`?aksi=...&role=...`) serta cuplikan 30 baris terakhir dari berkas `logs/activity.log`.

![Dashboard Direktur](screenshots/13_direktur_dashboard.png)
*Gambar 2.9 Antarmuka Dashboard Direktur (`/direktur/dashboard`)*

![Halaman Laporan Penggajian dan Approval Final Direktur](screenshots/14_direktur_laporan.png)
*Gambar 2.10 Antarmuka Laporan Penggajian & Pengesahan Final Direktur (`/direktur/laporan`)*

![Halaman Audit Sistem Direktur](screenshots/15_direktur_audit.png)
*Gambar 2.11 Antarmuka Audit Sistem & Cuplikan Dual Logging Direktur (`/direktur/audit`)*

### 8.4 *Security System* pada Proses *Authorization*

#### 8.4.1 Pembatasan Akses Menu Pengguna (*Server-Side RBAC Guard*)

Penyembunyian menu di sidebar saja tidak cukup karena pengguna tetap bisa mengetik URL peran lain secara langsung di *address bar* (misalnya Admin mengakses `/direktur/laporan` atau Finance mengakses `/admin/users`). Oleh karena itu, setiap *route* di PayGuard dilindungi di sisi *server* menggunakan *dependency* `Depends(require_roles([...]))` dari `security/rbac.py`.

Apabila peran pengguna tidak termasuk dalam daftar yang diizinkan:
1. Sistem langsung mencatat peristiwa `ILLEGAL_ACCESS_403` ke tabel `audit_logs` lengkap dengan identitas pengguna, URL tujuan, dan alamat IP.
2. Sistem melempar `RoleForbiddenException` (HTTP `403 Forbidden`) yang merender halaman kustom `templates/errors/403.html` dengan **hitung mundur *auto-redirect* 5 detik** kembali ke dashboard sesuai peran pengguna.

![Halaman Error 403 Forbidden RBAC Guard](screenshots/16_error_403_rbac.png)
*Gambar 2.12 Halaman Custom Error 403 Forbidden dengan Auto-Redirect 5 Detik*

**Potongan Kode (`security/rbac.py`):**

```python
def require_roles(allowed_roles: Sequence[str]) -> Callable[..., dict[str, Any]]:
    allowed_set = tuple(allowed_roles)

    def _role_guard(
        request: Request,
        current_user: dict[str, Any] = Depends(get_current_active_user),
    ) -> dict[str, Any]:
        user_role = current_user.get("role")
        if user_role not in allowed_set:
            attempted_path = str(request.url.path)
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
```

#### 8.4.2 Pembatasan Akses Direktori & File Sensitif Sistem

Pada `main.py`, PayGuard menonaktifkan seluruh *endpoint* dokumentasi internal otomatis (`docs_url=None`, `redoc_url=None`, `openapi_url=None`) dan hanya mengekspos direktori `static/` secara publik. Akibatnya, upaya membaca langsung berkas sensitif seperti `/.env`, `/security/auth.py`, `/database.sql`, maupun `/docs` otomatis ditolak dengan halaman kustom `404 Not Found` tanpa membocorkan struktur direktori maupun *stack trace*.

**Potongan Kode (`main.py`):**

```python
app = FastAPI(
    title="PayGuard — Sistem Penggajian A5",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Hanya folder static/ yang diekspos secara publik
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
```

#### 8.4.3 Peringatan Akses Halaman Tidak Ditemukan (Custom Error 404)

Seluruh permintaan ke URL yang tidak terdaftar atau file internal ditangani oleh *exception handler* `generic_http_exception_handler` pada `main.py` yang merender `templates/errors/404.html` dengan status HTTP `404`.

![Halaman Custom Error 404 pada Akses File Sensitif](screenshots/17_error_404_sensitive.png)
*Gambar 2.13 Penolakan Akses Langsung ke File Sensitif (`/.env`) dengan Custom Error 404*

---

## 9. Access Control

*Access Control* mengatur mekanisme pemberian, penolakan, pembatasan, dan pencabutan hak akses secara terpadu pada setiap permintaan HTTP. Seluruh gerbang pengawasan ini dipusatkan pada modul `security/access_control.py` melalui *dependency* `get_current_active_user()` yang dieksekusi di setiap halaman terproteksi.

### 9.1 *Allowing Access*

*Allowing Access* adalah pemberian izin akses penuh kepada pengguna terautentikasi pada ruang lingkup tugasnya masing-masing:
- **Admin HRD (`admin`)**: Diizinkan mengelola akun pengguna (`/admin/users`), data master karyawan (`/admin/karyawan`), dan membaca log aktivitas (`/admin/logs`).
- **Staf Finance (`finance`)**: Diizinkan melihat daftar karyawan secara *read-only* (`/finance/karyawan`), membuat/mengubah/menghapus draft penggajian (`/finance/penggajian`), dan mencetak slip gaji (`/finance/penggajian/{id}/slip`) selama berada dalam jam kerja resmi.
- **Direktur (`direktur`)**: Diizinkan melihat rekap laporan penggajian (`/direktur/laporan`), mengesahkan draft menjadi Final (`POST /direktur/penggajian/{id}/approve`), serta menginspeksi seluruh catatan *audit trail* (`/direktur/audit`).

### 9.2 *Denying Access*

*Denying Access* adalah penolakan tegas terhadap operasi yang melanggar integritas bisnis atau kebijakan keamanan, meskipun pengguna tersebut sedang login dengan peran yang sah. PayGuard menerapkan penolakan berlapis (aplikasi + *constraint* database) dan mencatat setiap penolakan ke `audit_logs`:

1. **Penolakan Input Periode Gaji Ganda (`DENY_DUPLICATE_PAYROLL`)**: Kombinasi `(karyawan_id, periode_bulan)` hanya boleh ada satu kali (dijaga validasi query di `routes/finance_routes.py` sekaligus *constraint* `UNIQUE(karyawan_id, periode_bulan)` di MySQL).
2. **Penolakan Nominal Negatif (`DENY_NEGATIVE_AMOUNT`)**: Input `tunjangan < 0`, `potongan < 0`, atau hasil akhir `total_gaji < 0` ditolak menggunakan helper `validate_non_negative_amount()`.
3. **Penolakan Ubah/Hapus Slip Berstatus Final (`DENY_EDIT_FINAL_PAYROLL` & `DENY_DELETE_FINAL_PAYROLL`)**: Setelah Direktur mengesahkan slip menjadi `final`, Staf Finance ditolak membuka form edit, memperbarui, maupun menghapus data tersebut melalui helper `ensure_payroll_is_draft()` dan klausa `WHERE status = 'draft'`.
4. **Penolakan *Self-Revoke* & Gaji Pokok ≤ 0**: Admin HRD ditolak menonaktifkan akunnya sendiri pada `/admin/users/{id}/toggle` dan ditolak menyimpan karyawan dengan `gaji_pokok <= 0`.

![Pesan Penolakan Denying Access pada Proses Penggajian](screenshots/10_finance_denying_access.png)
*Gambar 3.1 Banner Penolakan Denying Access Saat Mencoba Input Periode Gaji Ganda*

### 9.3 *Limiting Access*

*Limiting Access* membatasi ruang lingkup dan waktu penggunaan sesi agar risiko penyalahgunaan akun dapat ditekan:
1. **Pembatasan Menu & Kewenangan Peran**: Setiap peran hanya memperoleh wewenang minimal (*Principle of Least Privilege*).
2. **Pembatasan Jam Kerja Khusus Staf Finance (*Time-Based Access Control*)**: Akses seluruh *route* Staf Finance dibatasi hanya pada jam operasional `08:00–17:00 WIB` (dapat dikonfigurasi melalui `FINANCE_WORK_START_HOUR` dan `FINANCE_WORK_END_HOUR` di `.env`).
3. **Pembatasan Sesi Tidak Aktif (*Lock Screen Manual & Idle Timeout Otomatis*)**: Pengguna dapat mengunci layar kapan saja lewat tombol **Kunci** (`/lock`), dan sistem otomatis mengunci sesi apabila pengguna diam melebihi `IDLE_TIMEOUT_SECONDS` (default 1800 detik / 30 menit).

### 9.4 *Revoking Access*

*Revoking Access* adalah pencabutan hak akses secara seketika ketika seorang pegawai tidak lagi berwenang (misalnya mutasi, skorsing, atau mengundurkan diri). Alih-alih menghapus baris akun yang dapat merusak integritas *foreign key* pada riwayat penggajian dan audit, Admin HRD mengubah status akun menjadi `is_active = 0`. Pada **setiap *request* HTTP**, PayGuard memverifikasi langsung kolom `is_active` ke MySQL—jika bernilai `0`, sesi pengguna yang sedang aktif langsung diputus (*force logout*) pada saat itu juga.

### 9.5 *Security System* pada Proses *Access Control*

#### 9.5.1 Sistem Lock Screen Manual & Otomatis (*Idle Timeout*)

Saat tombol **Kunci** ditekan (`GET /lock`) atau waktu *idle* melewati `IDLE_TIMEOUT_SECONDS`, flag `request.session["is_locked"] = True` diaktifkan dan tercatat sebagai `LOCK_SCREEN` di `audit_logs`. Seluruh percobaan membuka halaman lain otomatis dilempar `ScreenLockedException` (HTTP `423`) dan diarahkan kembali ke `/lock` sampai pengguna memasukkan kata sandi akun aktif yang benar (`UNLOCK_SCREEN`; jika salah tercatat `UNLOCK_FAILED`).

![Halaman Lock Screen PayGuard](screenshots/18_lock_screen.png)
*Gambar 3.2 Antarmuka Lock Screen Manual / Idle Timeout (`/lock`)*

**Potongan Kode (`security/access_control.py`):**

```python
# (c) LIMITING ACCESS — Lock Screen manual & Auto Lock Idle Timeout
if request.session.get("is_locked"):
    raise ScreenLockedException(reason=str(request.session.get("lock_reason", "manual")))

now_ts = int(time.time())
idle_limit = get_idle_timeout_seconds()
last_activity = request.session.get("last_activity")

if last_activity is not None and (now_ts - int(last_activity)) > idle_limit:
    request.session["is_locked"] = True
    request.session["lock_reason"] = "idle"
    log_db_event(
        aksi="LOCK_SCREEN",
        tabel_target="users",
        deskripsi=f"Layar pengguna '{db_user['username']}' terkunci otomatis karena idle melebihi {idle_limit} detik.",
        user_id=int(db_user["id"]),
        username=db_user["username"],
        role=db_user["role"],
        request=request,
    )
    raise ScreenLockedException(reason="idle")
```

#### 9.5.2 Pembatasan Akses di Luar Jam Kerja untuk Staf Finance

Setiap kali akun dengan peran `finance` mengakses halaman terproteksi, sistem membandingkan jam server WIB (`UTC+7`) terhadap rentang `[FINANCE_WORK_START_HOUR, FINANCE_WORK_END_HOUR)`. Jika di luar jam operasional, sistem mencatat event `WORKING_HOURS_DENIED` ke `audit_logs` dan menampilkan halaman `errors/403_jam_kerja.html` (HTTP `403`).

![Halaman Error 403 Di Luar Jam Operasional Finance](screenshots/19_error_403_jam_kerja.png)
*Gambar 3.3 Penolakan Akses Staf Finance di Luar Jam Operasional (`08:00–17:00 WIB`)*

**Potongan Kode (`security/access_control.py`):**

```python
# (d) LIMITING ACCESS — Pembatasan Jam Kerja khusus role `finance`
if db_user["role"] == "finance":
    start_hour, end_hour = get_finance_work_hours()
    now_wib = get_wib_now()
    is_allowed_hour = start_hour <= now_wib.hour < end_hour

    if not is_allowed_hour:
        current_time_str = now_wib.strftime("%H:%M:%S WIB")
        log_db_event(
            aksi="WORKING_HOURS_DENIED",
            tabel_target="route_access",
            deskripsi=(
                f"Akses Staf Finance '{db_user['username']}' ke {request.url.path} ditolak "
                f"karena di luar jam kerja ({start_hour:02d}:00–{end_hour:02d}:00 WIB)."
            ),
            user_id=int(db_user["id"]),
            username=db_user["username"],
            role=db_user["role"],
            request=request,
        )
        raise WorkingHoursDeniedException(
            user=db_user, work_start=start_hour, work_end=end_hour, current_time_str=current_time_str
        )
```

#### 9.5.3 Mekanisme *Revoking Access Real-Time*

Ketika Admin HRD menonaktifkan akun melalui `/admin/users/{id}/toggle` (dicatat `REVOKE_ACCESS`), permintaan berikutnya dari pengguna yang dinonaktifkan langsung dicegat oleh `_fetch_active_user_or_revoke()`, sesi cookie dihapus via `request.session.clear()`, dan pengguna dialihkan ke `/login?msg=revoked`.

![Force Logout Otomatis Saat Akun Dinonaktifkan Admin HRD](screenshots/20_revoked_force_logout.png)
*Gambar 3.4 Sesi Pengguna Terputus Otomatis Setelah Akun Dinonaktifkan Admin HRD (`/login?msg=revoked`)*

**Potongan Kode (`security/access_control.py`):**

```python
db_user = fetch_one(
    "SELECT id, username, nama_lengkap, role, is_active FROM users WHERE id = :id",
    {"id": int(user_id)},
)

if db_user is None or int(db_user["is_active"]) != 1:
    log_db_event(
        aksi="REVOKE_ACCESS",
        tabel_target="users",
        deskripsi=(
            f"Sesi pengguna '{request.session.get('username', 'unknown')}' diputus otomatis "
            f"(force logout) karena akun berstatus nonaktif di database."
        ),
        user_id=(int(db_user["id"]) if db_user else None),
        username=request.session.get("username"),
        role=request.session.get("role"),
        request=request,
    )
    request.session.clear()
    raise AuthRequiredException(reason="revoked")
```

---

## 10. Accountability

*Accountability* memastikan setiap tindakan pengguna di dalam sistem dapat ditelusuri (*traceable*) dan dipertanggungjawabkan (*non-repudiation*). PayGuard menerapkan **Dual Logging** (pencatatan ganda ke Database MySQL dan Berkas Teks Server) yang terpusat di `security/audit.py` dan *HTTP middleware* pada `main.py`, sehingga rekam jejak tetap terjaga walaupun salah satu media log diperiksa secara terpisah.

### 10.1 *Security System* pada Proses *Accountability*

#### 10.1.1 Log Perubahan Database (`audit_logs` di MySQL)

Setiap kejadian autentikasi, keamanan, dan transaksi bisnis dicatat melalui fungsi `log_db_event()` ke tabel `audit_logs` mencakup `user_id`, `username`, `role`, `aksi`, `tabel_target`, `deskripsi`, `ip_address`, dan `created_at` (waktu WIB).

Jenis kode aksi yang direkam secara terstruktur meliputi:
- **Autentikasi:** `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOCKOUT`, `LOGOUT`
- **Authorization & Access Control:** `ILLEGAL_ACCESS_403`, `WORKING_HOURS_DENIED`, `LOCK_SCREEN`, `UNLOCK_SCREEN`, `UNLOCK_FAILED`, `REVOKE_ACCESS`, `ACTIVATE_USER`
- **Operasional CRUD & Approval:** `CREATE_USER`, `CREATE_KARYAWAN`, `UPDATE_KARYAWAN`, `UPDATE_STATUS_KARYAWAN`, `CREATE_PAYROLL`, `UPDATE_PAYROLL`, `DELETE_PAYROLL`, `APPROVE_PAYROLL`
- **Penolakan Integritas (Denying Access):** `DENY_DUPLICATE_PAYROLL`, `DENY_NEGATIVE_AMOUNT`, `DENY_EDIT_FINAL_PAYROLL`, `DENY_DELETE_FINAL_PAYROLL`

**Potongan Kode (`security/audit.py`):**

```python
def log_db_event(
    aksi: str,
    deskripsi: str,
    user_id: int | None = None,
    username: str | None = None,
    role: str | None = None,
    tabel_target: str | None = None,
    ip_address: str | None = None,
    request: Request | None = None,
) -> None:
    resolved_ip = ip_address or get_client_ip(request)
    created_at = get_wib_now()

    execute_query(
        """
        INSERT INTO audit_logs
            (user_id, username, role, aksi, tabel_target, deskripsi, ip_address, created_at)
        VALUES
            (:user_id, :username, :role, :aksi, :tabel_target, :deskripsi, :ip_address, :created_at)
        """,
        {
            "user_id": user_id,
            "username": (username[:50] if username else None),
            "role": (role[:20] if role else None),
            "aksi": aksi[:50],
            "tabel_target": (tabel_target[:50] if tabel_target else None),
            "deskripsi": deskripsi,
            "ip_address": (resolved_ip[:45] if resolved_ip else None),
            "created_at": created_at,
        },
    )
```

Rekam jejak ini dapat langsung dipantau dan difilter oleh Admin HRD di `/admin/logs` (*Gambar 2.4*) dan oleh Direktur secara *read-only* di `/direktur/audit` (*Gambar 2.11*).

#### 10.1.2 Log Kegiatan Penuh HTTP Pengguna (`logs/activity.log`)

Selain log database, *middleware* HTTP di `main.py` mencatat **seluruh *request* masuk** ke berkas teks mentah `logs/activity.log` menggunakan `log_file_activity()`. Setiap nilai terlebih dahulu disanitasi melalui `_sanitize_log_value()` untuk menghapus karakter `\r`, `\n`, dan `|` guna mencegah serangan **Log Injection (CRLF Injection)**.

**Potongan Kode (`main.py` & `security/audit.py`):**

```python
# Di main.py (HTTP Middleware)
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

# Format baris yang ditulis ke logs/activity.log oleh security/audit.py:
# Time=2026-12-20 00:25:11 WIB | User=direktur | Role=direktur | IP=127.0.0.1 |
# Method=POST | Status=303 | URL=http://127.0.0.1:8000/direktur/penggajian/1/approve |
# Referer=http://127.0.0.1:8000/direktur/laporan | User-Agent=Mozilla/5.0...
```

Cuplikan 30 baris terakhir dari berkas `logs/activity.log` juga ditampilkan secara *read-only* pada halaman `/direktur/audit` (*Gambar 2.11*) agar Direktur dapat memverifikasi sinkronisasi antara log database dan log berkas server secara langsung.

---

## 11. Auditing

*Auditing* adalah proses pengumpulan, pengujian, dan evaluasi bukti secara sistematis untuk memastikan bahwa seluruh kontrol keamanan informasi pada aplikasi benar-benar berjalan efektif melindungi kerahasiaan (*confidentiality*), integritas (*integrity*), dan ketersediaan (*availability*) data penggajian.

Audit keamanan pada PayGuard mencakup dua pendekatan:
1. **Evaluasi Otomatis & Teknis**: Pengujian keamanan *endpoint* terhadap potensi *SQL Injection*, *Cross-Site Scripting (XSS)*, pemalsuan *role*, pelanggaran jam kerja, *brute-force*, *revoking access*, dan verifikasi *HTTP Security Headers*.
2. **Evaluasi Non-Otomatis**: Peninjauan kode sumber (*code review*) pada seluruh file di folder `security/`, `database.py`, `routes/`, dan `templates/`, serta pemeriksaan konsistensi kebijakan *Separation of Duties*.

### 11.1 *Security System* pada Proses *Auditing*

#### 11.1.1 Proteksi Anti-SQL Injection (*Parameterized Raw SQL*)

Berbeda dari *escaping* manual seperti `mysql_real_escape_string()` yang rentan terlewat pada parameter numerik, PayGuard menerapkan **100% *Prepared Statements* (Parameterized Raw SQL)** melalui `SQLAlchemy text()` dengan placeholder `:param` dan driver `PyMySQL` pada `database.py`. Pemisahan antara struktur perintah SQL dan nilai parameter memastikan input pengguna tidak pernah dieksekusi sebagai sintaks SQL.

**Potongan Kode (`database.py` & `routes/admin_routes.py`):**

```python
# database.py — Seluruh query wajib melalui helper berparameter
def fetch_all(query: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    with engine.connect() as conn:
        result = conn.execute(text(query), params or {})
        return [dict(row) for row in result.mappings().all()]

# routes/admin_routes.py — Pencarian karyawan (?q=...) aman dari SQL Injection
karyawan_list = fetch_all(
    """
    SELECT id, nip, nama, jabatan, gaji_pokok, no_rekening, status, created_at
    FROM karyawan
    WHERE nip LIKE :q
       OR nama LIKE :q
       OR jabatan LIKE :q
       OR no_rekening LIKE :q
    ORDER BY id DESC
    """,
    {"q": f"%{search_query}%"},
)
```

#### 11.1.2 Proteksi Anti-XSS (*Auto-Escaping* Jinja2 Tanpa `| safe`)

Seluruh 19 template HTML di folder `templates/` mengandalkan mekanisme *auto-escaping* bawaan Jinja2 tanpa menggunakan filter `| safe` pada data input pengguna. Setiap karakter khusus HTML (`<`, `>`, `"`, `'`, `&`) otomatis dikonversi menjadi entitas HTML (`&lt;`, `&gt;`, dst.) sehingga input berisi tag skrip pada nama karyawan, kotak pencarian `?q=`, maupun log aktivitas hanya tampil sebagai teks biasa dan tidak pernah dieksekusi oleh browser.

#### 11.1.3 HTTP *Security Headers* & Anti-Cache Sesi

*Middleware* di `main.py` menyisipkan header keamanan standar pada setiap respons HTTP:

```python
response.headers["X-Content-Type-Options"] = "nosniff"
response.headers["X-Frame-Options"] = "DENY"
response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

if not request.url.path.startswith("/static"):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
```

- `X-Content-Type-Options: nosniff` mencegah browser menebak tipe konten (*MIME sniffing*).
- `X-Frame-Options: DENY` mencegah serangan *Clickjacking* melalui `<iframe>`.
- `Cache-Control: no-store` mencegah browser menampilkan halaman sensitif lewat tombol *Back* setelah pengguna keluar (*logout*).

#### 11.1.4 Rekapitulasi Hasil Pengujian Audit Keamanan End-to-End

Seluruh 5 Pilar A5 telah diuji secara *end-to-end* terhadap server FastAPI lokal dan database MySQL dengan hasil **13/13 skenario lulus**:

| No | Pilar A5 / Modul | Skenario Pengujian | Hasil yang Diharapkan | Status |
| :-: | :--- | :--- | :--- | :-: |
| 1 | Auditing — Headers | Inspeksi respons HTTP `/login` | Header `nosniff`, `DENY`, `Referrer-Policy`, `no-store` hadir | **LULUS** |
| 2 | Authorization — File | Akses `/.env`, `/security/auth.py`, `/database.sql`, `/docs` | Seluruhnya ditolak dengan Custom `404 Not Found` | **LULUS** |
| 3 | Auditing — Login Input | Input karakter khusus SQL pada form `/login` | Diproses sebagai parameter literal, ditolak `401` | **LULUS** |
| 4 | Authentication — Bcrypt | Login akun `admin` dengan hash Bcrypt | Berhasil (`303 → /admin/dashboard`) & tercatat `LOGIN_SUCCESS` | **LULUS** |
| 5 | Authentication — Lockout | 3x salah password berturut-turut + coba ulang sebelum 30 detik | Diblokir di DB (`429 /lockout`), tetap diblokir meski password benar | **LULUS** |
| 6 | Authorization — RBAC | Bypass URL lintas peran (`admin` ↔ `finance` ↔ `direktur`) | Ditolak `403` (auto-redirect 5 detik) & tercatat `ILLEGAL_ACCESS_403` | **LULUS** |
| 7 | Access Control — Jam Kerja | Akses `finance` di luar rentang `08:00–17:00 WIB` | Ditolak `403` (`403_jam_kerja.html`) & tercatat `WORKING_HOURS_DENIED` | **LULUS** |
| 8 | Access Control — Lock Screen | Kunci layar `/lock`, coba akses halaman lain, unlock salah & benar | Halaman lain dialihkan `/lock`, salah ditolak `401`, benar terbuka | **LULUS** |
| 9 | Access Control — Revoke | Admin nonaktifkan akun saat sedang login + uji anti *self-revoke* | Sesi korban langsung putus (`/login?msg=revoked`), *self-revoke* ditolak | **LULUS** |
| 10 | Admin HRD — CRUD & Audit | Validasi `gaji_pokok > 0`, pencarian `?q=` berparameter, auto-escape XSS | Gaji `<= 0` ditolak, pencarian aman, karakter HTML ter-escape | **LULUS** |
| 11 | Finance — Denying #1 & #2 | Input periode ganda & nominal tunjangan/potongan/total negatif | Ditolak dengan banner jelas & tercatat `DENY_DUPLICATE`/`DENY_NEGATIVE` | **LULUS** |
| 12 | Direktur & Denying #3 | Pengesahan `draft → final` lalu Finance coba edit/hapus slip final | Status jadi `final` (`APPROVE_PAYROLL`), edit/hapus ditolak & tercatat | **LULUS** |
| 13 | Accountability — Dual Log | Pemeriksaan `/admin/logs`, `/direktur/audit`, dan `logs/activity.log` | Kedua sumber log sinkron, terfilter aman, dan dapat diaudit | **LULUS** |

<!-- PAGEBREAK -->
## BAGIAN III — PANDUAN INSTALASI & PENGOPERASIAN

## 12. Panduan Instalasi, Konfigurasi, & Menjalankan Aplikasi

1. **Jalankan MySQL (XAMPP)** lalu import `database.sql` (atau `docs/database_export.sql` yang sudah mencakup data contoh lengkap) melalui phpMyAdmin.
2. **Siapkan Virtual Environment & Dependensi (Windows PowerShell):**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. **Konfigurasi Environment:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Sesuaikan `SECRET_KEY`, kredensial MySQL (`DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`), `FINANCE_WORK_START_HOUR=8`, `FINANCE_WORK_END_HOUR=17`, dan `IDLE_TIMEOUT_SECONDS=1800`.
4. **Isi 3 Akun Default Bcrypt** (jika menggunakan skema kosong):
   ```powershell
   python seed_users.py
   ```
5. **Jalankan Server Aplikasi:**
   ```powershell
   uvicorn main:app --reload --host 127.0.0.1 --port 8000
   ```
   Akses aplikasi melalui browser di `http://127.0.0.1:8000`.
