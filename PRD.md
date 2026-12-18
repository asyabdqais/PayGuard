# Product Requirements Document (PRD)
## PayGuard — Sistem Penggajian Karyawan Berbasis Keamanan Informasi A5

**Versi Dokumen:** 1.0  
**Mata Kuliah:** Keamanan Informasi (Tugas Besar UTS & UAS)  
**Target Kualitas:** Nilai A (Melampaui Standar Minimal B pada Rubrik A5)  
**Tech Stack:** FastAPI + Jinja2 Templates + Tailwind CSS (Poppins) + MySQL (XAMPP) + Raw SQL (`SQLAlchemy text()` & `PyMySQL`)

---

## 1. Ringkasan Produk & Tujuan
**PayGuard** adalah aplikasi web Sistem Penggajian (*Payroll Management System*) yang dirancang untuk mengelola data master karyawan, perhitungan gaji bulanan, persetujuan (*approval*) pimpinan, serta pelaporan penggajian dengan penerapan penuh **5 Pilar Keamanan Informasi (A5)**: **Authentication, Authorization, Access Control, Accountability, dan Auditing**.

Pemilihan studi kasus penggajian bertujuan untuk menonjolkan prinsip **Separation of Duties (Pemisahan Tugas)** pada data finansial sensitif agar setiap mekanisme keamanan A5 memiliki alasan bisnis yang logis dan mudah dipertahankan saat wawancara individu maupun kelompok.

---

## 2. Arsitektur & Prinsip Pengembangan (Wajib Diikuti Tim & AI Agent)
1. **Single-Server SSR:** Menggunakan **FastAPI + Jinja2 Templates** agar berjalan di satu server (`uvicorn`), ringan dijalankan di semua laptop anggota, dan menghasilkan *endpoint* HTTP standar (`GET`/`POST`) yang mudah diuji menggunakan **SQLMap**.
2. **Zero ORM — Raw SQL Berparameter:** Seluruh interaksi database **wajib** menggunakan *Raw SQL* berparameter melalui `SQLAlchemy text()` (`:param`) dengan driver `pymysql`. Dilarang keras menggabungkan string input pengguna langsung ke query SQL (`f-string` / `+`).
3. **Isolasi Modul Keamanan:** Seluruh logika 5 pilar A5 **wajib** terpusat di dalam folder `security/` (`auth.py`, `rbac.py`, `access_control.py`, `audit.py`) sehingga setiap anggota kelompok dapat dengan mudah menunjukkan baris kode saat wawancara individu.
4. **Antarmuka Kustom:** Menggunakan **Tailwind CSS (CDN)** dengan tipografi **Poppins**, palet warna *Slate Navy* & *Emerald*, responsif, serta bebas dari tampilan template generik.

---

## 3. Aktor & Matriks Hak Akses (RBAC)

| Peran (`role`) | Tanggung Jawab Utama | Hak Akses Diizinkan (*Allowing*) | Pembatasan Khusus (*Limiting & Denying*) |
| :--- | :--- | :--- | :--- |
| **Admin HRD** (`admin`) | Manajemen akun & data master karyawan | • CRUD Akun Pengguna (`/admin/users`)<br>• **Revoke / Nonaktifkan Akun**<br>• CRUD Data Karyawan & Gaji Pokok (`/admin/karyawan`)<br>• Melihat Activity Log (`/admin/logs`) | • Tidak dapat memproses slip gaji<br>• Tidak dapat mengubah status gaji menjadi Final |
| **Staf Finance** (`finance`) | Operasional transaksi penggajian bulanan | • Melihat daftar karyawan (*read-only*)<br>• Input & edit draft penggajian (`/finance/penggajian`)<br>• Cetak / lihat rincian slip gaji | • **Dibatasi jam kerja** (`08:00–17:00 WIB`, dapat diatur di `.env` untuk demo)<br>• Ditolak mengedit/menghapus gaji yang sudah berstatus **Final**<br>• Ditolak menginput periode ganda atau nominal negatif |
| **Direktur** (`direktur`) | Pengesahan & pengawasan audit | • Melihat rekap laporan penggajian (`/direktur/laporan`)<br>• Mengesahkan (*Approve*) draft gaji menjadi **Final**<br>• Memeriksa *Audit Trail* sistem (`/direktur/audit`) | • Tidak dapat mengelola akun pengguna<br>• Tidak dapat mengubah data master karyawan maupun mengedit nominal gaji langsung |

---

## 4. Spesifikasi Detail 5 Pilar Keamanan A5

### 4.1 Pilar 1 — Authentication (`security/auth.py`)
* **Password Hashing:** Menggunakan **Bcrypt** (`bcrypt.hashpw` dengan *salt* otomatis dan `bcrypt.checkpw`), menggantikan MD5 yang sudah usang.
* **Session Management:** Menggunakan *signed cookie* (`SessionMiddleware` dengan `httponly=True`, `samesite="lax"`, `secret_key` dari `.env`).
* **Proteksi Brute-Force (3x Salah Password):**
  * Setiap kegagalan login menambah kolom `failed_attempts` di tabel `users` dan menampilkan pesan sisa percobaan.
  * Jika gagal **3 kali berturut-turut**, kolom `locked_until` diisi waktu blokir **30 detik** ke depan dan pengguna langsung diarahkan ke `/lockout` (menampilkan hitung mundur *real-time*).
  * Validasi blokir dilakukan di sisi *server* (database), sehingga tidak bisa diakali dengan *refresh* browser.
  * Seluruh percobaan gagal dan kejadian *lockout* dicatat ke `audit_logs` dan `logs/activity.log`.

### 4.2 Pilar 2 — Authorization (`security/rbac.py` & `main.py`)
* **Server-Side Role Guard:** Setiap *route* dilindungi *dependency* `Depends(require_roles([...]))`.
* **Custom Error 403 Forbidden:** Jika pengguna mencoba mengakses paksa URL peran lain (misal Finance mengetik `/admin/users`), sistem menampilkan halaman `errors/403.html` disertai *auto-redirect* kembali ke *dashboard* masing-masing dalam 5 detik, sekaligus mencatat event `ILLEGAL_ACCESS` ke `audit_logs`.
* **Proteksi Akses Langsung Direktori & File:** FastAPI hanya mengekspos *route* terdaftar dan folder `static/`. Akses ke file sensitif (misal `/security/auth.py`, `/.env`, `/database.sql`) otomatis ditolak dengan halaman custom `errors/404.html`.
* **Custom Error 404 Not Found:** Seluruh URL tidak valid ditangani *exception handler* khusus yang menampilkan `errors/404.html`.

### 4.3 Pilar 3 — Access Control (`security/access_control.py`)
Mencakup 4 komponen inti secara lengkap:
1. **Allowing Access:** Izin akses penuh ke fitur sesuai peran masing-masing.
2. **Denying Access:**
   * Penolakan input gaji untuk karyawan & `periode_bulan` yang sama (*unique constraint* + validasi aplikasi).
   * Penolakan input nominal tunjangan/potongan negatif (`< 0`).
   * Penolakan ubah/hapus slip gaji yang sudah berstatus **`final`**.
3. **Limiting Access:**
   * **Pembatasan Jam Kerja (Time-Based Access Control):** Khusus peran `finance`, akses hanya diizinkan pada rentang `FINANCE_WORK_START_HOUR` s.d. `FINANCE_WORK_END_HOUR` (default `08:00–17:00 WIB`). Di luar jam tersebut, sistem mengalihkan ke `errors/403_jam_kerja.html`.
   * **Sistem Lock Screen (Manual & Otomatis):** Pengguna dapat menekan tombol **Kunci Layar** (`/lock`) kapan saja, dan sistem otomatis mengunci sesi apabila *idle* melebihi `IDLE_TIMEOUT_SECONDS` (default 30 menit / 1800 detik). Untuk membuka kembali, wajib memasukkan password akun yang sedang aktif.
4. **Revoking Access:** Admin HRD dapat menonaktifkan akun (`is_active = 0`) kapan saja. Pada setiap *request*, `access_control.py` memverifikasi status `is_active` langsung ke database—jika sudah `0`, sesi pengguna langsung dihapus (*force logout*) seketika.

### 4.4 Pilar 4 — Accountability (`security/audit.py` & `main.py`)
Menggunakan **Dual Logging** agar rekam jejak tidak mudah hilang:
1. **Log Database (`audit_logs`):** Mencatat setiap peristiwa bisnis dan keamanan (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOCKOUT`, `LOGOUT`, `LOCK_SCREEN`, `CREATE/UPDATE/DELETE`, `REVOKE_ACCESS`, `APPROVE_PAYROLL`, `ILLEGAL_ACCESS_403`) lengkap dengan `user_id`, `username`, `role`, `tabel_target`, `deskripsi`, `ip_address`, dan `created_at`. Dapat dipantau di UI oleh Admin & Direktur.
2. **Log File Mentah (`logs/activity.log`):** *Middleware* HTTP mencatat seluruh aktivitas *request* masuk dalam format teks terstruktur (`User`, `Role`, `Time`, `IP`, `Method`, `URL`, `Referer`, `User-Agent`, `Status`).

### 4.5 Pilar 5 — Auditing (Proteksi & Skenario Pengujian)
* **Anti SQL Injection:** 100% *query* menggunakan *Prepared Statements* (`SQLAlchemy text()` dengan `:param`).
* **Anti XSS:** *Auto-escaping* bawaan Jinja2 (`{{ variable }}`) tanpa filter `| safe` pada input pengguna.
* **Security Headers:** *Middleware* menyisipkan `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, dan `Referrer-Policy: strict-origin-when-cross-origin`.
* **Skenario Pengujian Wajib untuk Dokumentasi Bab Auditing:**
  1. Uji *SQL Injection* menggunakan **SQLMap** terhadap form `/login` dan parameter pencarian `/admin/karyawan?q=...` → dibuktikan *not injectable*.
  2. Uji *Brute-Force* 3x salah password → dibuktikan terblokir 30 detik & terekam di log.
  3. Uji *Bypass URL* (Finance akses `/admin/users`) → dibuktikan tampil 403 & tercatat di `audit_logs`.
  4. Uji *Jam Kerja* (ubah jam di `.env` agar di luar rentang) → dibuktikan Finance ditolak.
  5. Uji *Revoking Access* (Admin nonaktifkan Finance saat sedang login) → dibuktikan sesi langsung putus.
  6. Uji *Stored/Reflected XSS* (`<script>alert(1)</script>` pada input nama) → dibuktikan tampil sebagai teks biasa (ter-escape).

---

## 5. Skema Database MySQL (`db_penggajian`)
1. **`users`**: `id`, `username` (UNIQUE), `nama_lengkap`, `password_hash`, `role` (`ENUM('admin','finance','direktur')`), `is_active` (`TINYINT(1)`), `failed_attempts`, `locked_until`, `created_at`.
2. **`karyawan`**: `id`, `nip` (UNIQUE), `nama`, `jabatan`, `gaji_pokok`, `no_rekening`, `status` (`ENUM('aktif','nonaktif')`), `created_at`.
3. **`penggajian`**: `id`, `karyawan_id` (FK), `periode_bulan` (`VARCHAR(7)`, misal `2026-12`), `gaji_pokok`, `tunjangan`, `potongan`, `total_gaji`, `status` (`ENUM('draft','final')`), `diproses_oleh` (FK `users`), `disetujui_oleh` (FK `users`), `created_at`, `UNIQUE(karyawan_id, periode_bulan)`.
4. **`audit_logs`**: `id`, `user_id`, `username`, `role`, `aksi`, `tabel_target`, `deskripsi`, `ip_address`, `created_at`.

---

## 6. Rencana Pembagian Tugas & Kolaborasi GitHub

Gunakan alur *branching* sederhana agar tidak terjadi konflik kode:
* `main` — Branch stabil siap kumpul & demo.
* `dev` — Branch integrasi gabungan fitur tim.
* Branch fitur per anggota (`feat/admin-crud`, `feat/finance-payroll`, `feat/direktur-audit`, `feat/docs-testing`).

| Pembagian Modul | Fokus Pengerjaan | Pilar A5 yang Harus Dikuasai Saat Wawancara |
| :--- | :--- | :--- |
| **Anggota 1 (Lead / Security & Auth)** | Setup repo, `database.py`, `security/*`, `auth_routes.py`, halaman Login/Lock/Lockout/Errors | **Semua 5 Pilar A5** (khususnya Auth, RBAC, Access Control, Dual Logging) |
| **Anggota 2 (Modul Admin HRD)** | `admin_routes.py` + templates CRUD Users (termasuk Revoke) & CRUD Karyawan + fitur pencarian aman | **Authorization, Revoking Access, Accountability, Anti-SQLi** |
| **Anggota 3 (Modul Finance & Direktur)** | `finance_routes.py` (proses gaji & validasi Denying) + `direktur_routes.py` (approval Final & laporan + log viewer) | **Denying/Limiting Access, Jam Kerja, Approval Audit Trail** |
| **Semua Anggota (Auditing & Docs)** | Uji penetrasi (SQLMap, XSS, 403, Lockout), ambil *screenshot*, susun Dokumen A5, Dokumentasi Sistem, & simulasi tanya-jawab | **Wajib paham alur seluruh 5 pilar A5 (1 gagal = nilai kelompok 0)** |

---

## 7. Checklist Kelengkapan Pengumpulan Tugas Besar
- [ ] Source code lengkap + `database.sql` (sudah berisi data uji & akun Bcrypt)
- [ ] Dokumen 1: Penjelasan Konsep A5 di setiap proses aplikasi (+ *screenshot* UI & potongan kode)
- [ ] Dokumen 2: Dokumentasi Sistem Lengkap + Security (Arsitektur, ERD, Flowchart, Hasil Uji SQLMap/XSS/403)
- [ ] Dokumen 3: Form Pembagian Tugas Kelompok
- [ ] Dokumen 4: Form Anggota Tidak Bekerja
- [ ] Simulasi Wawancara Individu (seluruh anggota mampu menjelaskan 4 file di folder `security/`)
