# PANDUAN PERSIAPAN & BANK TANYA-JAWAB WAWANCARA A5
## PayGuard — Sistem Penggajian Karyawan (Wawancara Individu & Kelompok)

> **PERINGATAN PENILAIAN:** Sesuai aturan mata kuliah, apabila **satu saja** anggota kelompok tidak memahami proses 5 Pilar A5 pada aplikasi saat wawancara individu, **nilai seluruh kelompok dapat menjadi 0**. Pastikan setiap anggota membaca panduan ini dan mampu menunjukkan baris kode terkait secara langsung di VS Code!

---

## 1. Peta Cepat Lokasi File Kunci (Wajib Hafal!)

| Jika Dosen Bertanya Tentang... | Langsung Buka File Ini | Fungsi / Bagian Kunci |
| :--- | :--- | :--- |
| Hashing password & Lockout 3x | `security/auth.py` | `hash_password()`, `verify_password()`, `record_failed_login()`, `check_account_lockout()`, `authenticate_user()` |
| RBAC & Error 403 lintas role | `security/rbac.py` & `main.py` | `require_roles()`, `RoleForbiddenException`, `role_forbidden_handler()` |
| Revoke real-time, Lock/Idle, Jam Kerja | `security/access_control.py` | `_fetch_active_user_or_revoke()`, `get_current_active_user()`, `validate_non_negative_amount()`, `ensure_payroll_is_draft()` |
| Dual Logging (DB & File) | `security/audit.py` & `main.py` | `log_db_event()`, `log_file_activity()`, `_sanitize_log_value()`, HTTP middleware di `main.py` |
| Anti-SQL Injection (Zero ORM) | `database.py` & `routes/admin_routes.py` | `fetch_one()`, `fetch_all()`, `execute_query()` (`sqlalchemy.text()` + `:param`), pencarian `LIKE :q` |
| Anti-XSS & Security Headers | `main.py` & `templates/` | Auto-escaping Jinja2 (tanpa `| safe`), middleware header `nosniff`, `DENY`, `no-store` |
| 3 Aturan Denying Access Penggajian | `routes/finance_routes.py` & `database.sql` | `finance_create_penggajian()`, `finance_edit_penggajian()`, `finance_delete_penggajian()`, `UNIQUE(karyawan_id, periode_bulan)` |
| Approval Final & Audit Trail Direktur | `routes/direktur_routes.py` | `direktur_approve_penggajian()`, `direktur_audit_page()`, `_read_recent_activity_log_lines()` |

---

## 2. Bank Tanya-Jawab Wawancara Individu (25 Pertanyaan Kritis)

### Pilar 1 — Authentication (`security/auth.py`)
1. **Q: Kenapa PayGuard memakai Bcrypt dan bukan MD5 seperti contoh lama?**
   **A:** MD5 sudah tidak aman karena sangat cepat di-brute-force, tidak memiliki *salt* bawaan, dan rentan *rainbow table* serta *collision attack* (dua password sama menghasilkan hash identik). Bcrypt di `security/auth.py` (`bcrypt.gensalt(rounds=12)`) menghasilkan *salt* acak unik setiap kali hashing dan secara sengaja lambat secara komputasi (*cost factor 12*), lalu diverifikasi secara *constant-time* lewat `bcrypt.checkpw()`.
2. **Q: Apa yang terjadi jika 2 user memakai password sama persis?**
   **A:** Hash Bcrypt mereka di tabel `users.password_hash` tetap **berbeda**, karena `bcrypt.gensalt(rounds=12)` selalu membuat *salt* acak baru di setiap panggilan `hash_password()`.
3. **Q: Bagaimana proteksi 3x salah password bekerja? Bisa tidak diakali dengan refresh atau hapus cookie?**
   **A:** Tidak bisa diakali. Penghitung `failed_attempts` dan waktu blokir `locked_until` disimpan langsung di **database MySQL** (tabel `users`), bukan di `session` browser. Saat gagal ke-3, `record_failed_login()` mengisi `locked_until = now_wib + 30 detik`, mencatat `LOCKOUT` ke `audit_logs`, dan mengarahkan ke `/lockout` (HTTP `429`). Walau browser di-refresh atau cookie dihapus, `check_account_lockout()` tetap membaca `locked_until` dari MySQL.
4. **Q: Bagaimana mencegah serangan *Session Fixation* dan pencurian cookie sesi?**
   **A:** Di `routes/auth_routes.py`, saat login sukses sistem memanggil `request.session.clear()` sebelum menulis sesi baru. Di `main.py`, `SessionMiddleware` menandatangani cookie secara kriptografis memakai `SECRET_KEY` dari `.env` dengan atribut `HttpOnly` (tidak bisa dibaca JavaScript) dan `SameSite=Lax`.

### Pilar 2 — Authorization (`security/rbac.py` & `main.py`)
5. **Q: Bagaimana cara kerja pembagian hak akses (RBAC) antar 3 peran?**
   **A:** Setiap *endpoint* dilindungi *dependency* `Depends(require_roles(["admin"]))`, `Depends(require_roles(["finance"]))`, atau `Depends(require_roles(["direktur"]))`. Ini divalidasi di **sisi server** pada setiap *request*, bukan sekadar menyembunyikan tombol di HTML.
6. **Q: Apa yang terjadi jika Staf Finance mengetik paksa `/admin/users` di URL browser?**
   **A:** `_role_guard()` di `security/rbac.py` mendeteksi `finance not in ("admin",)`, langsung mencatat event `ILLEGAL_ACCESS_403` ke `audit_logs` beserta URL target dan IP, lalu melempar `RoleForbiddenException` (HTTP `403`). `main.py` merender `templates/errors/403.html` dengan *auto-redirect* 5 detik kembali ke `/finance/dashboard`.
7. **Q: Bagaimana PayGuard mencegah akses langsung ke file sensitif seperti `/.env`, `/security/auth.py`, atau `/database.sql`?**
   **A:** FastAPI hanya mengekspos *route* yang didaftarkan dan folder `static/`. Selain itu, `/docs`, `/redoc`, dan `/openapi.json` sengaja dinonaktifkan (`None`) di `main.py`. Segala permintaan ke berkas internal atau URL tak dikenal otomatis masuk ke `generic_http_exception_handler` dan mengembalikan Custom Error `404` (`errors/404.html`).

### Pilar 3 — Access Control (`security/access_control.py`)
8. **Q: Sebutkan 4 komponen Access Control dan contoh konkretnya di PayGuard!**
   **A:**
   - **Allowing:** Akses sesuai peran (Admin kelola user & karyawan; Finance proses draft gaji; Direktur approve & audit).
   - **Denying:** Tolak duplikat `(karyawan_id, periode_bulan)`, tolak nominal tunjangan/potongan/total negatif, tolak edit/hapus slip berstatus `final`, tolak *self-revoke* Admin, tolak `gaji_pokok <= 0`.
   - **Limiting:** Pembatasan jam kerja khusus Staf Finance (`08:00–17:00 WIB`), Lock Screen manual (`/lock`), dan *Idle Timeout* otomatis (`IDLE_TIMEOUT_SECONDS`).
   - **Revoking:** Admin menonaktifkan akun (`is_active = 0`), dan `access_control.py` memutus sesi aktif pengguna secara *real-time* pada *request* berikutnya.
9. **Q: Jelaskan urutan 4 gerbang di `get_current_active_user()`!**
   **A:** Pada setiap *request* halaman terproteksi: **(a)** cek keberadaan `user_id` di session → **(b)** cek real-time `users.is_active == 1` di MySQL (Revoking) → **(c)** cek `is_locked` dan selisih `now - last_activity > idle_limit` (Lock Screen & Idle Timeout) → **(d)** khusus `role == "finance"`, cek apakah jam WIB berada di `[FINANCE_WORK_START_HOUR, FINANCE_WORK_END_HOUR)`.
10. **Q: Mengapa saat Revoking Access kita mengubah `is_active = 0` dan tidak langsung `DELETE FROM users`?**
    **A:** Pertama, untuk menjaga integritas relasi *foreign key* (`penggajian.diproses_oleh`, `penggajian.disetujui_oleh`, `audit_logs.user_id`) agar jejak sejarah siapa yang pernah memproses/mengesahkan gaji tidak hilang. Kedua, karena pengecekan `is_active` dilakukan langsung ke MySQL di setiap *request*, begitu Admin klik **Nonaktifkan**, sesi korban langsung terputus seketika (*force logout*).
11. **Q: Bagaimana cara mendemokan pembatasan jam kerja Finance jika presentasi dilakukan di luar/dalam jam kerja?**
    **A:** Cukup ubah `FINANCE_WORK_START_HOUR` dan `FINANCE_WORK_END_HOUR` di file `.env`. Fungsi `_read_int_setting()` di `security/access_control.py` membaca `.env` secara dinamis di setiap *request* sehingga perubahan langsung berlaku tanpa perlu restart server.
12. **Q: Bagaimana mencegah Staf Finance mengedit gaji yang sudah disetujui Direktur lewat Postman/curl?**
    **A:** Proteksi tidak hanya di tombol UI. Di `routes/finance_routes.py`, fungsi `finance_edit_penggajian()` dan `finance_delete_penggajian()` memeriksa status dari database dengan `ensure_payroll_is_draft()`, mencatat `DENY_EDIT_FINAL_PAYROLL` / `DENY_DELETE_FINAL_PAYROLL` ke `audit_logs`, dan query SQL-nya juga mengunci dengan klausa `WHERE id = :id AND status = 'draft'`.
13. **Q: Mengapa `gaji_pokok` pada form input penggajian diambil dari database, bukan dari input tersembunyi form?**
    **A:** Agar Staf Finance tidak bisa memanipulasi `gaji_pokok` melalui DevTools atau *HTTP request tampering*. Server selalu membaca `gaji_pokok` resmi langsung dari tabel `karyawan` lalu menghitung `total_gaji = gaji_pokok + tunjangan - potongan` di sisi server.

### Pilar 4 — Accountability (`security/audit.py` & `main.py`)
14. **Q: Apa itu Dual Logging di PayGuard dan mengapa perlu dua media log?**
    **A:** Dual Logging mencatat aktivitas ke **dua tempat terpisah**: (1) tabel MySQL `audit_logs` via `log_db_event()` untuk kejadian bisnis/keamanan terstruktur yang mudah difilter Admin & Direktur di UI, dan (2) berkas teks `logs/activity.log` via *middleware* HTTP di `main.py` yang merekam **seluruh** *request* HTTP (termasuk 404, anonim, IP, Referer, User-Agent). Jika salah satu log gagal atau dicurigai berubah, log kedua tetap menjadi pembanding audit.
15. **Q: Bagaimana PayGuard mencegah serangan *Log Injection* pada `logs/activity.log`?**
    **A:** Fungsi `_sanitize_log_value()` di `security/audit.py` membersihkan karakter baris baru (`\r`, `\n`) dan pemisah `|` sebelum menulis ke file log, sehingga penyerang tidak bisa menyisipkan baris log palsu melalui header `User-Agent` atau `Referer`.
16. **Q: Mengapa pada `main.py` middleware activity log didaftarkan SEBELUM `app.add_middleware(SessionMiddleware, ...)`?**
    **A:** Karena urutan middleware Starlette bersifat **LIFO** (*Last-In, First-Out*). Dengan mendaftarkan `SessionMiddleware` setelahnya, `SessionMiddleware` membungkus di lapisan terluar sehingga `request.scope["session"]` sudah terdekripsi dan tersedia saat middleware logging berjalan.

### Pilar 5 — Auditing (`database.py`, `main.py`, `templates/`)
17. **Q: Bagaimana PayGuard mencegah SQL Injection tanpa menggunakan ORM?**
    **A:** Seluruh akses database wajib melewati `fetch_one()`, `fetch_all()`, dan `execute_query()` di `database.py` menggunakan `sqlalchemy.text()` dengan placeholder bernama (`:param`). Nilai input dikirim terpisah sebagai *bound parameter* ke driver `PyMySQL` (*Prepared Statement*), sehingga input karakter tanda kutip atau kata kunci SQL selalu diperlakukan sebagai teks literal, bukan sintaks SQL.
18. **Q: Di endpoint mana proteksi Anti-SQL Injection paling mudah dibuktikan?**
    **A:** Pada form `POST /login` (`WHERE username = :username`) dan pencarian `GET /admin/karyawan?q=...` (`WHERE nip LIKE :q OR nama LIKE :q ...`), serta filter `/admin/logs?aksi=...` dan `/direktur/audit?aksi=...&role=...`.
19. **Q: Bagaimana PayGuard mencegah serangan XSS (*Stored* maupun *Reflected*)?**
    **A:** Seluruh 19 file template memakai *auto-escaping* bawaan Jinja2 tanpa satu pun filter `| safe` pada data pengguna. Selain itu, data tombol edit/konfirmasi pada modal Alpine.js dilewatkan lewat atribut HTML `data-*` yang otomatis ter-escape dan dibaca lewat `el.dataset` (tidak pernah memakai `innerHTML` atau menyisipkan variabel ke string JS inline).
20. **Q: Apa fungsi 4 HTTP Security Headers yang disisipkan middleware di `main.py`?**
    **A:**
    - `X-Content-Type-Options: nosniff` → mencegah browser menebak tipe MIME secara keliru.
    - `X-Frame-Options: DENY` → mencegah halaman disematkan dalam `<iframe>` (*Clickjacking*).
    - `Referrer-Policy: strict-origin-when-cross-origin` → membatasi kebocoran URL internal lewat header `Referer`.
    - `Cache-Control: no-store, no-cache, must-revalidate` → mencegah halaman sensitif tampil kembali saat tombol *Back* ditekan pasca *logout*.

---

## 3. Urutan Demo Live 5 Menit Saat Presentasi Kelompok
1. **Authentication (1 menit):** Login salah 3x pada akun uji → tampil `/lockout` countdown 30 detik (refresh browser untuk buktikan tetap terkunci dari DB).
2. **Authorization (1 menit):** Login `admin` → ketik manual `/direktur/laporan` → tampil `403` auto-redirect 5 detik; coba akses `/.env` → tampil `404`.
3. **Access Control (1,5 menit):**
   - Uji **Jam Kerja** Finance (`08:00–17:00 WIB` → `403_jam_kerja.html`), lalu buka jam kerja di `.env` dan demo **Denying Access** (input periode ganda & nominal negatif ditolak).
   - Login `direktur` → klik **Setujui (Final)** → kembali ke `finance`, tunjukkan slip terkunci permanen.
   - Demo **Lock Screen** (`/lock`) & **Revoking Access** (Admin nonaktifkan akun uji saat sedang login → langsung *force logout*).
4. **Accountability & Auditing (1,5 menit):**
   - Buka `/direktur/audit` → tunjukkan seluruh aksi tadi terekam rapi di tabel `audit_logs` **dan** di kotak 30 baris terakhir `logs/activity.log` (**Dual Logging**).
   - Uji pencarian `/admin/karyawan?q=...` dengan karakter khusus & tag HTML → tunjukkan tidak error dan ter-escape aman.
