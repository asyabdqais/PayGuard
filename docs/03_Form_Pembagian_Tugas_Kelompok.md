# FORM PEMBAGIAN TUGAS KELOMPOK
## Tugas Besar UTS & UAS — Mata Kuliah Keamanan Informasi

| Keterangan | Detail |
| :--- | :--- |
| **Judul Proyek** | **PayGuard** — Sistem Penggajian Karyawan Berbasis Keamanan Informasi 5 Pilar (A5) |
| **Mata Kuliah / Kelas** | Keamanan Informasi / `[Isi Kelas]` |
| **Dosen Pengampu** | `[Isi Nama Dosen Pengampu]` |
| **Semester / Tahun Akademik** | `[Isi Semester / Tahun Akademik]` |
| **Repository GitHub** | `https://github.com/asyabdqais/PayGuard` |

---

## 1. Daftar Anggota & Pembagian Tugas Utama

| No | Nama Lengkap | NIM | Peran / Branch Git | Tanggung Jawab Teknis & Dokumentasi | Bobot (%) | Status |
| :-: | :--- | :--- | :--- | :--- | :-: | :-: |
| 1 | `[Isi Nama Anggota 1]` | `[Isi NIM 1]` | **Lead / Core Security & Auth** (`main`, `dev`) | • Setup arsitektur FastAPI, `main.py`, `database.py`, `database.sql`, `seed_users.py`<br>• Implementasi 4 file inti `security/` (`auth.py`, `rbac.py`, `access_control.py`, `audit.py`)<br>• Router autentikasi (`routes/auth_routes.py`) & halaman `login`, `lock`, `lockout`, `403`, `403_jam_kerja`, `404`<br>• Integrasi PR, review kode keamanan, & penyusunan Dokumen Sistem + Security | **34%** | Selesai |
| 2 | `[Isi Nama Anggota 2]` | `[Isi NIM 2]` | **Modul Admin HRD** (`feat/admin-crud`) | • Implementasi `routes/admin_routes.py` (Dashboard, Kelola Akun & Revoking Access, CRUD Master Karyawan + pencarian `?q=` berparameter, Activity Log Viewer `?aksi=`)<br>• Pembuatan & polesan template `admin_users.html`, `admin_karyawan.html`, `admin_logs.html`, `nav_admin.html`<br>• Pengujian Revoking Access, Anti-SQLi pencarian, Anti-XSS, & penyusunan Bab 1–2 Dokumen A5 | **33%** | Selesai |
| 3 | `[Isi Nama Anggota 3]` | `[Isi NIM 3]` | **Modul Staf Finance & Direktur** (`feat/finance-payroll`, `feat/direktur-audit`) | • Implementasi `routes/finance_routes.py` (Karyawan Read-Only, Proses Penggajian + 3 aturan Denying Access, Cetak Slip Gaji)<br>• Implementasi `routes/direktur_routes.py` (Laporan Penggajian, Approval Final `APPROVE_PAYROLL`, Audit Trail + cuplikan 30 baris `logs/activity.log`)<br>• Pembuatan template `finance_*.html`, `direktur_*.html`, `nav_finance.html`, `nav_direktur.html`<br>• Pengujian Jam Kerja, Denying Access, Dual Logging, & penyusunan Bab 3–5 Dokumen A5 | **33%** | Selesai |

---

## 2. Matriks Penguasaan Materi Wawancara (Wajib Dikuasai Seluruh Anggota)

Sesuai ketentuan penilaian bahwa **setiap anggota wajib memahami seluruh proses 5 Pilar A5 di dalam sistem**, seluruh anggota kelompok telah melakukan *code walkthrough* bersama dan memahami implementasi berikut:

| Pilar Keamanan A5 | File Kunci | Anggota 1 | Anggota 2 | Anggota 3 |
| :--- | :--- | :-: | :-: | :-: |
| **1. Authentication** (Bcrypt + Brute-Force Lockout 30s DB) | `security/auth.py`, `routes/auth_routes.py` | Paham | Paham | Paham |
| **2. Authorization** (RBAC `require_roles`, 403 Auto-Redirect, 404 File) | `security/rbac.py`, `main.py` | Paham | Paham | Paham |
| **3. Access Control** (Allowing, 3 Denying, Jam Kerja, Lock Screen, Revoke) | `security/access_control.py`, `routes/finance_routes.py` | Paham | Paham | Paham |
| **4. Accountability** (Dual Logging: `audit_logs` & `logs/activity.log`) | `security/audit.py`, `main.py` | Paham | Paham | Paham |
| **5. Auditing** (Parameterized Raw SQL, Anti-XSS, Security Headers, Pengujian) | `database.py`, `templates/`, `main.py` | Paham | Paham | Paham |

---

## 3. Pengesahan Kelompok

Dengan ini kami menyatakan bahwa pembagian tugas di atas disusun secara jujur, seluruh anggota berkontribusi sesuai perannya, dan dokumen maupun kode sumber dibuat secara mandiri oleh kelompok kami.

`[Kota]`, `[Tanggal]`

| Anggota 1 (Ketua) | Anggota 2 | Anggota 3 |
| :---: | :---: | :---: |
| <br><br><br> | <br><br><br> | <br><br><br> |
| **`[Isi Nama Anggota 1]`** | **`[Isi Nama Anggota 2]`** | **`[Isi Nama Anggota 3]`** |
| NIM: `[Isi NIM 1]` | NIM: `[Isi NIM 2]` | NIM: `[Isi NIM 3]` |
