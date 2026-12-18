# Panduan Kolaborasi Git & Anti-Konflik — PayGuard

Dokumen ini mengatur cara kerja tim saat meng-clone dan menambahkan kode ke repository **`PayGuard`** agar **tidak terjadi merge conflict** antar anggota.

---

## 1. Strategi Branch (Wajib Diikuti)

Repository ini menggunakan 2 branch utama + branch fitur per anggota:

| Branch | Fungsi | Aturan |
| :--- | :--- | :--- |
| **`main`** | Branch stabil siap demo & pengumpulan | **Dilarang push langsung!** Hanya menerima merge dari `dev` setelah fitur teruji. |
| **`dev`** | Branch integrasi gabungan seluruh fitur tim | **Dilarang coding langsung di `dev`!** Terima kode lewat **Pull Request (PR)** dari branch fitur. |
| **`feat/<nama-fitur>`** | Branch kerja masing-masing anggota | Buat dari `dev` terbaru (contoh: `feat/admin-crud`, `feat/finance-payroll`, `feat/direktur-audit`). |

---

## 2. Peta Kepemilikan File (Kunci Utama Anti-Konflik!)

Konflik Git hampir selalu terjadi karena **2 orang mengedit file yang sama**. Struktur PayGuard sudah dipisah agar setiap anggota punya wilayah file masing-masing:

| Wilayah / File | Pemilik | Boleh Diedit Oleh |
| :--- | :--- | :--- |
| `main.py`, `database.py`, `database.sql`, `seed_users.py`, `security/*`, `routes/auth_routes.py`, `routes/__init__.py`, `templates/base.html`, `templates/pages/dashboard.html`, `templates/errors/*` | **Core / Anggota 1 (Lead)** | Hanya Lead — **jangan diubah sepihak!** Jika butuh helper/kolom baru, diskusikan dulu di grup. |
| `routes/admin_routes.py`<br>`templates/partials/nav_admin.html`<br>`templates/admin/*` | **Modul Admin HRD (Anggota 2)** | Hanya pemegang branch `feat/admin-crud` |
| `routes/finance_routes.py`<br>`templates/partials/nav_finance.html`<br>`templates/finance/*` | **Modul Staf Finance (Anggota 3)** | Hanya pemegang branch `feat/finance-payroll` |
| `routes/direktur_routes.py`<br>`templates/partials/nav_direktur.html`<br>`templates/direktur/*` | **Modul Direktur (Anggota 3)** | Hanya pemegang branch `feat/direktur-audit` |
| `static/css/*`, `static/js/*` (jika perlu file tambahan) | Per modul (beri prefix role) | Misal `static/js/admin.js`, `static/js/finance.js` (jangan gabung dalam 1 file!) |

> **Tips penting:**
> - **Mengaktifkan menu sidebar:** Edit hanya file `templates/partials/nav_<role>.html` milik sendiri (jangan edit `templates/base.html`!).
> - **Mengaktifkan tombol kartu di Dashboard:** Cukup tambahkan `"ready": True` pada item `upcoming_modules` di file `routes/<role>_routes.py` milik sendiri (jangan edit `templates/pages/dashboard.html`!).
> - **Membuat halaman HTML baru:** Simpan di folder sesuai role (`templates/admin/`, `templates/finance/`, atau `templates/direktur/`), lalu cukup `{% extends "base.html" %}`.
> - **Menambah banyak endpoint:** Tambahkan di `routes/<role>_routes.py`. Jika ingin memecah file router, buat misal `routes/admin_users.py` lalu daftarkan lewat `router.include_router(...)` di dalam `routes/admin_routes.py` — **tidak perlu menyentuh `main.py` atau `routes/__init__.py`**.

---

## 3. Langkah Pertama Setelah Clone (Untuk Teman / Anggota Tim)

Jalankan di **Windows PowerShell** (atau terminal):

```powershell
# 1. Clone repository
git clone https://github.com/asyabdqais/PayGuard.git
cd PayGuard

# 2. Pindah ke branch integrasi "dev" dan pastikan paling baru
git checkout dev
git pull origin dev

# 3. Buat branch fitur sendiri dari "dev" (JANGAN coding di main/dev!)
#    Contoh untuk Anggota 2:
git checkout -b feat/admin-crud
#    Contoh untuk Anggota 3:
#    git checkout -b feat/finance-payroll
```

Setelah itu, setup environment lokal (tidak akan ikut ter-push karena sudah masuk `.gitignore`):

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Import database.sql di phpMyAdmin, lalu jalankan:
python seed_users.py
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

---

## 4. Alur Kerja Harian Anti-Konflik

### A. Setiap Kali Mulai Coding
Ambil update terbaru dari `dev` ke branch fitur kamu:

```powershell
git checkout feat/admin-crud
git pull origin dev
```

### B. Saat Selesai Mengerjakan 1 Sub-Fitur (Commit Kecil & Sering)
Cek dulu file apa saja yang berubah agar tidak ada file milik orang lain atau file sensitif ikut masuk:

```powershell
git status
```

Pastikan yang muncul **hanya file di wilayah modul kamu** (TIDAK ada `.env`, `venv/`, `logs/activity.log`, atau file router milik teman lain). Lalu commit dan push branch fitur kamu:

```powershell
git add routes/admin_routes.py templates/partials/nav_admin.html templates/admin/
git commit -m "feat(admin): tambah CRUD users dan tombol revoke access"
git push -u origin feat/admin-crud
```

### C. Menggabungkan Kode Lewat Pull Request (PR)
1. Buka repository di GitHub: `https://github.com/asyabdqais/PayGuard`.
2. Klik **Compare & pull request** untuk branch kamu.
3. Pastikan arah merge-nya: **`base: dev` ← `compare: feat/...`** (**BUKAN** ke `main`!).
4. Isi checklist PR, minta teman/lead review, lalu klik **Merge pull request**.
5. Setelah di-merge, seluruh anggota tinggal menjalankan `git pull origin dev` di lokal masing-masing.

---

## 5. File yang Dilarang Di-commit (Sudah Dijaga `.gitignore`)

- `.env` (berisi password DB lokal & `SECRET_KEY` masing-masing laptop)
- `venv/` atau `.venv/`
- `__pycache__/`
- `logs/activity.log`
- `.vscode/` atau `.idea/`

> Jika menambah library Python baru ke `requirements.txt` atau mengubah struktur tabel di `database.sql`, **beri tahu grup dulu** lalu segera merge ke `dev` agar semua anggota menjalankan `pip install -r requirements.txt` / update DB.

---

## 6. Jika Suatu Saat Tetap Terjadi Merge Conflict

Jangan panik dan **jangan pernah memakai `git push --force`**. Lakukan langkah ini:

```powershell
# 1. Tarik versi terbaru dari dev ke branch kamu
git pull origin dev

# 2. Lihat file mana yang konflik
git status
```

3. Buka file yang ditandai `both modified` di VS Code. Cari tanda:
   ```text
   <<<<<<< HEAD
   (kode milik kamu)
   =======
   (kode terbaru dari dev)
   >>>>>>> origin/dev
   ```
4. Gabungkan kedua perubahan dengan rapi (hapus tanda `<<<<<<<`, `=======`, `>>>>>>>`), uji kembali aplikasi dengan `uvicorn main:app --reload`, lalu selesaikan merge:

```powershell
git add .
git commit -m "chore: selesaikan merge conflict dari dev"
git push
```
