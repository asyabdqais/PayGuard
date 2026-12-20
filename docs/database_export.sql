-- ============================================================================
-- PayGuard — Full Database Export (Schema + Bcrypt Users + Demo Data + Audit Logs)
-- Diekspor pada: 2026-12-20 00:53:32 WIB
-- Siap diimport langsung melalui phpMyAdmin (XAMPP) untuk penilaian Tugas Besar.
-- Akun default: admin/admin123, finance/finance123, direktur/direktur123
-- ============================================================================

SET FOREIGN_KEY_CHECKS = 0;

-- ============================================================================
-- PayGuard — Skema Database MySQL (db_penggajian)
-- Sistem Penggajian Karyawan Berbasis Keamanan Informasi A5
-- ============================================================================
-- Cara import (XAMPP):
--   1. Jalankan MySQL di XAMPP Control Panel.
--   2. Buka phpMyAdmin -> tab Import -> pilih file database.sql ini -> Go.
--   3. Setelah import selesai, jalankan "python seed_users.py" untuk membuat
--      3 akun default (admin, finance, direktur) dengan hash Bcrypt asli.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `db_penggajian`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `db_penggajian`;

-- ----------------------------------------------------------------------------
-- 1. Tabel users (Pilar 1 Authentication, Pilar 2 RBAC, Pilar 3 Revoking)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `username` VARCHAR(50) NOT NULL,
    `nama_lengkap` VARCHAR(100) NOT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `role` ENUM('admin', 'finance', 'direktur') NOT NULL,
    `is_active` TINYINT(1) NOT NULL DEFAULT 1 COMMENT '1 = aktif, 0 = dicabut (Revoking Access)',
    `failed_attempts` INT NOT NULL DEFAULT 0 COMMENT 'Penghitung salah password brute-force',
    `locked_until` DATETIME NULL DEFAULT NULL COMMENT 'Waktu akhir lockout 30 detik (WIB)',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT `uq_users_username` UNIQUE (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. Tabel karyawan (Data Master Karyawan — dikelola Admin HRD)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `karyawan` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `nip` VARCHAR(30) NOT NULL,
    `nama` VARCHAR(100) NOT NULL,
    `jabatan` VARCHAR(100) NOT NULL,
    `gaji_pokok` DECIMAL(15, 2) NOT NULL DEFAULT 0.00,
    `no_rekening` VARCHAR(50) NOT NULL,
    `status` ENUM('aktif', 'nonaktif') NOT NULL DEFAULT 'aktif',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT `uq_karyawan_nip` UNIQUE (`nip`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. Tabel penggajian (Transaksi Gaji — Finance input draft, Direktur approve)
--    UNIQUE(karyawan_id, periode_bulan) mencegah input periode ganda (Denying)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `penggajian` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `karyawan_id` INT NOT NULL,
    `periode_bulan` VARCHAR(7) NOT NULL COMMENT 'Format YYYY-MM, contoh: 2026-12',
    `gaji_pokok` DECIMAL(15, 2) NOT NULL DEFAULT 0.00,
    `tunjangan` DECIMAL(15, 2) NOT NULL DEFAULT 0.00,
    `potongan` DECIMAL(15, 2) NOT NULL DEFAULT 0.00,
    `total_gaji` DECIMAL(15, 2) NOT NULL DEFAULT 0.00,
    `status` ENUM('draft', 'final') NOT NULL DEFAULT 'draft',
    `diproses_oleh` INT NOT NULL,
    `disetujui_oleh` INT NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT `uq_karyawan_periode` UNIQUE (`karyawan_id`, `periode_bulan`),
    CONSTRAINT `fk_penggajian_karyawan`
        FOREIGN KEY (`karyawan_id`) REFERENCES `karyawan` (`id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_penggajian_diproses`
        FOREIGN KEY (`diproses_oleh`) REFERENCES `users` (`id`)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT `fk_penggajian_disetujui`
        FOREIGN KEY (`disetujui_oleh`) REFERENCES `users` (`id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. Tabel audit_logs (Pilar 4 Accountability — Rekam Jejak Database)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `user_id` INT NULL DEFAULT NULL,
    `username` VARCHAR(50) NULL DEFAULT NULL,
    `role` VARCHAR(20) NULL DEFAULT NULL,
    `aksi` VARCHAR(50) NOT NULL,
    `tabel_target` VARCHAR(50) NULL DEFAULT NULL,
    `deskripsi` TEXT NULL,
    `ip_address` VARCHAR(45) NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_audit_created_at` (`created_at`),
    INDEX `idx_audit_aksi` (`aksi`),
    CONSTRAINT `fk_audit_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

TRUNCATE TABLE `audit_logs`;
TRUNCATE TABLE `penggajian`;
TRUNCATE TABLE `karyawan`;
TRUNCATE TABLE `users`;

-- ----------------------------------------------------------------------------
-- Data Tabel `users` (Hash Bcrypt Asli — Cost Factor 12)
-- ----------------------------------------------------------------------------
INSERT INTO `users` (`id`, `username`, `nama_lengkap`, `password_hash`, `role`, `is_active`, `failed_attempts`, `locked_until`, `created_at`) VALUES
    (1, 'admin', 'Rina Kusuma (Admin HRD)', '$2b$12$tUu9OwxEygQEWgfKANzQeeqVZ1NImxCjF.8sP7TmiRrhqj4G45dEG', 'admin', 1, 0, NULL, '2026-12-20 00:50:18'),
    (2, 'finance', 'Budi Santoso (Staf Finance)', '$2b$12$hl6FzHVIHy/uGvmewAY/V.y1UH1/qENOjQxmx7N6yhL9xVZ6A8MLS', 'finance', 1, 0, NULL, '2026-12-20 00:50:19'),
    (3, 'direktur', 'Hendra Wijaya (Direktur)', '$2b$12$vCvA3N121AEH7b/7nCH2.e8HIDfKwop2JkR.hj71atI1tQQSaYZKm', 'direktur', 1, 0, NULL, '2026-12-20 00:50:19'),
    (4, 'staff_audit', 'Fajar Pratama (Staf Finance)', '$2b$12$SPEEkMHuYBX2ONtYr5r4LuPqe/F5yegntnS0oJE14fjK4Wi0zYMC6', 'finance', 1, 0, NULL, '2026-12-20 00:50:19'),
    (5, 'finance_eks', 'Dewi Anggraini (Eks Finance)', '$2b$12$UIm2XiZX2jYSVitOYP/HceMjXyqRchCO7aDayepUwF0S7gAFnCk2m', 'finance', 0, 0, NULL, '2026-12-20 00:50:19');

-- ----------------------------------------------------------------------------
-- Data Tabel `karyawan`
-- ----------------------------------------------------------------------------
INSERT INTO `karyawan` (`id`, `nip`, `nama`, `jabatan`, `gaji_pokok`, `no_rekening`, `status`, `created_at`) VALUES
    (1, 'EMP-2026-001', 'Andi Pratama', 'Senior Backend Engineer', 12500000.00, '1420009812341', 'aktif', '2026-12-20 00:50:19'),
    (2, 'EMP-2026-002', 'Siti Rahmawati', 'UI/UX Product Designer', 9800000.00, '1420009812342', 'aktif', '2026-12-20 00:50:19'),
    (3, 'EMP-2026-003', 'Dimas Nugroho', 'Information Security Analyst', 11200000.00, '1420009812343', 'aktif', '2026-12-20 00:50:19'),
    (4, 'EMP-2026-004', 'Lestari Putri', 'HR & Payroll Specialist', 8500000.00, '1420009812344', 'aktif', '2026-12-20 00:50:19'),
    (5, 'EMP-2026-005', 'Bagas Mahendra', 'Junior QA Engineer', 7200000.00, '1420009812345', 'nonaktif', '2026-12-20 00:50:19');

-- ----------------------------------------------------------------------------
-- Data Tabel `penggajian` (Contoh Kombinasi Status Draft & Final)
-- ----------------------------------------------------------------------------
INSERT INTO `penggajian` (`id`, `karyawan_id`, `periode_bulan`, `gaji_pokok`, `tunjangan`, `potongan`, `total_gaji`, `status`, `diproses_oleh`, `disetujui_oleh`, `created_at`) VALUES
    (1, 1, '2026-12', 12500000.00, 1500000.00, 250000.00, 13750000.00, 'final', 2, 3, '2026-12-20 00:51:32'),
    (2, 2, '2026-12', 9800000.00, 1200000.00, 200000.00, 10800000.00, 'final', 2, 3, '2026-12-20 00:51:32'),
    (3, 3, '2026-12', 11200000.00, 1000000.00, 150000.00, 12050000.00, 'draft', 2, NULL, '2026-12-20 00:51:32'),
    (4, 4, '2026-12', 8500000.00, 800000.00, 100000.00, 9200000.00, 'draft', 2, NULL, '2026-12-20 00:51:32');

-- ----------------------------------------------------------------------------
-- Data Tabel `audit_logs` (Seluruh Catatan Audit Tersinkronisasi)
-- ----------------------------------------------------------------------------
INSERT INTO `audit_logs` (`id`, `user_id`, `username`, `role`, `aksi`, `tabel_target`, `deskripsi`, `ip_address`, `created_at`) VALUES
    (1, 2, 'finance', 'finance', 'LOGIN_SUCCESS', 'users', 'Pengguna ''finance'' (finance) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:51:30'),
    (2, 2, 'finance', 'finance', 'CREATE_PAYROLL', 'penggajian', 'Staf Finance ''finance'' membuat draft gaji #1 untuk ''Andi Pratama'' (NIP: EMP-2026-001, periode: 2026-12, gaji pokok: Rp 12,500,000, tunjangan: Rp 1,500,000, potongan: Rp 250,000, total: Rp 13,750,000).', '127.0.0.1', '2026-12-20 00:51:32'),
    (3, 2, 'finance', 'finance', 'CREATE_PAYROLL', 'penggajian', 'Staf Finance ''finance'' membuat draft gaji #2 untuk ''Siti Rahmawati'' (NIP: EMP-2026-002, periode: 2026-12, gaji pokok: Rp 9,800,000, tunjangan: Rp 1,200,000, potongan: Rp 200,000, total: Rp 10,800,000).', '127.0.0.1', '2026-12-20 00:51:32'),
    (4, 2, 'finance', 'finance', 'CREATE_PAYROLL', 'penggajian', 'Staf Finance ''finance'' membuat draft gaji #3 untuk ''Dimas Nugroho'' (NIP: EMP-2026-003, periode: 2026-12, gaji pokok: Rp 11,200,000, tunjangan: Rp 1,000,000, potongan: Rp 150,000, total: Rp 12,050,000).', '127.0.0.1', '2026-12-20 00:51:32'),
    (5, 2, 'finance', 'finance', 'CREATE_PAYROLL', 'penggajian', 'Staf Finance ''finance'' membuat draft gaji #4 untuk ''Lestari Putri'' (NIP: EMP-2026-004, periode: 2026-12, gaji pokok: Rp 8,500,000, tunjangan: Rp 800,000, potongan: Rp 100,000, total: Rp 9,200,000).', '127.0.0.1', '2026-12-20 00:51:32'),
    (6, 2, 'finance', 'finance', 'LOGOUT', 'users', 'Pengguna ''finance'' (finance) keluar dari sistem.', '127.0.0.1', '2026-12-20 00:51:32'),
    (7, 3, 'direktur', 'direktur', 'LOGIN_SUCCESS', 'users', 'Pengguna ''direktur'' (direktur) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:51:34'),
    (8, 3, 'direktur', 'direktur', 'APPROVE_PAYROLL', 'penggajian', 'Direktur ''direktur'' mengesahkan (APPROVE FINAL) slip gaji #1 milik ''Andi Pratama'' (NIP: EMP-2026-001, periode: 2026-12, total gaji: Rp 13,750,000).', '127.0.0.1', '2026-12-20 00:51:35'),
    (9, 3, 'direktur', 'direktur', 'APPROVE_PAYROLL', 'penggajian', 'Direktur ''direktur'' mengesahkan (APPROVE FINAL) slip gaji #2 milik ''Siti Rahmawati'' (NIP: EMP-2026-002, periode: 2026-12, total gaji: Rp 10,800,000).', '127.0.0.1', '2026-12-20 00:51:35'),
    (10, 3, 'direktur', 'direktur', 'LOGOUT', 'users', 'Pengguna ''direktur'' (direktur) keluar dari sistem.', '127.0.0.1', '2026-12-20 00:51:35'),
    (11, 4, 'staff_audit', 'finance', 'LOGIN_FAILED', 'users', 'Password salah untuk akun ''staff_audit'' (percobaan 1/3).', '127.0.0.1', '2026-12-20 00:51:37'),
    (12, 4, 'staff_audit', 'finance', 'LOGIN_FAILED', 'users', 'Password salah untuk akun ''staff_audit'' (percobaan 2/3).', '127.0.0.1', '2026-12-20 00:51:40'),
    (13, 4, 'staff_audit', 'finance', 'LOCKOUT', 'users', 'Akun ''staff_audit'' diblokir selama 30 detik setelah 3x gagal login berturut-turut.', '127.0.0.1', '2026-12-20 00:51:42'),
    (14, 5, 'finance_eks', 'finance', 'LOGIN_SUCCESS', 'users', 'Pengguna ''finance_eks'' (finance) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:51:47'),
    (15, 1, 'admin', 'admin', 'LOGIN_SUCCESS', 'users', 'Pengguna ''admin'' (admin) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:51:49'),
    (16, 1, 'admin', 'admin', 'REVOKE_ACCESS', 'users', 'Admin ''admin'' mencabut akses (revoke) akun ''finance_eks'' (ID #5, role: finance).', '127.0.0.1', '2026-12-20 00:51:51'),
    (17, 5, 'finance_eks', 'finance', 'REVOKE_ACCESS', 'users', 'Sesi pengguna ''finance_eks'' diputus otomatis (force logout) karena akun berstatus nonaktif di database.', '127.0.0.1', '2026-12-20 00:51:51'),
    (18, 1, 'admin', 'admin', 'LOCK_SCREEN', 'users', 'Pengguna ''admin'' mengunci layar secara manual.', '127.0.0.1', '2026-12-20 00:51:52'),
    (19, 1, 'admin', 'admin', 'UNLOCK_SCREEN', 'users', 'Pengguna ''admin'' berhasil membuka kunci layar.', '127.0.0.1', '2026-12-20 00:51:53'),
    (20, 1, 'admin', 'admin', 'ILLEGAL_ACCESS_403', 'route_access', 'Percobaan akses ilegal ke ''/direktur/laporan'' oleh ''admin'' (role: admin; role diizinkan: direktur).', '127.0.0.1', '2026-12-20 00:51:55'),
    (21, 1, 'admin', 'admin', 'LOGOUT', 'users', 'Pengguna ''admin'' (admin) keluar dari sistem.', '127.0.0.1', '2026-12-20 00:51:56'),
    (22, 2, 'finance', 'finance', 'LOGIN_SUCCESS', 'users', 'Pengguna ''finance'' (finance) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:51:58'),
    (23, 2, 'finance', 'finance', 'WORKING_HOURS_DENIED', 'route_access', 'Akses Staf Finance ''finance'' ke /finance/dashboard ditolak karena di luar jam kerja (08:00–17:00 WIB; waktu server: 00:51:58 WIB).', '127.0.0.1', '2026-12-20 00:51:58'),
    (24, 2, 'finance', 'finance', 'WORKING_HOURS_DENIED', 'route_access', 'Akses Staf Finance ''finance'' ke /finance/dashboard ditolak karena di luar jam kerja (08:00–17:00 WIB; waktu server: 00:51:59 WIB).', '127.0.0.1', '2026-12-20 00:51:59'),
    (25, 2, 'finance', 'finance', 'LOGOUT', 'users', 'Pengguna ''finance'' (finance) keluar dari sistem.', '127.0.0.1', '2026-12-20 00:52:00'),
    (26, 2, 'finance', 'finance', 'LOGIN_SUCCESS', 'users', 'Pengguna ''finance'' (finance) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:52:02'),
    (27, 2, 'finance', 'finance', 'DENY_DUPLICATE_PAYROLL', 'penggajian', 'Denying Access: Staf Finance ''finance'' mencoba menginput gaji ganda untuk karyawan ''Andi Pratama'' (NIP: EMP-2026-001) pada periode 2026-12 (sudah ada pada ID #1).', '127.0.0.1', '2026-12-20 00:52:04'),
    (28, 2, 'finance', 'finance', 'LOGOUT', 'users', 'Pengguna ''finance'' (finance) keluar dari sistem.', '127.0.0.1', '2026-12-20 00:52:10'),
    (29, 3, 'direktur', 'direktur', 'LOGIN_SUCCESS', 'users', 'Pengguna ''direktur'' (direktur) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:52:12'),
    (30, 3, 'direktur', 'direktur', 'LOGOUT', 'users', 'Pengguna ''direktur'' (direktur) keluar dari sistem.', '127.0.0.1', '2026-12-20 00:52:17'),
    (31, 1, 'admin', 'admin', 'LOGIN_SUCCESS', 'users', 'Pengguna ''admin'' (admin) berhasil login ke sistem.', '127.0.0.1', '2026-12-20 00:52:19');

SET FOREIGN_KEY_CHECKS = 1;
