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

-- ----------------------------------------------------------------------------
-- 5. Data Contoh Karyawan (4 Data Awal)
-- ----------------------------------------------------------------------------
INSERT IGNORE INTO `karyawan` (`nip`, `nama`, `jabatan`, `gaji_pokok`, `no_rekening`, `status`) VALUES
    ('EMP-2026-001', 'Andi Pratama', 'Senior Backend Engineer', 12500000.00, '1420009812341', 'aktif'),
    ('EMP-2026-002', 'Siti Rahmawati', 'UI/UX Product Designer', 9800000.00, '1420009812342', 'aktif'),
    ('EMP-2026-003', 'Dimas Nugroho', 'Information Security Analyst', 11200000.00, '1420009812343', 'aktif'),
    ('EMP-2026-004', 'Lestari Putri', 'HR & Payroll Specialist', 8500000.00, '1420009812344', 'aktif');

-- Catatan: Jalankan "python seed_users.py" untuk mengisi 3 akun default
-- (admin/admin123, finance/finance123, direktur/direktur123) dengan Bcrypt asli.
