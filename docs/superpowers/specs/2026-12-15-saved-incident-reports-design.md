# Desain: laporan insiden tersimpan, menu Laporan, halaman lebih rapi

Tanggal: 2026-12-15. Status: disetujui di chat. Menggantikan satu keputusan di
`2026-12-14-incident-report-design.md`: laporan **sekarang disimpan**.

## Tujuan

Laporan yang sudah dibuat (dan menghabiskan token AI) tidak hilang saat halaman di-refresh atau tab ditutup, bisa
dibuka lagi dari sebuah menu, dan halaman laporannya lebih rapi.

## Yang termasuk

- Setiap **Buat** menyimpan satu laporan di database. Alamat halaman menjadi `/report?id=<id>`.
- Koreksi teks di halaman tersimpan otomatis (jeda 1,5 detik setelah berhenti mengetik), dengan keterangan
  "Tersimpan 12:42". Saat tab ditutup dengan koreksi yang belum terkirim, dikirim sekali lagi.
- **Buat ulang** membuat laporan baru; yang lama tetap ada sampai dihapus.
- Menu sidebar **Laporan** (setelah Triage): daftar laporan tersimpan (judul, host, severity, prioritas, jumlah
  alert, waktu), **Buka** (tab baru) dan **Hapus** (dengan konfirmasi).
- Halaman laporan dirapikan: bar atas (kembali ke Laporan, judul, status simpan, Simpan PDF, Buat ulang, Hapus),
  pemilihan alert sebagai kartu dengan severity berwarna dan "mungkin terkait" yang bisa dilipat, pesan dan error
  yang jelas. Hasil cetak PDF tetap tanpa semua itu.

## Yang tidak termasuk

- Versi atau riwayat koreksi, berbagi, ekspor selain PDF, pencarian di daftar, tab "Reports" di Settings (rangkuman
  chat) tidak diubah.

## Yang membuat hasilnya gagal

- Laporan yang sudah dibuat hilang karena penyimpanan gagal: bila database tidak bisa dipakai, laporan tetap
  ditampilkan dan halaman bilang jelas bahwa laporannya **belum tersimpan**.
- Koreksi tersimpan di laporan yang salah, atau menimpa laporan lain.
- Isi yang dikirim saat menyimpan merusak halaman (teks selalu tampil sebagai teks, bukan HTML).

## Pendekatan yang dipertimbangkan

- localStorage browser: tanpa migrasi, tetapi hilang saat browser dibersihkan, tidak ada di komputer lain, dan tidak
  bisa jadi daftar di menu. Ditolak.
- File di disk: bisa, tetapi sebagian besar data aplikasi sudah di database dan daftar perlu urutan dan hapus yang
  aman. Ditolak.
- **Dipilih:** tabel `incident_reports` di database yang sama.

## Keputusan penyusun (silakan koreksi)

- Satu baris per laporan: `id`, `title`, `detection_id` (alert asal), `host`, `severity`, `priority`, `alert_count`,
  `document` (JSON seperti yang dirender halaman), `created_by`, `created_at`, `updated_at`.
- API terpisah di `/api/saved-reports` (daftar, buka, simpan koreksi, hapus); pembuatan tetap lewat
  `POST /api/incident-report/{detection_id}` dan sekarang mengembalikan `id` dan `saved`.
- Menyimpan koreksi mengganti seluruh `document`; bentuknya diperiksa dan dibatasi 2 MB.
- Link kembali memakai `/#laporan`, yang membuka menu Laporan.
- Pembuatan laporan tetap dicatat di Audit; penghapusan tidak.
