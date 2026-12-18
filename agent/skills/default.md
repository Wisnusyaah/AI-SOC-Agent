---
name: default
---
Alert endpoint yang tidak punya skill khusus. Tentukan apa yang terjadi, siapa pelakunya, dan apa tepatnya yang memicu rule. Cocokkan kondisi yang dimaksud rule dengan proses dan perilaku yang benar-benar terlihat; nama, tactic, dan severity alert bukan bukti bahwa aktivitasnya berbahaya. Pertimbangkan penjelasan legitimate dan false positive secara aktif, tetapi jangan menyimpulkan false positive hanya karena tidak menemukan bukti ancaman. Telemetri Falcon umumnya tidak membuktikan tiket atau otorisasi organisasi; jangan menganggap izin tidak ada hanya karena bukti itu tidak tersedia. Jika aktivitas terbukti terjadi tetapi izin atau risikonya belum jelas, jelaskan bukti spesifik yang masih kurang.

## Checks
- [wajib] aktor: Siapa user dan proses induknya?
- [wajib] aksi: Apa yang dijalankan (command line, path) dan apa yang dilakukan Falcon?
- izin: Adakah bukti aktivitas ini diizinkan atau tidak?
- terkait: Adakah alert lain di host ini di sekitar waktu yang sama?
- reputasi: Bagaimana global_prevalence dan local_prevalence file tersebut menurut data Falcon?
