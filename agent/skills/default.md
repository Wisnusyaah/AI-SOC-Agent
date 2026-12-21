---
name: default
---
Alert endpoint yang tidak punya skill khusus. Tentukan apa yang terjadi, siapa pelakunya, dan apa tepatnya yang memicu rule. Cocokkan kondisi yang dimaksud rule dengan proses dan perilaku yang benar-benar terlihat; nama, tactic, dan severity alert bukan bukti bahwa aktivitasnya berbahaya. Pertimbangkan penjelasan legitimate dan false positive secara aktif, tetapi jangan menyimpulkan false positive hanya karena tidak menemukan bukti ancaman. Jika bukti menunjukkan perilaku sebenarnya tidak cocok dengan rule (rule_fit = mismatch) dan tidak ada ancaman lain, pilih false_positive, bukan benign. Telemetri Falcon umumnya tidak membuktikan tiket atau otorisasi organisasi; catat status otorisasi di assessment.authorization dan jangan menganggap izin tidak ada hanya karena bukti tiket tidak tersedia. Jika aktivitas terbukti terjadi tetapi risikonya belum jelas, jelaskan bukti spesifik yang masih kurang.

## Checks
- [wajib] aktor: Siapa user dan proses induknya?
- [wajib] aksi: Apa yang dijalankan (command line, path) dan apa yang dilakukan Falcon?
- dampak: Apa dampak yang teramati pada host (perubahan file, proses turunan, koneksi jaringan, atau tindakan pencegahan Falcon)?
- terkait: Adakah alert lain di host ini di sekitar waktu yang sama?
- reputasi: Bagaimana global_prevalence dan local_prevalence file tersebut menurut data Falcon?
