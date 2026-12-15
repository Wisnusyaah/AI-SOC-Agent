---
name: dlp-removal
match:
  rule_group_name: "*DLP*"
  rule_instance_name: "*DLP*"
---
Alert tentang agen DLP yang dihapus, dimatikan, atau diubah. Pastikan dulu apakah perubahan benar-benar terjadi atau hanya dicoba, siapa pelakunya, proses induknya, dan apa tindakan Falcon. Pemasangan ulang oleh IT dan upaya menghindari pengawasan adalah hipotesis yang harus diuji dengan bukti proses, path, status pencegahan, dan alert terkait.

Ketiadaan tiket perubahan di telemetri Falcon berarti izin belum diketahui, bukan bukti tindakan tidak diizinkan. Jangan memilih `suspicious` hanya karena bukti izin tidak tersedia. Gunakan `true_positive` bila ada bukti positif aktivitas tidak sah atau upaya menghindari kontrol; `benign` bila bukti mendukung pemeliharaan yang sah; `false_positive` bila rule tidak benar-benar mendeteksi penghapusan/perubahan agen DLP; dan `inconclusive` bila fakta penting tentang aksi atau kecocokan rule belum dapat dipastikan. `suspicious` memerlukan risiko ancaman spesifik yang belum terselesaikan.

## Checks
- [wajib] aktor: Siapa yang menjalankan, dan dari proses induk apa?
- [wajib] aksi: Apa yang dijalankan, dan apakah Falcon hanya mendeteksi atau menghentikannya?
- izin: Adakah bukti tindakan ini diizinkan atau tidak diizinkan? Jika tidak ada, catat sebagai belum diketahui.
- pasang_ulang: Adakah tanda agen DLP dipasang kembali?
- terkait: Adakah alert lain di host ini di sekitar waktu yang sama?
