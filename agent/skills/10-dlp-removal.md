---
name: dlp-removal
match:
  rule_group_name: "*DLP*"
  rule_instance_name: "*DLP*"
---
Alert tentang agen DLP yang dihapus, dimatikan, atau diubah. Tindakan ini bisa sah (pemasangan ulang oleh tim IT) atau upaya menghindari pengawasan. Yang membedakan adalah izin, bukan perintahnya.

## Checks
- [wajib] aktor: Siapa yang menjalankan, dan dari proses induk apa?
- [wajib] aksi: Apa yang dijalankan, dan apakah Falcon hanya mendeteksi atau menghentikannya?
- [wajib] izin: Adakah bukti tindakan ini diizinkan atau tidak diizinkan?
- pasang_ulang: Adakah tanda agen DLP dipasang kembali?
- terkait: Adakah alert lain di host ini di sekitar waktu yang sama?
