---
name: default
---
Alert endpoint yang tidak punya skill khusus. Tentukan apa yang terjadi, siapa pelakunya, dan apakah ada bukti bahwa aktivitas itu diizinkan.

## Checks
- [wajib] aktor: Siapa user dan proses induknya?
- [wajib] aksi: Apa yang dijalankan (command line, path) dan apa yang dilakukan Falcon?
- [wajib] izin: Adakah bukti aktivitas ini diizinkan atau tidak?
- terkait: Adakah alert lain di host ini di sekitar waktu yang sama?
- reputasi: Apa kata prevalence atau hash file tersebut?
