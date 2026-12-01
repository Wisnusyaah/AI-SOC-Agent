---
name: custom-ioa
match:
  name: "*CustomTemplate*"
  tactic: "Custom Intelligence"
---
Alert dari rule buatan sendiri (Custom IOA). Rule buatan sendiri bisa terlalu lebar atau sedang diuji coba, jadi periksa apa yang dicocokkan rule dan apa yang dilakukan Falcon, bukan hanya nama rule-nya.

## Checks
- [wajib] rule: Rule apa yang terpicu (nama dan grupnya), dan apa yang dicocokkan?
- [wajib] tindakan_falcon: Apa yang dilakukan Falcon: hanya deteksi, dihentikan, atau diblokir?
- [wajib] keabsahan: Apakah file yang berjalan sah (lokasi, prevalence, proses induk)?
- dampak: Apa dampaknya bagi pengguna atau host?
- terkait: Adakah alert lain di host ini?
