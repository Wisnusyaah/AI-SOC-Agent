---
name: sensor-test
match:
  name: "Demo*Pattern*"
  display_name: "TestTrigger*"
  description: "*for testing purposes*"
  cmdline: "*crowdstrike_test_*"
  filename: "*eicar*"
---
Alert pengujian sensor atau deteksi CrowdStrike Falcon (misalnya Demo*Pattern, TestTrigger*, perintah crowdstrike_test_*, skrip falcon_detection_test*, atau file uji EICAR). Pola ini dipakai untuk menguji apakah sensor EDR dan alur alert SOC berfungsi dengan baik.

Jangan langsung percaya hanya dari nama rule, perintah, atau nama file. Periksa command line lengkap, proses induk, proses turunan, aktivitas file, koneksi jaringan di NGSIEM, dan hasil threat intel (khusus file uji) untuk memastikan tidak ada payload berbahaya, C2, persistensi, atau aktivitas penyerang yang menumpang atau menyamarkan diri sebagai tes sensor.

- false_positive: bukti memastikan alert murni dipicu oleh pemicu uji sensor Falcon atau file uji EICAR tanpa payload berbahaya, proses turunan mencurigakan, koneksi jaringan mencurigakan, atau persistensi. Sesuai SOP SOC, alert pengujian sensor yang bersih bukan insiden keamanan sehingga wajib diklasifikasikan sebagai false_positive (bukan benign dan bukan suspicious), meskipun rule tes memang cocok dengan pemicunya.
- true_positive: bukti menunjukkan aktivitas berbahaya yang nyata, payload tidak sah, koneksi C2, persistensi, atau indikasi pelaku menyalahgunakan/menyamarkan perintah atau nama file uji (seperti crowdstrike_test_* atau eicar) untuk menjalankan malware sungguhan.
- suspicious: terdapat efek samping atau aktivitas tak terduga di luar pemicu tes (binary tak dikenal, koneksi keluar anomali, perubahan hak akses, atau perintah mencurigakan lain) yang risikonya belum terselesaikan.

Ketiadaan tiket perubahan atau bukti otorisasi formal dalam telemetri Falcon bukan alasan untuk memilih suspicious pada pengujian sensor yang bersih. Jangan menyebut aktivitas sudah "sah" atau "diotorisasi" secara formal jika tidak ada bukti tiket; catat di assessment.authorization bahwa bukti otorisasi formal belum tersedia dan sarankan konfirmasi singkat ke user atau tim terkait bila diperlukan.

Larangan rekomendasi: JANGAN PERNAH merekomendasikan exclusion, whitelist, suppression, atau tuning untuk menonaktifkan pola deteksi Demo*, TestTrigger*, crowdstrike_test_*, atau EICAR (jangan beri rekomendasi kind "tune" untuk rule uji sensor), karena rule tersebut dibutuhkan untuk memverifikasi kesehatan sensor EDR dan pipeline SOC.

## Checks
- [wajib] pemicu: Rule atau pola tes apa yang terpicu (nama rule, display_name, command line, atau file) dan apa tindakan Falcon?
- [wajib] aktor: Siapa user, proses induk, dan host yang menjalankan pemicu tes ini?
- [wajib] anomali: Apakah ada aktivitas berbahaya di luar pemicu tes (payload tambahan, proses turunan anomali, koneksi keluar, atau persistensi)? Jika bersih, jawab answered disertai kutipan tindakan Falcon atau command tes.
- terkait: Adakah alert pengujian sensor lain di host ini dalam rentang waktu yang sama (misalnya rangkaian critical hingga informational)?
