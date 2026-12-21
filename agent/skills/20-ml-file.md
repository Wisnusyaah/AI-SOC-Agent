---
name: ml-file
match:
  tactic: "Machine Learning"
---
Alert dari machine learning Falcon (sensor atau cloud): sebuah file dinilai mirip malware, misalnya karena entropi tinggi, packing, atau kemiripan dengan malware yang dikenal. Alert ini tidak punya proses, command line, atau proses induk. Datanya adalah file (path di ioc_description atau quarantined_files), hash, confidence (makin kecil makin lemah, 10 adalah yang terendah) dan tindakan Falcon. Proses dan user yang menulis atau memuat file hanya terlihat di <ngsiem_data>.

Pertanyaannya adalah apakah file ini berbahaya, bukan apakah aktivitasnya diizinkan. Path saja tidak cukup, karena malware bisa ditaruh di folder mana pun. Yang membedakan adalah asal file: proses yang menulisnya, apakah file sesuai dengan artefak yang dihasilkan, dan apakah ada perilaku berbahaya sesudahnya. Nilai apakah bukti yang diamati benar-benar mendukung alasan deteksi ML, bukan hanya mengulang label atau confidence Falcon. Hati-hati pada alert OnWrite ML: field global_prevalence dan local_prevalence di level proses sering merujuk pada proses penulis (seperti explorer.exe atau unzip), bukan file target yang dikarantina, sehingga tidak boleh dikutip sebagai reputasi file target.

- false_positive: bukti menunjukkan file merupakan artefak legitimate yang konsisten dengan asal dan konteks pembuatannya (contohnya tool build atau installer yang menulis ke folder hasil build; daftar tool ini hanya contoh), deteksi ML lemah, dan tidak ada perilaku berbahaya. Ketiadaan hit threat intel saja tidak cukup.
- true_positive: threat intel mengonfirmasi keluarga malware yang jelas (misalnya hit pada Vareon dengan confidence tinggi/terkait threat actor, hit pada MalwareBazaar atau ThreatFox, atau konsensus kuat banyak engine di VirusTotal disertai bukti asal tidak tepercaya atau metadata palsu), atau file datang dari luar (browser, curl, lampiran email) lalu dijalankan, atau ada perilaku berbahaya setelahnya.
- benign: file dan aktivitas terkait terkonfirmasi legitimate, tetapi rule ML tetap mendeteksi karakteristik file yang memang ada.
- suspicious: file memang ada dan asal atau risikonya belum dapat dipastikan, atau hanya ada deteksi heuristik VirusTotal rendah hingga sedang atau penyebutan Vareon confidence rendah tanpa konfirmasi keluarga malware dari MalwareBazaar/ThreatFox serta tanpa eksekusi (terutama pada binary rilis, hasil kompilasi, atau review software yang rentan memicu false positive ML), atau file datang dari luar tanpa tanda berbahaya. Jangan pilih ini hanya karena alert ML menyala jika bukti menunjukkan artefak legitimate yang cocok dengan konteks build/installer.

## Checks
- [wajib] file: File apa yang dideteksi, di path mana, dan apa hash-nya?
- [wajib] asal: Proses dan user apa yang menulis atau memuat file ini?
- [wajib] tindakan_falcon: Berapa confidence ML-nya, dan apa yang dilakukan Falcon (karantina atau hanya deteksi)?
- perilaku: Apakah file sempat dijalankan, membuka koneksi, atau memunculkan proses lain? Jika file langsung dikarantina dan telemetri tidak menunjukkan eksekusi, jawab dengan status answered disertai kutipan status karantina atau tindakan Falcon.
- reputasi: Bagaimana prevalensi file target menurut data Falcon? Jangan kutip global_prevalence/local_prevalence milik proses penulis (seperti explorer.exe atau unzip) pada alert OnWrite; pakai status unknown jika prevalensi file target tidak ada.
- terkait: Adakah alert lain di host ini dengan hash yang sama atau di sekitar waktu yang sama?
