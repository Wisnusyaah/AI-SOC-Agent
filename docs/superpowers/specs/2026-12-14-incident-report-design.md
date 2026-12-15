# Desain: draf laporan insiden (PDF)

Tanggal: 2026-12-14. Status: disetujui.

## Tujuan

Analis bisa membuat draf laporan insiden dari alert yang ada, tanpa mengetik ulang dan tanpa kolom yang harus
diisi manual. Laporan adalah **alat bantu**, bukan dokumen final: teksnya boleh dikoreksi sebelum disimpan.

## Yang termasuk

- Tombol **Buat laporan** di detail alert (menu Detection). Laporan hanya dibuat saat tombol diklik.
- Satu laporan per kejadian (satu atau beberapa alert).
- Hasil berupa PDF bertanda DRAF, dalam Bahasa Indonesia.

## Alur

1. Klik **Buat laporan**, pilih alert "mungkin terkait" kalau perlu.
2. Laporan terbuka sebagai halaman pratinjau. Teksnya boleh dikoreksi langsung di halaman itu (tidak wajib).
3. Klik **Simpan PDF**, lalu pilih "Save as PDF" di dialog cetak browser.

## Yang tidak termasuk

- Pembuatan otomatis setelah triage.
- Tiket atau nomor tiket.
- Penyimpanan laporan atau koreksinya, persetujuan, dan penguncian.
- Rekap mingguan atau bulanan.
- Perubahan pada menu Reports yang ada.

## Yang membuat hasilnya gagal

- Laporan menyatakan tindakan sudah dilakukan (misalnya host sudah diisolasi). Aplikasi hanya membaca Falcon dan
  tidak punya data tindakan.
- Jam, akun, host, hash, atau command line yang tidak ada di data.
- Ada bab yang meminta analis mengisi sendiri.

## Pengelompokan kejadian

- Anggota otomatis: semua alert dengan `aggregate_id` Falcon yang sama dengan alert yang dibuka.
- "Mungkin terkait": alert lain di host yang sama, berjarak paling jauh 24 jam dari salah satu anggota. Tidak
  tercentang; analis boleh mencentang. Mencentang itu pilihan, bukan syarat.
- Alert tanpa `aggregate_id` menjadi kejadian sendiri.
- Yang bisa menjadi anggota hanya alert yang sudah tersimpan di aplikasi. Alert yang tidak pernah masuk (di luar
  jendela poll, atau sudah ditutup saat poll hanya mengambil yang terbuka) tidak ikut.
- Saat laporan dibuat, status dan resolusi tiap anggota dibaca ulang dari Falcon, karena salinan yang tersimpan
  bisa sudah usang. Kalau Falcon tidak bisa dihubungi, dipakai data tersimpan dan laporan menyebut waktu poll
  terakhirnya.
- Alert berulang (`duplicate`) yang menjadi anggota memakai hasil triage alert aslinya. Jumlah pengulangan
  ditulis, tidak dirinci satu per satu.

`aggregate_id` belum disimpan aplikasi. Perlu:

- disimpan saat alert masuk;
- ikut diperbarui untuk alert yang sudah dikenal saat poll berikutnya;
- diisi sekali untuk alert lama dengan membaca ulang dari Falcon. Alert yang sudah tidak ada di Falcon dibiarkan
  tanpa nilai.

## Susunan laporan

Kolom "Sumber": **kode** berarti dicetak langsung dari data, **AI** berarti teks yang disusun AI.

| Bab | Isi | Sumber |
|---|---|---|
| 1. Deskripsi Insiden | Cerita kejadian | AI |
| 2. User Terdampak | Akun dan host di alert | kode |
| 3. Incident Timeline | Hanya kejadian di host, satu baris per proses, jam sampai detik | kode (AI hanya memilih event dan memberi keterangan) |
| 4.1.1 Pemberitahuan Awal [Nama Insiden] | Nama insiden; alert pertama: waktu, severity, host | AI (nama), kode (data) |
| 4.1.2 Analisis Awal dan Pengumpulan Evidence | Satu tabel semua alert (jam, akun, command line, aksi Falcon) dan satu baris cek hash per file. Bukti dan checklist triage tidak disalin | kode, dengan pengantar dari AI |
| 4.2.1 Penentuan Severity Insiden dan Prioritas Insiden | Severity tertinggi di antara alert; prioritas P1–P4 dan alasannya | kode (severity), AI (prioritas) |
| 4.3.1 Analisis Aktivitas | Apa yang dilakukan proses, dampak, yang belum diketahui | AI |
| 4.4 Rekomendasi Remediasi | Langkah yang disarankan | AI, dari rekomendasi triage |
| 5. Kesimpulan | Verdict agent per alert, keputusan analis di Falcon, lalu kesimpulan | kode (tabel), AI (kesimpulan) |
| 6. Lessons Learned | Poin pelajaran dari temuan kejadian ini | AI |

Setiap halaman bertanda DRAF, dan ada satu kalimat bahwa narasinya disusun dengan bantuan AI.

## Pemanggilan AI

- Satu panggilan per laporan, memakai provider dan model yang sedang aktif, tanpa tool.
- AI menerima data alert anggota, hasil triage tersimpan, dan status serta resolusi dari analis. Laporan bukan
  second opinion, jadi mode blind tidak berlaku. Teks laporan tidak disimpan sebagai finding, sehingga angka
  kecocokan agent dengan analis tidak terpengaruh.
- Email disamarkan sebelum dikirim, lalu dikembalikan di dokumen.
- Jawaban AI berupa JSON dengan satu teks per bagian. Jika tidak valid, diulang sekali.
- Aturan untuk AI: hanya memakai data yang diberikan; remediasi ditulis sebagai saran; kalau analis dan agent
  berbeda pendapat, sebutkan keduanya.
- Isi alert diperlakukan sebagai data, bukan instruksi.

## Kasus khusus

- Data yang memang tidak ada (misalnya alert tanpa proses atau akun) ditulis "tidak tercatat di data", bukan
  dikosongkan dan bukan diisi perkiraan.
- Ada anggota yang belum di-triage atau triage-nya gagal: laporan tetap dibuat dan alert itu ditandai belum
  dianalisis.
- AI gagal atau tidak terkonfigurasi: tampil pesan error, tidak ada laporan setengah jadi.
- Command line dan teks alert bisa berisi apa saja, termasuk kode. Semuanya ditampilkan sebagai teks, tidak
  pernah sebagai HTML.
- Verdict berbeda antar alert: semuanya ditampilkan, tidak dirata-ratakan.

## Pendekatan yang dipertimbangkan

**Pengelompokan**

- `aggregate_id` saja: otomatis dan mengikuti rangkaian proses, tetapi tidak menangkap rangkaian lain.
- Host dan jarak waktu: menangkap lebih banyak, tetapi bisa mencampur yang tidak berhubungan.
- **Dipilih:** `aggregate_id`, ditambah centang manual untuk alert lain di host yang sama.

**Penyusunan isi**

- Template murni tanpa AI: gratis dan konsisten, tetapi narasi beberapa alert menjadi tempelan data.
- AI menulis seluruh dokumen: paling luwes, tetapi jam dan hash bisa salah atau dikarang.
- **Dipilih:** fakta dicetak kode, narasi ditulis AI.

**File PDF**

- Pustaka PDF di server (misalnya `fpdf2`): file langsung terunduh, tetapi menambah dependensi yang belum
  terpasang, sebagian terkompilasi dan bisa diblokir Windows Application Control. Koreksi teks juga tidak bisa.
- **Dipilih:** halaman pratinjau dengan gaya cetak, disimpan lewat dialog cetak browser. Tanpa dependensi baru,
  teks bisa dikoreksi dulu. Kekurangannya satu langkah tambahan di dialog cetak.

## Keputusan yang diambil penyusun (silakan koreksi)

- Laporan tidak disimpan di server; setiap klik membuat ulang dan memanggil AI lagi.
- Skala prioritas P1–P4 (P1 paling mendesak).
- Jarak "mungkin terkait" 24 jam.
- Pembuatan laporan dicatat di audit log, dan token AI masuk ke halaman Cost.
- Belum memakai kop atau template perusahaan; tampilan dibuat polos.

## Diserahkan ke pembuat

Nama modul dan endpoint, bentuk JSON jawaban AI, batas panjang data yang dikirim ke AI, gaya tabel, dan susunan
test.
