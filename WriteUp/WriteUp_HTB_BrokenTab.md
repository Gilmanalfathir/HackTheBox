# Writeup HTB Sherlock: Broken Tab
> by Gilman Nahdi Al-fathir

## Sherlock Scenario
A seemingly legitimate browser extension becomes the entry point for a security incident. Following a browser crash, forensic artifacts reveal a downloaded extension, a second-stage payload, and a component that allows the extension to interact with the operating system. By correlating browser history, Sysmon logs, and network captures, investigators must reconstruct the execution chain, uncover encrypted command-and-control communications, and trace the theft of financial information.

## STEPS

### Triase artefak
mencari file target didalam folder, 
![image](Screenshot%202026-12-22%20at%2022.41.31.png)

beberapa temuan penting yaitu Browser History berupa database SQLite, Crash Dumps berupa 3 file Minidump, Versi Chrome 144.0.7559.133, Event logs OS dan proses Windows, dan file trafik jaringan insiden.
![image](Screenshot%202026-12-22%20at%2022.48.37.png)

### TASK 1 
Ekstraksi Riwayat Kunjungan dari Database History
![image](Screenshot%202026-12-22%20at%2022.55.58.png)
untuk memastikan url terakhir sebelum crash maka dilakukan ekstraksi timestamp pada 3 file .dmp
![image](Screenshot%202026-12-22%20at%2022.59.33.png)
![image](Screenshot%202026-12-22%20at%2023.25.18.png)
file 099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp mengalami `EXCEPTION_ACCESS_VIOLATION_WRITE` pada alamat memori `0x00007ffd9d1bc0c0` pada waktu yang sama ketika korban mengakses web-exploitation.html (2026-10-23 10:04:07), sedangkan 2 file .dmp lainnya merupakan intentional crash (ditandai dengan null `0x0`).
> Jawaban Task 1: http://cdn-research.lab.ru:8000/web-exploitation.html

### TASK 2, 3, dan 4
selanjutnya merekonstruksi kondisi crash secara lengkap baik jenis exception, instruksi assembly yang  dieksekusi, daftar modul, serta isi seluruh register x86-64 (seperti `rax–r15`, `rip`, `rsp`) saat crash terjadi
![image](Screenshot%202026-12-22%20at%2023.12.00.png)
Frame teratas pada thread menunjukkan lokasi instruksi pada `chrome.dll` pada offset + 0x45fb8d8.
> Jawaban Task 2: chrome.dll

Ketika terjadi exception, register `rip` (Instruction Pointer) menyimpan alamat memori virtual absolut dari instruksi yang sedang dieksekusi, yaitu `0x00007ffd925eb8d8`.
> Jawaban Task 3: 00007ffd925eb8d8

instruksi yang memicu crash yaitu `lock inc dword [rax]`, merujuk ke register `rax = 0x00007ffd9d1bc0c0` yang sesuai dengan crash address pada `EXCEPTION_ACCESS_VIOLATION_WRITE`. Alamat tersebut berada pada halaman memori yang tidak dapat ditulisi (read-only), sehingga memicu access violation.
> Jawaban Task 4: 00007ffd9d1bc0c0

### TASK 5, 6, 7, dan 8
unduh `chrome.dll.pdb` lalu membuat symlink `chrome.dll` di folder pdb_work.
![image](Screenshot%202026-12-23%20at%2023.16.18.png)
Fungsi outer `blink::String::operator=` dimulai pada alamat relatif `0x45fb8c0`, sedangkan instruksi yang crash ada di `0x45fb8d8`. Selisihnya adalah `0x45fb8d8 - 0x45fb8c0 = 0x18` (24 byte masuk ke dalam fungsi). sehingga kemudian digabungkan dengan format WinDBG.
> Jawaban Task 5: chrome!blink::String::operator=+0x18

scan seluruh kandidat return address `chrome.dll` di stack mulai dari `rsp = 0x00000033b7dfc9d0` lalu me-resolve-nya dengan `llvm-symbolizer`
![image](Screenshot%202026-12-23%20at%2023.36.54.png)
![image](Screenshot%202026-12-23%20at%2023.44.17.png)
![image](Screenshot%202026-12-23%20at%2023.43.44.png)
didapatkan mesin JavaScript V8 menjalankan kode exploit hingga terjadinya crash dengan rekonstruksi sebagai berikut
1. `Builtins_InterpreterEntryTrampoline` → `Builtins_CallApiCallbackGeneric` (V8)
2. `0xbe4817a` — `blink::'anonymous namespace'::v8_sync_iterator_css_font_feature_values_map::NextOperationCallback`
3. `0xb96dea0` — `blink::bindings::PairSyncIterationSource<...>::Next`
4. `0xb96e0ef` — `blink::FontFeatureValuesMapIterationSource::FetchNextItem`(`css_font_feature_values_map.cc:28`)
5. `0x45fb8d8` — `blink::String::operator=` (`wtf_string.h:101`) → `blink::StringImpl::AddRef` → CRASH
> Jawaban Task 6: FontFeatureValuesMapIterationSource::FetchNextItem 
>
> Jawaban Task 7: v8_sync_iterator_css_font_feature_values_map::NextOperationCallback
>
> Jawaban Task 8: CVE-2026-2441

### TASK 9
memeriksa instruksi `call` dan `push` pada `FetchNextItem` dan `String::operator=`
![image](Screenshot%202026-12-24%20at%2000.04.49.png)
kode `FetchNextItem` (0x18b96e0cf) memindahkan alamat dirinya dari `rcx` ke register `rsi`, isi `rsi` lama dititipkan ke puncak stack supaya tidak hilang, `rsp` turun sebanyak `0x20` setelah `push rsi`. maka `rsi` sekarang berada `0x20` byte diatas rsp saat crash (`rsp + 0x20`). sehingga didapatkan `0x00000033b7dfc9f0 (rsp + 0x20): 0x00002b340040ec50`
> Jawaban Task 9: 00002b340040ec50

### TASK 10, 11, dan 12
![image](Screenshot%202026-12-24%20at%2000.19.06.png)
dapat dilihat kronologi yang jelas dari Chrome mencatat crash dump. 11 detik setelah crash, `chrome.exe` membuat berkas `C:\Users\karti\Downloads\Course-Downloader.zip`. kemudian `Explorer.EXE` mengekstrak arsip tersebut ke `C:\Users\karti\Downloads\Course-Downloader\` yang berisi ekstensi Chrome dan subdirektori `native_host\`. Kemudian terdapat payload kedua yang diunduh yaitu `invoice.bat`.
> Jawaban Task 10: Course-Downloader.zip

mencari ip address yang berkaitan kemudian melihat connection pada ip tersebut
![image](Screenshot%202026-12-23%20at%2013.24.37.png)
![image](Screenshot%202026-12-23%20at%2013.38.59.png)
didapatkan anomali koneksi ke port non-standar 8081
> Jawaban Task 11: 192.168.1.12:8081

chrome menyimpan salinan berkas ekstensi terpasang di dalam profil `Default/Extensions/`, dan dari Task 11 kita memperoleh ID ekstensi `mgalffcjmefjcdknieemjkkjdadillhh`
![image](Screenshot%202026-12-24%20at%2000.34.43.png)
![image](Screenshot%202026-12-24%20at%2000.39.29.png)
![image](Screenshot%202026-12-24%20at%2000.39.39.png)
Karena Chrome di Windows tidak bisa menjalankan file .py langsung, rantai eksekusinya menjadi:
Chrome → util_bridge.exe → python.exe → chrome_agent.py
> Jawaban Task 12: util_bridge.exe

### TASK 13
![image](Screenshot%202026-12-24%20at%2000.53.45.png)
dilakukan blind triage dimana Chrome pada umumnya menyimpan data pengisian form dan informasi pembayaran di database SQLite lokal Web Data. Didapatkan nama, nomor dan tanggal expired dari kartu kredit.
> Jawaban Task 13: {"name":"Tony","card":"3782 822463 10006","expiry":"10/27"}