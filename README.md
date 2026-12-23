# Comparative Security & Performance Analysis of Password Hashing Algorithms

Evaluasi fungsional, keamanan, dan performa (*latency*, *throughput*, dan *memory footprint*) terhadap empat skema *password hashing*: **Argon2id**, **Scrypt**, **PBKDF2-SHA256**, dan **Unsalted SHA-256**.

**Author:** Lalu Ahmad Faiz Haqiqi (`F1D02410117`)

---

## Struktur Proyek

```text
FinalProject_F1D02410117/
├── docs/                   # Dokumentasi & laporan penelitian
├── results/
│   ├── benchmark_data.csv  # Data mentah hasil pengukuran benchmark
│   └── benchmark_chart.png # Grafik perbandingan latensi & memori
├── src/
│   ├── algorithms.py       # Implementasi Argon2id, Scrypt, PBKDF2-SHA256, & SHA-256
│   └── benchmark.py        # Skrip pengukuran waktu eksekusi, throughput, & memori
├── test/
│   └── security_tests.py   # Pengujian verifikasi, penolakan salah sandi, tamper, & salt
├── requirements.txt        # Daftar dependensi Python
└── README.md
```

---

## Arsitektur Sistem

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'primaryColor': '#ffffff', 'primaryTextColor': '#000000', 'primaryBorderColor': '#000000', 'lineColor': '#000000', 'secondaryColor': '#ffffff', 'tertiaryColor': '#ffffff', 'edgeLabelBackground': '#ffffff' }}}%%
flowchart TD
    A[Password Input] --> B[src/algorithms.py]

    subgraph Algorithms [Password Hashing Schemes]
        direction TB
        B1[Argon2id<br/>t=2, m=64MB, p=2]
        B2[Scrypt<br/>N=16384, r=8, p=1]
        B3[PBKDF2-SHA256<br/>iterations=100,000]
        B4[Unsalted SHA-256<br/>baseline]
    end

    B --> B1
    B --> B2
    B --> B3
    B --> B4

    B1 & B2 & B3 & B4 --> C{Evaluation Suite}

    C --> D[test/security_tests.py<br/>Verify, Reject, Tamper, Salt Check]
    C --> E[src/benchmark.py<br/>Latency, Throughput, Memory]

    E --> F1[results/benchmark_data.csv]
    E --> F2[results/benchmark_chart.png]

    style Algorithms fill:#ffffff,stroke:#000000,stroke-width:1.5px,color:#000000
```

---

## Instalasi & Cara Menjalankan

1. **Buat dan aktifkan virtual environment, lalu instal dependensi:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Jalankan pengujian keamanan & fungsional:**
   ```powershell
   python test/security_tests.py
   ```

3. **Jalankan benchmark performa:**
   ```powershell
   python src/benchmark.py
   ```
   Hasil pengukuran otomatis disimpan ke `results/benchmark_data.csv` dan `results/benchmark_chart.png`.

---

## Ringkasan Hasil Evaluasi

### 1. Security & Functional Tests
| Algoritma | Normal Verify | Wrong Password Reject | Tamper Detection | Salt Uniqueness |
| :--- | :---: | :---: | :---: | :---: |
| **Argon2id** | PASS | PASS | PASS | PASS |
| **Scrypt** | PASS | PASS | PASS | PASS |
| **PBKDF2-SHA256** | PASS | PASS | PASS | PASS |
| **Unsalted SHA-256** | PASS | PASS | PASS | FAIL (Deterministic) |

### 2. Performance Benchmark
| Algoritma | Parameter Utama | Avg Hash (ms) | Avg Verify (ms) | Throughput (Hashes/sec) | Memory Footprint (MB) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Argon2id** | `t=2, m=65536 KiB, p=2` | 79.61 | 78.52 | 12.56 | 64.00 |
| **Scrypt** | `N=16384, r=8, p=1` | 61.73 | 61.43 | 16.20 | 16.00 |
| **PBKDF2-SHA256** | `iterations=100,000` | 67.04 | 67.28 | 14.92 | ~0.00 |
| **Unsalted SHA-256** | Tanpa salt & iterasi | 0.0037 | 0.0027 | 271,812.95 | ~0.00 |

---

## Kesimpulan

- **Argon2id** memberikan perlindungan paling seimbang terhadap serangan paralel GPU/ASIC (*memory-hard* 64 MB) maupun serangan *side-channel* dengan waktu autentikasi ~79 ms.
- **Scrypt** menjadi alternatif *memory-hard* yang efisien apabila lingkungan server memiliki batasan kapasitas RAM lebih ketat (16 MB).
- **PBKDF2-SHA256** hanya bersifat *CPU-bound* tanpa beban memori signifikan sehingga lebih rentan terhadap paralelisasi perangkat keras dibandingkan Argon2id dan Scrypt.
- **Unsalted SHA-256** tidak layak digunakan untuk penyimpanan kata sandi karena bersifat deterministik (rentan terhadap *rainbow table*) dan memiliki *throughput* terlalu tinggi untuk menahan serangan *brute-force* offline.