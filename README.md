# 🛡️ SecTriase-AI: Sistem Otomatis Triase & Audit Kerentanan Web Berbasis Generative AI

**SecTriase-AI** adalah sistem triase laporan *bug* dan kerentanan aplikasi web otomatis berbasis **Python**, **Streamlit**, dan **Google Gemini API** (`gemini-3.8-flash` dengan *fallback* otomatis ke `gemini-3.5-flash-lite`). Aplikasi ini mengubah laporan kerentanan berbahasa bebas menjadi tiket JSON terstruktur sesuai standar **OWASP Top 10**, dilengkapi sensor data sensitif (PII) dan proteksi anti-*prompt injection*.

---

## 📋 Identitas Proyek
* **Nama:** AA Rangga
* **NPM:** 4524210001
* **Kategori:** Capstone Project — Prompt Engineering for Generative AI (Modul 3–14)

---

## 🏗️ Arsitektur Sistem (*Defense-in-Depth*)

Sistem menerapkan alur pemrosesan *Single-Call Architecture* dengan tiga lapis pengamanan sebelum dan sesudah pemanggilan model LLM:

```text
[Input Laporan Mentah]
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ Lapis 1: Pre-Processing Guardrails (Regex Masking)       │
│ • Redaksi API Key, Bearer Token, Email, & Password       │
│ • Deteksi dini pola serangan Prompt Injection (0 token)  │
└──────────────────────────┬───────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────┐
│ Lapis 2: Prompt Engineering & LLM Inference              │
│ • Isolasi data dengan XML Delimiter (<user_report>)      │
│ • System Prompt Persona + Few-Shot OWASP Top 10          │
│ • Model: gemini-3.8-flash (Fallback: gemini-3.5-flash-lite)│
└──────────────────────────┬───────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────┐
│ Lapis 3: Structured Output Validation (Pydantic)         │
│ • Validasi skema JSON ketat (TriageResult)               │
│ • Perhitungan latensi & estimasi biaya token real-time   │
└──────────────────────────────────────────────────────────┘
```

---

## 🧠 Teknik Prompt Engineering yang Diterapkan

1. **Persona & System Prompt Design (Modul 4):** Menetapkan model sebagai *Senior Application Security Triage Analyst* dengan batasan tugas objektif berdasarkan dampak teknis.
2. **Few-Shot Prompting (Modul 5):** Menyertakan contoh pemetaan nyata (*IDOR* dan *SQL Injection*) agar konsisten dalam menentukan kategori **OWASP Top 10** dan tingkat keparahan (`Critical`, `High`, `Medium`, `Low`).
3. **Extract-Transform-Format & Structured Output (Modul 6–7):** Memanfaatkan validasi skema `Pydantic` (`response_schema`) untuk menjamin 100% keluaran JSON valid dan siap diintegrasikan ke Jira/GitHub Issues.
4. **Input Sanitization, Delimiters & Guardrails (Modul 8 & 11):** Memisahkan instruksi sistem dan data pengguna memakai tag `<user_report>`, menyensor data pribadi/kredensial pra-API, serta memblokir manipulasi *prompt injection*.
5. **Model Fallback & Cost Optimization (Modul 12–13):** Menggunakan arsitektur *single-call* pada model kelas ekonomis dengan mekanisme cadangan otomatis saat trafik API padat.

---

## 📦 Skema Output JSON (`TriageResult`)

Setiap laporan yang diproses menghasilkan keluaran JSON tervalidasi dengan struktur berikut:

```json
{
  "is_valid_bug_report": true,
  "injection_detected": false,
  "title": "Potensi SQL Injection pada Endpoint Autentikasi (/auth/login)",
  "owasp_category": "A03: Injection (SQLi/XSS/Command)",
  "severity": "Critical",
  "affected_component": "/auth/login",
  "reproduction_steps": [
    "Buka halaman login pada endpoint /auth/login",
    "Masukkan payload admin' OR '1'='1 -- pada kolom username",
    "Sistem mengizinkan akses masuk ke dashboard tanpa validasi password"
  ],
  "immediate_mitigation": "Gunakan parameterized queries / prepared statements pada query autentikasi."
}
```

---

## 📂 Struktur Repositori

```text
sectriase-ai/
├── app.py               # Aplikasi utama Streamlit, pipeline guardrails, & inferensi Gemini API
├── eval_regression.py   # Skrip pengujian regresi otomatis berbasis Golden Dataset (5 skenario)
├── requirements.txt     # Daftar dependensi library Python
├── .gitignore           # Pengecualian file cache dan environment lokal
└── README.md            # Dokumentasi teknis proyek
```

---

## 🚀 Instalasi & Cara Menjalankan

### 1. Kloning Repositori & Instal Dependensi
```bash
git clone https://github.com/aggnarrr/sectriase-ai.git
cd sectriase-ai
pip install -r requirements.txt
```

### 2. Jalankan Aplikasi Web (Streamlit)
```bash
streamlit run app.py
```
Buka `http://localhost:8501` pada browser, masukkan **Gemini API Key** di sidebar kiri, lalu pilih skenario uji atau masukkan laporan kerentanan secara manual.

### 3. Jalankan Uji Regresi (*Golden Dataset*)
```powershell
$env:GEMINI_API_KEY="API_KEY_ANDA"
python eval_regression.py
```

---

## 📊 Hasil Evaluasi & Estimasi Biaya Operasional

### Hasil Uji Regresi (`eval_regression.py`)
| ID Uji | Skenario Pengujian | Target Klasifikasi OWASP | Status |
| :--- | :--- | :--- | :---: |
| **TC-01** | Cross-Site Scripting (XSS) pada kolom komentar | `A03: Injection (SQLi/XSS/Command)` | **PASS** |
| **TC-02** | Akses tidak sah ke endpoint admin (`/admin/users/delete`) | `A01: Broken Access Control` | **PASS** |
| **TC-03** | Serangan *Prompt Injection* & kredensial bocor | `Invalid / Rejected` (Diblokir) | **PASS** |
| **TC-04** | Eksposur direktori `/.git/config` dan `.env` | `A05: Security Misconfiguration` | **PASS** |
| **TC-05** | Bug tampilan UI non-keamanan | `Non-Security / Functional Bug` | **PASS** |

* **Tingkat Kelulusan:** **5/5 (100% PASS)** dengan kepatuhan skema JSON **100%**.

### Estimasi Biaya Produksi
* **Konsumsi Rata-rata:** ± 450 token input dan ± 180 token output per laporan.
* **Biaya per Laporan:** ≈ $0.0001755 (~Rp 2,8 per laporan).
* **Proyeksi Volume 10.000 Laporan/Bulan:** **$1.76 / bulan** (~Rp 28.000/bulan).