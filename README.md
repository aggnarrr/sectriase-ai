# SecTriase-AI: Sistem Triase & Audit Kerentanan Aplikasi Web Berbasis GenAI

Solusi otomasi triase laporan *bug* dan kerentanan keamanan aplikasi web menggunakan arsitektur *Single-Call LLM* dengan validasi skema JSON dan *guardrails* keamanan.

## Teknik Prompt Engineering (Modul 3–9)
1. **Persona & System Prompt Design (Modul 4):** Peran *Senior Application Security Triage Analyst* dengan batasan instruksi eksplisit.
2. **Few-Shot Prompting (Modul 5):** Contoh pemetaan kasus IDOR dan SQL Injection ke standar OWASP Top 10.
3. **Extract-Transform-Format & Structured Output (Modul 6–7):** Ekstraksi teks mentah menjadi skema JSON tervalidasi Pydantic.
4. **Guardrails & Input Sanitization (Modul 8):** Redaksi otomatis PII/kredensial (*regex masking*) dan deteksi *prompt injection*.

## Cara Menjalankan
```bash
pip install -r requirements.txt
streamlit run app.py