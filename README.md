# SecureStego

Proyek UAS Kriptografi berupa aplikasi desktop/web lokal berbasis Python dan Streamlit yang dirancang untuk mengenkripsi pesan teks menggunakan **AES-256-GCM**, lalu menyisipkan ciphertext ke dalam citra RGB (**PNG/BMP**) menggunakan metode **Least Significant Bit (LSB)**.

Aplikasi ini direncanakan mencakup fitur ekstraksi/dekripsi, pemeriksaan kapasitas citra (*capacity check*), evaluasi kualitas citra (**MSE/PSNR**), serta pengujian ketahanan (*robustness*) terhadap *noise*, *cropping*, *resizing*, dan kompresi JPEG.

> **Status Proyek:** Tahap setup environment dan struktur proyek. Implementasi modul kriptografi, steganografi, evaluasi, pengujian, dan antarmuka Streamlit belum dimulai.

## Tech Stack

- **Bahasa:** Python 3.12
- **GUI:** Streamlit
- **Kriptografi:** `cryptography` (AES-256-GCM, PBKDF2)
- **Pengolahan Citra & Numerik:** Pillow (`PIL`), NumPy
- **Visualisasi Evaluasi:** Matplotlib
- **Pengujian:** `pytest`

## Struktur Folder

```text
SecureStego/
├── .vscode/
│   └── settings.json
├── app.py
├── src/
│   ├── __init__.py
│   ├── encryption.py
│   ├── decryption.py
│   ├── lsb_embedding.py
│   ├── lsb_extraction.py
│   ├── image_metrics.py
│   └── robustness.py
├── tests/
│   └── test_secure_stego.py
├── data/
│   ├── sample_images/
│   │   └── .gitkeep
│   └── output/
│       └── .gitkeep
├── docs/
│   └── .gitkeep
├── reports/
│   └── .gitkeep
├── .gitignore
├── README.md
└── requirements.txt
```

## Setup Environment

1. Pastikan Python 3.12 sudah terpasang di sistem.
2. Buat virtual environment `.venv` di root folder proyek:
   ```powershell
   py -3.12 -m venv .venv
   ```
   *(Atau gunakan path langsung executable Python 3.12 jika `py` launcher tidak mendeteksi Python 3.12.)*
3. Aktifkan virtual environment di PowerShell:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
4. Perbarui `pip` dan instal dependensi dari `requirements.txt`:
   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```
"# SecureStego" 
