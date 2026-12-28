=== PENGUJIAN ROBUSTNESS SECURESTEGO ===

--- PNG TANPA MANIPULASI ---
D:\SecureStego\tests\test_robustness.py:84: DeprecationWarning: Image.Image.getdata is deprecated and will be removed in Pillow 14 (2027-10-15). Use get_flattened_data instead.
  for pixel in image.getdata()
BER             : 0.0000%
Ekstraksi       : BERHASIL
Integritas      : UTUH

--- JPEG QUALITY 50 ---
BER             : 55.3125%
Ekstraksi       : GAGAL
Penyebab        : Data dalam gambar tidak lengkap!

--- RESIZE 50% -> UKURAN AWAL ---
BER             : 47.5000%
Ekstraksi       : GAGAL
Penyebab        : Data dalam gambar tidak lengkap!

=== PENGUJIAN SELESAI ===

Berdasarkan pengujian robustness, metode LSB mampu mempertahankan payload secara utuh pada gambar PNG tanpa manipulasi dengan BER sebesar 0%. Namun, setelah gambar dikompresi menggunakan JPEG quality 50, BER meningkat menjadi 55,3125%. Sementara itu, perubahan ukuran gambar melalui proses resize menghasilkan BER sebesar 47,5%. Kedua manipulasi tersebut menyebabkan proses ekstraksi payload gagal. Hasil ini menunjukkan bahwa implementasi LSB yang digunakan memiliki ketahanan rendah terhadap perubahan citra.