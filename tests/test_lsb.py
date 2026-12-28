
from src.lsb_embedding import embed_data
from src.lsb_extraction import extract_data


# Pesan pengujian
message = "Halo, ini pesan rahasia SecureStego!"
data = message.encode("utf-8")

# Lokasi gambar
input_image = "data/sample_images/cover.png"
output_image = "data/output/stego.png"


# PROSES EMBEDDING
print("=== PROSES PENYISIPAN ===")

embed_data(input_image, data, output_image)

print("Gambar berhasil disimpan:", output_image)


# PROSES EXTRACTION
print("\n=== PROSES EKSTRAKSI ===")

extracted_data = extract_data(output_image)
extracted_message = extracted_data.decode("utf-8")

print("Pesan asli    :", message)
print("Pesan ekstrak :", extracted_message)


# VERIFIKASI
assert extracted_data == data

print("\nSTATUS: SEMUA PENGUJIAN LSB BERHASIL")
