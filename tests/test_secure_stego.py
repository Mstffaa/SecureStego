
from src.encryption import encrypt_message, decrypt_message
from src.lsb_embedding import embed_data
from src.lsb_extraction import extract_data


# ==========================================
# KONFIGURASI
# ==========================================

message = "Halo, ini pesan rahasia SecureStego!"
password = "SecureStego123!"

input_image = "data/sample_images/cover.png"
output_image = "data/output/stego_hybrid.png"


# ==========================================
# 1. ENKRIPSI AES-256-GCM
# ==========================================

print("=== 1. PROSES ENKRIPSI AES ===")

encrypted_data = encrypt_message(message, password)

print("Pesan asli :", message)
print("Enkripsi berhasil.")
print("Panjang ciphertext:", len(encrypted_data["ciphertext"]), "byte")


# ==========================================
# 2. PERSIAPAN PAYLOAD
# ==========================================

print("\n=== 2. PERSIAPAN PAYLOAD ===")

payload = (
    encrypted_data["salt"]
    + encrypted_data["nonce"]
    + encrypted_data["ciphertext"]
)

print("Panjang salt       :", len(encrypted_data["salt"]))
print("Panjang nonce      :", len(encrypted_data["nonce"]))
print("Panjang ciphertext :", len(encrypted_data["ciphertext"]))
print("Total payload      :", len(payload), "byte")


# ==========================================
# 3. PENYISIPAN LSB
# ==========================================

print("\n=== 3. PROSES LSB EMBEDDING ===")

embed_data(input_image, payload, output_image)

print("Stego image berhasil dibuat:", output_image)


# ==========================================
# 4. EKSTRAKSI LSB
# ==========================================

print("\n=== 4. PROSES LSB EXTRACTION ===")

extracted_payload = extract_data(output_image)

assert extracted_payload == payload

print("Payload berhasil diekstrak.")
print("Integritas payload: SESUAI")


# ==========================================
# 5. MEMISAHKAN KOMPONEN AES
# ==========================================

print("\n=== 5. PEMISAHAN DATA AES ===")

salt = extracted_payload[:16]
nonce = extracted_payload[16:28]
ciphertext = extracted_payload[28:]

recovered_data = {
    "salt": salt,
    "nonce": nonce,
    "ciphertext": ciphertext
}

print("Salt berhasil diperoleh.")
print("Nonce berhasil diperoleh.")
print("Ciphertext berhasil diperoleh.")


# ==========================================
# 6. DEKRIPSI AES-256-GCM
# ==========================================

print("\n=== 6. PROSES DEKRIPSI AES ===")

decrypted_message = decrypt_message(
    recovered_data,
    password
)

print("Pesan hasil dekripsi:", decrypted_message)


# ==========================================
# 7. VERIFIKASI HASIL
# ==========================================

print("\n=== 7. VERIFIKASI ===")

assert decrypted_message == message

print("Pesan asli :", message)
print("Pesan akhir:", decrypted_message)

print("\nSTATUS: INTEGRASI AES + LSB BERHASIL")
