
from src.encryption import encrypt_message, decrypt_message

message = "Halo, ini pesan rahasia SecureStego!"
correct_password = "SecureStego123!"
wrong_password = "PasswordSalah123!"


print("=== PENGUJIAN KEAMANAN AES-256-GCM ===")


# ==========================================
# 1. ENKRIPSI
# ==========================================

encrypted = encrypt_message(message, correct_password)

print("\n--- DATA ENKRIPSI ---")
print("Enkripsi berhasil.")


# ==========================================
# 2. PASSWORD BENAR
# ==========================================

print("\n--- PENGUJIAN PASSWORD BENAR ---")

try:
    result = decrypt_message(encrypted, correct_password)

    if result == message:
        print("Dekripsi       : BERHASIL")
        print("Pesan          :", result)
    else:
        print("Dekripsi       : GAGAL")
        print("Pesan berbeda!")

except Exception as error:
    print("Dekripsi       : GAGAL")
    print("Penyebab       :", error)


# ==========================================
# 3. PASSWORD SALAH
# ==========================================

print("\n--- PENGUJIAN PASSWORD SALAH ---")

try:
    decrypt_message(encrypted, wrong_password)
    print("STATUS         : TIDAK AMAN")
    print("Password salah diterima!")

except Exception:
    print("STATUS         : BERHASIL")
    print("Password salah ditolak.")


# ==========================================
# 4. CIPHERTEXT DIMODIFIKASI
# ==========================================

print("\n--- PENGUJIAN MODIFIKASI CIPHERTEXT ---")

tampered_data = encrypted.copy()

modified_ciphertext = bytearray(
    tampered_data["ciphertext"]
)

modified_ciphertext[0] ^= 1

tampered_data["ciphertext"] = bytes(
    modified_ciphertext
)

try:
    decrypt_message(tampered_data, correct_password)

    print("STATUS         : TIDAK AMAN")
    print("Data modifikasi diterima!")

except Exception:
    print("STATUS         : BERHASIL")
    print("Modifikasi ciphertext ditolak.")


print("\n=== PENGUJIAN KEAMANAN SELESAI ===")
