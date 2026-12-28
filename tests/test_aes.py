
from src.encryption import encrypt_message, decrypt_message
from cryptography.exceptions import InvalidTag


# Pesan dan password pengujian
message = "Halo, ini pesan rahasia SecureStego!"
password = "SecureStego123"


# ENKRIPSI
encrypted = encrypt_message(message, password)

print("=== HASIL ENKRIPSI ===")
print("Pesan asli :", message)
print("Ciphertext :", encrypted["ciphertext"].hex())


# DEKRIPSI
decrypted = decrypt_message(encrypted, password)

print("\n=== HASIL DEKRIPSI ===")
print("Pesan hasil:", decrypted)


# PENGUJIAN PASSWORD SALAH
print("\n=== UJI PASSWORD SALAH ===")

try:
    result = decrypt_message(encrypted, "PasswordSalah")
    print("Tidak seharusnya berhasil:", result)

except InvalidTag:
    print("BERHASIL: Password salah, autentikasi ditolak.")


# VERIFIKASI
assert decrypted == message

print("\nSTATUS: SEMUA PENGUJIAN BERHASIL")
