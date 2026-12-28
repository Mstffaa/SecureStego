
from pathlib import Path
from PIL import Image

from src.encryption import encrypt_message
from src.lsb_embedding import embed_data
from src.lsb_extraction import extract_data


# ==========================================
# 1. PERSIAPAN DATA
# ==========================================

message = "Halo, ini pesan rahasia SecureStego!"
password = "SecureStego123!"

cover_path = "data/sample_images/cover.png"

output_dir = Path("data/output")
output_dir.mkdir(parents=True, exist_ok=True)

stego_path = str(output_dir / "robustness_stego.png")
jpeg_path = str(output_dir / "robustness_jpeg.jpg")
resize_path = str(output_dir / "robustness_resize.png")


# ==========================================
# 2. ENKRIPSI DAN EMBEDDING
# ==========================================

encrypted = encrypt_message(message, password)

original_payload = (
    encrypted["salt"]
    + encrypted["nonce"]
    + encrypted["ciphertext"]
)

embed_data(cover_path, original_payload, stego_path)

print("Payload asli:", len(original_payload), "byte")


# ==========================================
# 3. MEMBUAT GAMBAR MANIPULASI
# ==========================================

with Image.open(stego_path) as image:
    image = image.convert("RGB")
    original_size = image.size

    # Kompresi JPEG
    image.save(jpeg_path, format="JPEG", quality=50)

    # Resize turun 50%, lalu kembali ke ukuran awal
    smaller_size = (
        max(1, original_size[0] // 2),
        max(1, original_size[1] // 2)
    )

    resized = image.resize(
        smaller_size,
        Image.Resampling.LANCZOS
    )

    resized = resized.resize(
        original_size,
        Image.Resampling.LANCZOS
    )

    resized.save(resize_path, format="PNG")


# ==========================================
# 4. EKSTRAKSI PAYLOAD TANPA HEADER
# ==========================================

def extract_fixed_payload(image_path, payload_length):

    image = Image.open(image_path).convert("RGB")

    bits = [
        channel & 1
        for pixel in image.getdata()
        for channel in pixel
    ]

    # Lewati header 32 bit
    payload_bits = bits[32:32 + payload_length * 8]

    if len(payload_bits) != payload_length * 8:
        raise ValueError("Kapasitas gambar tidak mencukupi!")

    extracted = bytes(
        sum(
            bit << (7 - i)
            for i, bit in enumerate(
                payload_bits[j:j + 8]
            )
        )
        for j in range(0, len(payload_bits), 8)
    )

    return extracted


# ==========================================
# 5. PERHITUNGAN BER
# ==========================================

def calculate_ber(original, extracted):

    original_bits = [
        (byte >> shift) & 1
        for byte in original
        for shift in range(7, -1, -1)
    ]

    extracted_bits = [
        (byte >> shift) & 1
        for byte in extracted
        for shift in range(7, -1, -1)
    ]

    total_bits = len(original_bits)

    compared_bits = min(
        total_bits,
        len(extracted_bits)
    )

    errors = sum(
        original_bits[i] != extracted_bits[i]
        for i in range(compared_bits)
    )

    # Bit yang hilang dihitung sebagai kesalahan
    errors += total_bits - compared_bits

    ber = (errors / total_bits) * 100

    return ber


# ==========================================
# 6. PENGUJIAN SETIAP GAMBAR
# ==========================================

def test_image(label, image_path):

    print(f"\n--- {label} ---")

    # A. Hitung BER dari pembacaan bit langsung
    try:
        raw_payload = extract_fixed_payload(
            image_path,
            len(original_payload)
        )

        ber = calculate_ber(
            original_payload,
            raw_payload
        )

        print(f"BER             : {ber:.4f}%")

    except Exception as error:
        print("BER             : Tidak dapat dihitung")
        print("Penyebab BER    :", error)

    # B. Uji ekstraksi menggunakan mekanisme normal
    try:
        extracted = extract_data(image_path)

        print("Ekstraksi       : BERHASIL")

        if extracted == original_payload:
            print("Integritas      : UTUH")
        else:
            print("Integritas      : BERUBAH")

    except Exception as error:
        print("Ekstraksi       : GAGAL")
        print("Penyebab        :", error)


# ==========================================
# 7. EKSEKUSI PENGUJIAN
# ==========================================

print("\n=== PENGUJIAN ROBUSTNESS SECURESTEGO ===")

test_image("PNG TANPA MANIPULASI", stego_path)

test_image("JPEG QUALITY 50", jpeg_path)

test_image("RESIZE 50% -> UKURAN AWAL", resize_path)

print("\n=== PENGUJIAN SELESAI ===")
