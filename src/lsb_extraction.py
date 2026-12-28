
from PIL import Image


def extract_data(image_path):
    """
    Mengambil data biner dari gambar menggunakan LSB.
    """

    # Membaca gambar
    image = Image.open(image_path).convert("RGB")
    pixels = list(image.getdata())

    # Mengambil bit terakhir setiap kanal RGB
    bits = []

    for pixel in pixels:
        for channel in pixel:
            bits.append(channel & 1)

    # Membaca header 32 bit (4 byte)
    if len(bits) < 32:
        raise ValueError("Gambar tidak memiliki data yang cukup!")

    header_bits = bits[:32]

    header_bytes = bytes(
        sum(bit << (7 - i) for i, bit in enumerate(
            header_bits[j:j + 8]
        ))
        for j in range(0, 32, 8)
    )

    # Menentukan panjang data
    data_length = int.from_bytes(header_bytes, byteorder="big")

    # Memastikan kapasitas gambar mencukupi
    required_bits = 32 + (data_length * 8)

    if required_bits > len(bits):
        raise ValueError("Data dalam gambar tidak lengkap!")

    # Mengambil bit payload
    data_bits = bits[32:required_bits]

    # Mengubah bit menjadi byte
    extracted_data = bytes(
        sum(bit << (7 - i) for i, bit in enumerate(
            data_bits[j:j + 8]
        ))
        for j in range(0, len(data_bits), 8)
    )

    return extracted_data
