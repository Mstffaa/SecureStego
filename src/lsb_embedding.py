
from PIL import Image


def embed_data(image_path, data, output_path):
    """
    Menyisipkan data biner ke dalam gambar menggunakan LSB.
    """

    # Membaca gambar dan mengubahnya menjadi RGB
    image = Image.open(image_path).convert("RGB")
    pixels = list(image.getdata())

    # Header 4 byte untuk menyimpan panjang data
    header = len(data).to_bytes(4, byteorder="big")

    # Menggabungkan header dan data
    payload = header + data

    # Mengubah data menjadi kumpulan bit
    bits = [
        (byte >> shift) & 1
        for byte in payload
        for shift in range(7, -1, -1)
    ]

    # Memeriksa kapasitas gambar
    capacity = len(pixels) * 3

    if len(bits) > capacity:
        raise ValueError("Pesan terlalu besar untuk gambar ini!")

    # Menyisipkan bit ke LSB kanal RGB
    new_pixels = []
    bit_index = 0

    for pixel in pixels:
        new_pixel = []

        for channel in pixel:
            if bit_index < len(bits):
                channel = (channel & 254) | bits[bit_index]
                bit_index += 1

            new_pixel.append(channel)

        new_pixels.append(tuple(new_pixel))

    # Membuat dan menyimpan gambar hasil
    stego_image = Image.new("RGB", image.size)
    stego_image.putdata(new_pixels)
    stego_image.save(output_path, format="PNG")

    return output_path
