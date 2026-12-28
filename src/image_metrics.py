
import numpy as np
from PIL import Image


def calculate_mse(original_path, stego_path):
    """
    Menghitung Mean Squared Error (MSE)
    antara gambar asli dan gambar stego.
    """

    # Membaca kedua gambar
    original = np.array(
        Image.open(original_path).convert("RGB"),
        dtype=np.float64
    )

    stego = np.array(
        Image.open(stego_path).convert("RGB"),
        dtype=np.float64
    )

    # Memastikan ukuran gambar sama
    if original.shape != stego.shape:
        raise ValueError("Ukuran kedua gambar harus sama!")

    # Menghitung selisih nilai piksel
    difference = original - stego

    # Menghitung rata-rata kuadrat selisih
    mse = np.mean(difference ** 2)

    return float(mse)


def calculate_psnr(original_path, stego_path):
    """
    Menghitung Peak Signal-to-Noise Ratio (PSNR).
    """

    mse = calculate_mse(original_path, stego_path)

    # Jika tidak ada perubahan piksel
    if mse == 0:
        return float("inf")

    # Nilai maksimum piksel gambar RGB 8-bit
    max_pixel = 255.0

    # Menghitung PSNR
    psnr = 10 * np.log10((max_pixel ** 2) / mse)

    return float(psnr)


def evaluate_image(original_path, stego_path):
    """
    Menghasilkan evaluasi MSE dan PSNR.
    """

    mse = calculate_mse(original_path, stego_path)
    psnr = calculate_psnr(original_path, stego_path)

    return {
        "MSE": mse,
        "PSNR": psnr
    }


def calculate_npcr_uaci(data_a, data_b):
    """
    Menghitung Number of Pixels/Bytes Change Rate (NPCR) dan
    Unified Average Changing Intensity (UACI) dalam persen (%).
    """

    arr_a = (
        np.frombuffer(data_a, dtype=np.uint8).astype(np.float64)
        if isinstance(data_a, (bytes, bytearray))
        else np.asarray(data_a, dtype=np.float64)
    )
    arr_b = (
        np.frombuffer(data_b, dtype=np.uint8).astype(np.float64)
        if isinstance(data_b, (bytes, bytearray))
        else np.asarray(data_b, dtype=np.float64)
    )

    if arr_a.shape != arr_b.shape:
        raise ValueError("Ukuran kedua data harus sama!")

    if arr_a.size == 0:
        return {"NPCR": 0.0, "UACI": 0.0}

    npcr = float(np.mean(arr_a != arr_b) * 100.0)
    uaci = float(np.mean(np.abs(arr_a - arr_b) / 255.0) * 100.0)

    return {
        "NPCR": npcr,
        "UACI": uaci,
    }

