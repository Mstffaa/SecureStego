
from src.image_metrics import evaluate_image


# Lokasi gambar
original_path = "data/sample_images/cover.png"
stego_path = "data/output/stego.png"


# Melakukan evaluasi
print("=== EVALUASI KUALITAS CITRA ===")

results = evaluate_image(original_path, stego_path)

print("MSE  :", results["MSE"])
print("PSNR :", results["PSNR"], "dB")


# Interpretasi hasil
print("\n=== INTERPRETASI ===")

if results["MSE"] == 0:
    print("Tidak terdapat perubahan nilai piksel.")
else:
    print("Terdapat perubahan nilai piksel.")

print("Evaluasi kualitas citra selesai.")
