import base64
import html
import io
import os
import tempfile
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import streamlit as st
from cryptography.exceptions import InvalidTag
from PIL import Image, ImageDraw

from src.encryption import decrypt_message, encrypt_message
from src.image_metrics import calculate_npcr_uaci, evaluate_image
from src.lsb_embedding import embed_data
from src.lsb_extraction import extract_data


# =========================================================
# KONFIGURASI & FAVICON
# =========================================================

def build_favicon():
    """Membuat favicon sederhana berwarna biru untuk tab browser."""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle((4, 4, size - 4, size - 4), radius=16, fill=(37, 99, 235, 255))
    draw.arc((21, 14, 43, 36), start=180, end=360, fill=(255, 255, 255, 255), width=5)
    draw.rounded_rectangle((17, 27, 47, 49), radius=6, fill=(255, 255, 255, 255))
    draw.ellipse((29, 34, 35, 40), fill=(37, 99, 235, 255))
    return img


st.set_page_config(
    page_title="SecureStego",
    page_icon=build_favicon(),
    layout="wide",
    initial_sidebar_state="collapsed",
)


# =========================================================
# SESSION STATE (INDEPENDEN UNTUK SEMBUNYIKAN & BUKA)
# =========================================================

def init_session_state():
    defaults = {
        "cover_bytes": None,
        "stego_bytes": None,
        "payload": None,
        "ciphertext_pair": None,
        "encode_meta": None,
        "encode_feedback": None,
        "decode_result": None,
        "decode_file_sig": None,
        "eval_metrics": None,
        "eval_cipher_metrics": None,
        "eval_robustness": None,
        "eval_error": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def reset_evaluation_state():
    st.session_state["eval_metrics"] = None
    st.session_state["eval_cipher_metrics"] = None
    st.session_state["eval_robustness"] = None
    st.session_state["eval_error"] = None


# =========================================================
# FUNGSI TEKNIS (LOGIKA INTI TETAP DIPERTAHANKAN)
# =========================================================

def save_temp(data, suffix=".png"):
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp:
        temp.write(data)
        return temp.name


def cleanup_temp(path):
    if path and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass


def image_to_bytes(image):
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def get_capacity(image_bytes):
    with Image.open(io.BytesIO(image_bytes)) as img:
        width, height = img.size
    capacity_bytes = max(0, (width * height * 3 - 32) // 8)
    return width, height, capacity_bytes


def format_hex_preview(data_bytes, head_bytes=6, tail_bytes=6):
    """Menampilkan potongan hex terbatas (beberapa byte awal dan akhir)."""
    if not data_bytes:
        return "Belum tersedia"
    if len(data_bytes) <= head_bytes + tail_bytes:
        return data_bytes.hex()
    return f"{data_bytes[:head_bytes].hex()}...{data_bytes[-tail_bytes:].hex()}"


def format_kb(num_bytes):
    if num_bytes is None:
        return "—"
    if num_bytes < 1024:
        return f"{num_bytes} B"
    return f"{num_bytes / 1024:.1f} KB"


def flip_one_bit_message(message):
    """Mengubah 1 bit pada pesan sambil menjaga panjang byte UTF-8 tetap sama."""
    raw = bytearray(message.encode("utf-8"))
    if not raw:
        return "a"
    for idx in range(len(raw) - 1, -1, -1):
        if raw[idx] < 0x80:
            raw[idx] ^= 1
            return raw.decode("utf-8")
    last_cp = ord(message[-1])
    candidate_cp = last_cp ^ 1
    if 0xD800 <= candidate_cp <= 0xDFFF:
        candidate_cp = last_cp + 1
    return message[:-1] + chr(candidate_cp)


def extract_fixed_payload(image, payload_length):
    raw = image.convert("RGB").tobytes()
    needed = 32 + payload_length * 8
    bits = [b & 1 for b in raw[:needed]]
    payload_bits = bits[32:32 + payload_length * 8]

    extracted = bytearray()
    for i in range(0, len(payload_bits), 8):
        byte_bits = payload_bits[i:i + 8]
        if len(byte_bits) < 8:
            break
        value = 0
        for bit in byte_bits:
            value = (value << 1) | bit
        extracted.append(value)
    return bytes(extracted)


def calculate_ber(original, extracted):
    original_bits = [(b >> s) & 1 for b in original for s in range(7, -1, -1)]
    extracted_bits = [(b >> s) & 1 for b in extracted for s in range(7, -1, -1)]

    total_bits = len(original_bits)
    if total_bits == 0:
        return 0.0

    errors = 0
    for i in range(total_bits):
        if i >= len(extracted_bits) or original_bits[i] != extracted_bits[i]:
            errors += 1
    return (errors / total_bits) * 100


@st.cache_data(show_spinner=False, max_entries=16)
def bytes_to_preview_uri(image_bytes, max_side=480):
    with Image.open(io.BytesIO(image_bytes)) as img:
        preview = img.convert("RGB")
        preview.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        preview.save(buf, format="PNG")
        encoded = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"data:image/png;base64,{encoded}"


@st.cache_data(show_spinner=False, max_entries=8)
def build_histogram_uri(cover_bytes, stego_bytes):
    """Menghasilkan grafik histogram intensitas piksel aktual (Gambar Asli vs Gambar Stego)."""
    cover_arr = np.asarray(Image.open(io.BytesIO(cover_bytes)).convert("RGB"), dtype=np.uint8)
    stego_arr = np.asarray(Image.open(io.BytesIO(stego_bytes)).convert("RGB"), dtype=np.uint8)

    bins = np.arange(257)
    hist_cover, _ = np.histogram(cover_arr.ravel(), bins=bins)
    hist_stego, _ = np.histogram(stego_arr.ravel(), bins=bins)
    x = np.arange(256)

    fig, ax = plt.subplots(figsize=(4.4, 2.0), dpi=140)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")

    ax.fill_between(x, hist_cover, color="#2563EB", alpha=0.16)
    ax.plot(x, hist_cover, color="#2563EB", linewidth=1.35, label="Gambar Asli")
    ax.plot(x, hist_stego, color="#EA580C", linewidth=1.25, linestyle="--", label="Gambar Stego")

    ax.set_xlim(0, 255)
    ax.set_ylim(bottom=0)
    ax.set_xlabel("Intensitas Piksel (0–255)", fontsize=7.5, color="#475569", labelpad=2)
    ax.set_ylabel("Frekuensi", fontsize=7.5, color="#475569", labelpad=2)
    ax.tick_params(axis="both", labelsize=7, colors="#64748B", length=2, pad=2)
    ax.grid(True, linestyle=":", linewidth=0.6, color="#E2E8F0")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#CBD5E1")
    ax.spines["bottom"].set_color("#CBD5E1")
    ax.legend(
        loc="upper right",
        frameon=True,
        facecolor="#FFFFFF",
        edgecolor="#E2E8F0",
        fontsize=7,
        borderpad=0.32,
        handlelength=1.8,
    )

    fig.tight_layout(pad=0.3)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=140)
    plt.close(fig)
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def _try_extract(image_bytes, original_payload):
    path = save_temp(image_bytes)
    try:
        extracted = extract_data(path)
        return "Berhasil", ("Utuh" if extracted == original_payload else "Berubah")
    except Exception:
        return "Gagal", "Rusak"
    finally:
        cleanup_temp(path)


def run_robustness_suite(stego_bytes, original_payload):
    original_image = Image.open(io.BytesIO(stego_bytes)).convert("RGB")
    scenarios = []

    # 1. PNG tanpa manipulasi
    ber = calculate_ber(
        original_payload, extract_fixed_payload(original_image, len(original_payload))
    )
    ext, integ = _try_extract(stego_bytes, original_payload)
    scenarios.append({"scenario": "PNG Asli", "ber": ber, "extraction": ext, "integrity": integ})

    # 2. JPEG Quality 50
    jpeg_buffer = io.BytesIO()
    original_image.save(jpeg_buffer, format="JPEG", quality=50)
    jpeg_buffer.seek(0)
    jpeg_image = Image.open(jpeg_buffer).convert("RGB")
    ber = calculate_ber(
        original_payload, extract_fixed_payload(jpeg_image, len(original_payload))
    )
    ext, integ = _try_extract(image_to_bytes(jpeg_image), original_payload)
    scenarios.append({"scenario": "Kompresi JPEG (Q50)", "ber": ber, "extraction": ext, "integrity": integ})

    # 3. Resize 50% -> ukuran awal
    original_size = original_image.size
    small_size = (max(1, original_size[0] // 2), max(1, original_size[1] // 2))
    resized = original_image.resize(small_size, Image.Resampling.LANCZOS)
    restored = resized.resize(original_size, Image.Resampling.LANCZOS)
    ber = calculate_ber(
        original_payload, extract_fixed_payload(restored, len(original_payload))
    )
    ext, integ = _try_extract(image_to_bytes(restored), original_payload)
    scenarios.append({"scenario": "Resize 50%", "ber": ber, "extraction": ext, "integrity": integ})

    return scenarios


def execute_full_evaluation():
    cover_bytes = st.session_state["cover_bytes"]
    stego_bytes = st.session_state["stego_bytes"]
    payload = st.session_state["payload"]
    ciphertext_pair = st.session_state.get("ciphertext_pair")

    cover_path = save_temp(cover_bytes)
    stego_path = save_temp(stego_bytes)
    try:
        metrics = evaluate_image(cover_path, stego_path)
        scenarios = run_robustness_suite(stego_bytes, payload)
        cipher_metrics = None
        if ciphertext_pair is not None:
            cipher_metrics = calculate_npcr_uaci(ciphertext_pair[0], ciphertext_pair[1])
        st.session_state["eval_metrics"] = metrics
        st.session_state["eval_cipher_metrics"] = cipher_metrics
        st.session_state["eval_robustness"] = scenarios
        st.session_state["eval_error"] = None
    except Exception as error:
        st.session_state["eval_metrics"] = None
        st.session_state["eval_cipher_metrics"] = None
        st.session_state["eval_robustness"] = None
        st.session_state["eval_error"] = str(error)
    finally:
        cleanup_temp(cover_path)
        cleanup_temp(stego_path)


# =========================================================
# CSS — MINIMALIS, LIGHT MODE, SATU LAYAR TANPA SCROLL
# =========================================================

def inject_styles():
    st.html(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500&display=swap');

        :root {
            --bg: #F8FAFC;
            --surface: #FFFFFF;
            --surface-soft: #F8FAFC;
            --border: #E2E8F0;
            --border-strong: #CBD5E1;
            --text: #0F172A;
            --text-2: #475569;
            --text-3: #64748B;
            --blue: #2563EB;
            --blue-hover: #1D4ED8;
            --blue-soft: #EFF6FF;
            --ok-bg: #F0FDF4;
            --ok-border: #BBF7D0;
            --ok-text: #15803D;
            --err-bg: #FEF2F2;
            --err-border: #FECACA;
            --err-text: #B91C1C;
            --warn-bg: #FFFBEB;
            --warn-border: #FDE68A;
            --warn-text: #B45309;
        }

        header[data-testid="stHeader"],
        #MainMenu,
        footer,
        [data-testid="stToolbar"],
        [data-testid="stDecoration"],
        [data-testid="stStatusWidget"] {
            display: none !important;
            visibility: hidden !important;
            height: 0 !important;
        }

        [data-testid="stElementContainer"]:has(> div > style),
        [data-testid="stHtml"]:has(> style) {
            display: none !important;
            height: 0 !important;
            margin: 0 !important;
            padding: 0 !important;
        }

        html, body, .stApp {
            background: var(--bg) !important;
            color: var(--text) !important;
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
            font-size: 13px;
            overflow-x: hidden !important;
        }

        [data-testid="stMainBlockContainer"],
        .block-container {
            max-width: 1340px !important;
            padding: 8px 18px 8px 18px !important;
            margin: 0 auto !important;
        }

        [data-testid="stVerticalBlock"] {
            gap: 0.42rem !important;
        }

        [data-testid="stHorizontalBlock"] {
            gap: 0.7rem !important;
        }

        /* ---------- Header Minimalis ---------- */
        .ss-header {
            padding: 2px 2px 4px 2px;
            border-bottom: 1px solid var(--border);
        }
        .ss-brand {
            font-size: 20px;
            font-weight: 700;
            letter-spacing: -0.025em;
            color: var(--text);
            line-height: 1.15;
        }

        /* ---------- Panel Operasional (Atas) ---------- */
        .st-key-encode_panel,
        .st-key-decode_panel {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 11px 14px !important;
        }
        .st-key-encode_panel [data-testid="stVerticalBlock"],
        .st-key-decode_panel [data-testid="stVerticalBlock"] {
            gap: 0.36rem !important;
        }
        .st-key-encode_panel [data-testid="stHorizontalBlock"],
        .st-key-decode_panel [data-testid="stHorizontalBlock"] {
            gap: 0.6rem !important;
        }

        @media (min-width: 1024px) {
            .st-key-encode_panel,
            .st-key-decode_panel {
                min-height: clamp(232px, 32.5vh, 268px);
            }
        }

        .ss-panel-head {
            display: flex;
            align-items: baseline;
            justify-content: space-between;
            gap: 8px;
            padding-bottom: 5px;
            border-bottom: 1px solid #F1F5F9;
        }
        .ss-panel-title {
            font-size: 14px;
            font-weight: 700;
            color: var(--text);
        }
        .ss-cap-mini {
            font-size: 11.5px;
            color: var(--text-3);
            font-variant-numeric: tabular-nums;
            white-space: nowrap;
        }
        .ss-cap-mini.err {
            color: var(--err-text);
            font-weight: 600;
        }

        /* ---------- Form & Widget ---------- */
        label[data-testid="stWidgetLabel"] {
            margin-bottom: 1px !important;
            min-height: 0 !important;
        }
        label[data-testid="stWidgetLabel"] p {
            font-size: 12.5px !important;
            font-weight: 600 !important;
            color: var(--text) !important;
        }

        [data-testid="stFileUploader"] {
            padding: 0 !important;
        }
        [data-testid="stFileUploaderDropzone"] {
            background: var(--surface-soft) !important;
            border: 1px dashed var(--border-strong) !important;
            border-radius: 7px !important;
            padding: 4px 10px !important;
            min-height: 36px !important;
            gap: 6px !important;
        }
        [data-testid="stFileUploaderDropzone"]:hover {
            border-color: var(--blue) !important;
            background: var(--blue-soft) !important;
        }
        [data-testid="stFileUploaderDropzone"] > div {
            flex-wrap: nowrap !important;
        }
        [data-testid="stFileUploaderDropzoneInstructions"] span {
            font-size: 11.5px !important;
            color: var(--text-2) !important;
        }
        [data-testid="stFileUploaderDropzoneInstructions"] small {
            display: none !important;
        }
        [data-testid="stFileUploaderDropzone"] button {
            font-size: 11.5px !important;
            padding: 2px 8px !important;
            min-height: 24px !important;
            border-radius: 6px !important;
            background: var(--surface) !important;
            border: 1px solid var(--border-strong) !important;
            color: var(--text) !important;
        }
        [data-testid="stFileUploaderFile"] {
            padding: 1px 4px !important;
            font-size: 11.5px !important;
        }
        [data-testid="stFileUploaderPagination"] {
            display: none !important;
        }

        textarea,
        input[type="text"],
        input[type="password"] {
            font-family: 'Inter', sans-serif !important;
            font-size: 13px !important;
            background: var(--surface) !important;
            color: var(--text) !important;
            border-radius: 7px !important;
        }
        input[type="password"],
        input[type="text"] {
            padding-top: 5px !important;
            padding-bottom: 5px !important;
        }
        div[data-baseweb="input"],
        div[data-baseweb="textarea"] {
            border-color: var(--border-strong) !important;
            border-radius: 7px !important;
            background: var(--surface) !important;
        }
        div[data-baseweb="input"]:focus-within,
        div[data-baseweb="textarea"]:focus-within {
            border-color: var(--blue) !important;
            box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.12) !important;
        }

        button[data-testid="stBaseButton-primary"],
        [data-testid="stDownloadButton"] button[data-testid="stBaseButton-primary"] {
            background: var(--blue) !important;
            border: 1px solid var(--blue) !important;
            color: #FFFFFF !important;
            font-size: 13px !important;
            font-weight: 600 !important;
            border-radius: 7px !important;
            min-height: 36px !important;
            height: 36px !important;
            box-shadow: none !important;
            transition: background 0.15s ease;
        }
        button[data-testid="stBaseButton-primary"]:hover,
        [data-testid="stDownloadButton"] button[data-testid="stBaseButton-primary"]:hover {
            background: var(--blue-hover) !important;
            border-color: var(--blue-hover) !important;
        }
        button[data-testid="stBaseButton-secondary"],
        [data-testid="stDownloadButton"] button[data-testid="stBaseButton-secondary"] {
            background: var(--surface) !important;
            border: 1px solid var(--blue) !important;
            color: var(--blue) !important;
            font-size: 13px !important;
            font-weight: 600 !important;
            border-radius: 7px !important;
            min-height: 36px !important;
            height: 36px !important;
            box-shadow: none !important;
        }
        button[data-testid="stBaseButton-secondary"]:hover,
        [data-testid="stDownloadButton"] button[data-testid="stBaseButton-secondary"]:hover {
            background: var(--blue-soft) !important;
        }
        button[data-testid="stBaseButton-primary"]:disabled,
        [data-testid="stDownloadButton"] button:disabled {
            background: #E2E8F0 !important;
            border-color: #CBD5E1 !important;
            color: #64748B !important;
        }

        /* ---------- Output Dekripsi & Status ---------- */
        .ss-slot-label {
            font-size: 12px;
            font-weight: 600;
            color: var(--text-2);
            margin-bottom: 3px;
        }
        .ss-message-box {
            height: clamp(148px, 21vh, 182px);
            background: var(--surface-soft);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 9px 11px;
            font-size: 13.5px;
            line-height: 1.5;
            color: var(--text);
            white-space: pre-wrap;
            word-break: break-word;
            overflow-y: auto;
        }
        .ss-message-box.revealed {
            background: var(--surface);
            border-color: var(--border-strong);
        }
        .ss-message-box.locked {
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--text-3);
            font-size: 12.5px;
            text-align: center;
        }

        .ss-indicator {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            flex-shrink: 0;
            background: #94A3B8;
        }
        .ss-status.ok .ss-indicator { background: #16A34A; }
        .ss-status.err .ss-indicator { background: #DC2626; }
        .ss-status.warn .ss-indicator { background: #D97706; }

        .ss-status {
            display: flex;
            align-items: center;
            gap: 7px;
            padding: 5px 10px;
            border-radius: 7px;
            font-size: 12px;
            line-height: 1.3;
            border: 1px solid var(--border);
            background: var(--surface-soft);
            color: var(--text-2);
            min-height: 30px;
        }
        .ss-status.ok {
            background: var(--ok-bg);
            border-color: var(--ok-border);
            color: var(--ok-text);
        }
        .ss-status.err {
            background: var(--err-bg);
            border-color: var(--err-border);
            color: var(--err-text);
        }
        .ss-status.warn {
            background: var(--warn-bg);
            border-color: var(--warn-border);
            color: var(--warn-text);
        }

        /* ---------- Panel Hasil Enkripsi ---------- */
        .ss-enc-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 9px 14px;
        }
        .ss-enc-top {
            display: flex;
            align-items: baseline;
            justify-content: space-between;
            margin-bottom: 6px;
        }
        .ss-enc-title {
            font-size: 13.5px;
            font-weight: 700;
            color: var(--text);
        }
        .ss-enc-status {
            font-size: 12px;
            font-weight: 600;
            color: var(--text-3);
        }
        .ss-enc-status.ok {
            color: var(--ok-text);
        }
        .ss-enc-grid {
            display: grid;
            grid-template-columns: 0.9fr 1.15fr 0.75fr 1.65fr 0.9fr;
            gap: 10px;
            padding-top: 6px;
            border-top: 1px solid #F1F5F9;
        }
        .ss-enc-item {
            display: flex;
            flex-direction: column;
            gap: 2px;
            min-width: 0;
        }
        .ss-enc-k {
            font-size: 11px;
            font-weight: 600;
            color: var(--text-3);
            text-transform: uppercase;
            letter-spacing: 0.03em;
        }
        .ss-enc-v {
            font-size: 12.5px;
            font-weight: 600;
            color: var(--text);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            font-variant-numeric: tabular-nums;
        }
        .ss-enc-v.hex {
            font-family: 'JetBrains Mono', ui-monospace, Consolas, monospace;
            font-size: 12px;
            color: var(--blue);
        }
        .ss-enc-v.muted {
            font-weight: 500;
            color: var(--text-3);
        }

        /* ---------- Bagian Bawah: 3 Blok (Gambar | Metrik | Histogram) ---------- */
        .ss-bottom-grid {
            display: grid;
            grid-template-columns: 1.02fr 1.24fr 1.08fr;
            gap: 10px;
            align-items: stretch;
        }
        .ss-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 9px 13px;
            display: flex;
            flex-direction: column;
        }
        .ss-card-top {
            display: flex;
            align-items: baseline;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 6px;
        }
        .ss-card-title {
            font-size: 13.5px;
            font-weight: 700;
            color: var(--text);
        }
        .ss-card-sub {
            font-size: 11.5px;
            color: var(--text-3);
            font-variant-numeric: tabular-nums;
        }

        .ss-compare-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
            flex: 1;
        }
        .ss-stage {
            height: clamp(134px, 19.5vh, 174px);
            background: var(--surface-soft);
            border: 1px solid var(--border);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            padding: 4px;
        }
        .ss-stage img {
            max-width: 100%;
            max-height: 100%;
            width: auto;
            height: auto;
            object-fit: contain;
            border-radius: 4px;
        }
        .ss-empty-text {
            color: var(--text-3);
            font-size: 12px;
            text-align: center;
            padding: 6px;
        }

        .ss-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 12.5px;
            border: 1px solid var(--border);
            border-radius: 8px;
            overflow: hidden;
            flex: 1;
        }
        .ss-table th {
            text-align: left;
            font-size: 11px;
            font-weight: 600;
            color: var(--text-3);
            background: var(--surface-soft);
            padding: 5px 8px;
            border-bottom: 1px solid var(--border);
            text-transform: uppercase;
            letter-spacing: 0.03em;
        }
        .ss-table td {
            padding: clamp(4px, 0.56vh, 6px) 8px;
            border-bottom: 1px solid #F1F5F9;
            color: var(--text);
            line-height: 1.2;
        }
        .ss-table tr:last-child td {
            border-bottom: none;
        }
        .ss-table td.col-metric {
            font-weight: 700;
            width: 15%;
        }
        .ss-table td.col-val {
            font-weight: 700;
            font-variant-numeric: tabular-nums;
            width: 27%;
            color: var(--blue);
            white-space: nowrap;
        }
        .ss-table td.col-val.pending {
            font-weight: 500;
            color: var(--text-3);
        }
        .ss-table td.col-desc {
            color: var(--text-2);
        }

        .ss-hist-stage {
            height: clamp(152px, 22vh, 192px);
            background: var(--surface-soft);
            border: 1px solid var(--border);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            padding: 2px;
        }
        .ss-hist-stage img {
            width: 100%;
            height: 100%;
            object-fit: contain;
        }

        /* ---------- Footer Ringkas ---------- */
        .ss-footer {
            text-align: center;
            font-size: 12px;
            font-weight: 500;
            color: var(--text-3);
            letter-spacing: 0.03em;
            padding-top: 2px;
        }

        @media (max-width: 1024px) {
            .ss-bottom-grid,
            .ss-enc-grid {
                grid-template-columns: 1fr;
            }
        }
        </style>
        """
    )


# =========================================================
# KOMPONEN BERSAMA
# =========================================================

def status_html(level, text):
    return f'<div class="ss-status {level}"><span class="ss-indicator"></span><span>{html.escape(text)}</span></div>'


def render_header():
    st.html('<div class="ss-header"><div class="ss-brand">SecureStego</div></div>')


# =========================================================
# PANEL KIRI: SEMBUNYIKAN PESAN
# =========================================================

def render_encode_panel():
    cover_bytes = None
    width = height = capacity = None
    cover_name = None
    image_error = None

    with st.container(key="encode_panel"):
        cover_file_state = st.session_state.get("cover_upload")
        cap_badge = ""
        if cover_file_state is not None:
            try:
                _, _, cap_preview = get_capacity(cover_file_state.getvalue())
                msg_now = st.session_state.get("encode_message", "")
                msg_b = len(msg_now.encode("utf-8")) if msg_now else 0
                est_b = (16 + 12 + msg_b + 16) if msg_b > 0 else 0
                pct = (est_b / cap_preview * 100.0) if cap_preview else 0.0
                if est_b > cap_preview:
                    cap_badge = '<span class="ss-cap-mini err">Melebihi kapasitas</span>'
                else:
                    cap_badge = f'<span class="ss-cap-mini">Kapasitas {pct:.1f}% ({est_b:,}/{cap_preview:,} B)</span>'
            except Exception:
                cap_badge = ""

        st.html(
            f'<div class="ss-panel-head">'
            f'<span class="ss-panel-title">Sembunyikan Pesan</span>'
            f'{cap_badge}'
            f'</div>'
        )

        row_l, row_r = st.columns([1.22, 0.78], gap="small")
        with row_l:
            cover_file = st.file_uploader(
                "Upload Gambar Asli",
                type=["png", "jpg", "jpeg"],
                key="cover_upload",
            )
            if cover_file is not None:
                cover_bytes = cover_file.getvalue()
                cover_name = cover_file.name
                try:
                    width, height, capacity = get_capacity(cover_bytes)
                except Exception:
                    cover_bytes = None
                    image_error = "Format gambar tidak valid."

        with row_r:
            password = st.text_input(
                "Password",
                type="password",
                placeholder="Masukkan password",
                key="encode_password",
            )

        message = st.text_area(
            "Pesan Rahasia",
            placeholder="Tulis pesan rahasia...",
            height=60,
            key="encode_message",
        )

        msg_bytes_len = len(message.encode("utf-8")) if message else 0
        est_payload = (16 + 12 + msg_bytes_len + 16) if msg_bytes_len > 0 else 0
        over_capacity = capacity is not None and est_payload > capacity
        password_missing = cover_bytes is not None and bool(message.strip()) and not password

        ready = (
            cover_bytes is not None
            and bool(message.strip())
            and bool(password)
            and not over_capacity
        )

        stego_bytes = st.session_state.get("stego_bytes")
        if stego_bytes is not None:
            btn_l, btn_r = st.columns([1.05, 0.95], gap="small")
            with btn_l:
                encode_clicked = st.button(
                    "Sembunyikan Pesan",
                    type="primary",
                    use_container_width=True,
                    disabled=not ready,
                    key="btn_encode",
                )
            with btn_r:
                st.download_button(
                    "Download Gambar Stego",
                    data=stego_bytes,
                    file_name="stego.png",
                    mime="image/png",
                    type="secondary",
                    use_container_width=True,
                    key="btn_download_stego",
                )
        else:
            encode_clicked = st.button(
                "Sembunyikan Pesan",
                type="primary",
                use_container_width=True,
                disabled=not ready,
                key="btn_encode",
            )

        if encode_clicked and ready:
            cover_path = None
            output_path = None
            success = False
            try:
                with st.spinner("Memproses enkripsi dan penyisipan..."):
                    t_start = time.perf_counter()
                    encrypted_data = encrypt_message(message, password)
                    payload = (
                        encrypted_data["salt"]
                        + encrypted_data["nonce"]
                        + encrypted_data["ciphertext"]
                    )

                    if len(payload) > capacity:
                        st.session_state["encode_feedback"] = (
                            "err",
                            "Pesan melebihi kapasitas gambar.",
                        )
                    else:
                        cover_image = Image.open(io.BytesIO(cover_bytes)).convert("RGB")
                        cover_png = image_to_bytes(cover_image)
                        cover_path = save_temp(cover_png)

                        output_path = save_temp(b"", suffix=".png")
                        embed_data(cover_path, payload, output_path)
                        with open(output_path, "rb") as file:
                            stego_out = file.read()

                        elapsed_ms = (time.perf_counter() - t_start) * 1000.0

                        # Ciphertext pembanding (1 bit input berubah) untuk NPCR & UACI aktual
                        modified_message = flip_one_bit_message(message)
                        modified_encrypted = encrypt_message(modified_message, password)

                        st.session_state["cover_bytes"] = cover_png
                        st.session_state["stego_bytes"] = stego_out
                        st.session_state["payload"] = payload
                        st.session_state["ciphertext_pair"] = (
                            encrypted_data["ciphertext"],
                            modified_encrypted["ciphertext"],
                        )
                        st.session_state["encode_meta"] = {
                            "width": width,
                            "height": height,
                            "capacity": capacity,
                            "plaintext_len": len(message.encode("utf-8")),
                            "salt_len": len(encrypted_data["salt"]),
                            "nonce_len": len(encrypted_data["nonce"]),
                            "ciphertext_len": len(encrypted_data["ciphertext"]),
                            "ciphertext_hex": format_hex_preview(encrypted_data["ciphertext"]),
                            "payload_len": len(payload),
                            "cover_file_size": len(cover_bytes),
                            "stego_file_size": len(stego_out),
                            "elapsed_ms": elapsed_ms,
                            "usage_pct": (len(payload) / capacity * 100) if capacity else 0.0,
                            "cover_name": cover_name or "cover.png",
                        }
                        reset_evaluation_state()
                        execute_full_evaluation()
                        st.session_state["encode_feedback"] = (
                            "ok",
                            "Pesan berhasil disembunyikan ke dalam gambar stego.",
                        )
                        success = True
            except Exception as error:
                st.session_state["encode_feedback"] = ("err", f"Proses gagal: {error}")
            finally:
                cleanup_temp(cover_path)
                cleanup_temp(output_path)

            if success:
                st.rerun()

        feedback = st.session_state.get("encode_feedback")
        if image_error:
            st.html(status_html("err", image_error))
        elif over_capacity:
            st.html(status_html("err", "Pesan melebihi kapasitas gambar."))
        elif password_missing:
            st.html(status_html("warn", "Password tidak boleh kosong."))
        elif feedback:
            st.html(status_html(feedback[0], feedback[1]))
        else:
            st.html(status_html("", "Siap memproses penyisipan pesan."))


# =========================================================
# PANEL KANAN: BUKA PESAN
# =========================================================

def render_decode_panel():
    uploaded_bytes = None
    upload_error = None

    with st.container(key="decode_panel"):
        st.html(
            '<div class="ss-panel-head">'
            '<span class="ss-panel-title">Buka Pesan</span>'
            '</div>'
        )

        sub_input, sub_output = st.columns([0.98, 1.02], gap="small")

        with sub_input:
            stego_file = st.file_uploader(
                "Upload Gambar Stego",
                type=["png"],
                key="decode_upload",
            )

            if stego_file is not None:
                uploaded_bytes = stego_file.getvalue()
                file_sig = (stego_file.name, len(uploaded_bytes))
                if st.session_state["decode_file_sig"] != file_sig:
                    st.session_state["decode_file_sig"] = file_sig
                    st.session_state["decode_result"] = None
                try:
                    get_capacity(uploaded_bytes)
                except Exception:
                    uploaded_bytes = None
                    upload_error = "File bukan gambar PNG yang valid."
                    st.session_state["decode_result"] = None
            else:
                if st.session_state["decode_file_sig"] is not None:
                    st.session_state["decode_file_sig"] = None
                    st.session_state["decode_result"] = None

            decode_password = st.text_input(
                "Password",
                type="password",
                placeholder="Masukkan password",
                key="decode_password",
            )

            decode_clicked = st.button(
                "Buka Pesan",
                type="primary",
                use_container_width=True,
                disabled=(uploaded_bytes is None or not decode_password),
                key="btn_decode",
            )

            if decode_clicked:
                st.session_state["decode_result"] = None
                stego_path = save_temp(uploaded_bytes)
                try:
                    with st.spinner("Mengekstrak dan mendekripsi..."):
                        payload = extract_data(stego_path)
                        if len(payload) < 44:
                            raise ValueError("Gambar tidak memuat payload terenkripsi.")

                        encrypted_data = {
                            "salt": payload[:16],
                            "nonce": payload[16:28],
                            "ciphertext": payload[28:],
                        }
                        plaintext = decrypt_message(encrypted_data, decode_password)

                    st.session_state["decode_result"] = {
                        "status": "ok",
                        "message": "Autentikasi berhasil. Pesan dibuka.",
                        "plaintext": plaintext,
                    }
                except InvalidTag:
                    st.session_state["decode_result"] = {
                        "status": "err",
                        "message": "Password salah atau autentikasi gagal.",
                        "plaintext": None,
                    }
                except Exception:
                    st.session_state["decode_result"] = {
                        "status": "err",
                        "message": "Gambar tidak valid atau tidak berisi pesan.",
                        "plaintext": None,
                    }
                finally:
                    cleanup_temp(stego_path)

            result = st.session_state.get("decode_result")
            if upload_error:
                st.html(status_html("err", upload_error))
            elif uploaded_bytes is not None and not decode_password:
                st.html(status_html("warn", "Password tidak boleh kosong."))
            elif result is None:
                st.html(status_html("", "Siap memverifikasi dan membuka pesan."))
            else:
                st.html(status_html(result["status"], result["message"]))

        with sub_output:
            result = st.session_state.get("decode_result")
            if upload_error:
                msg_box = '<div class="ss-message-box locked">Gambar tidak valid.</div>'
            elif result is None:
                msg_box = '<div class="ss-message-box locked">Pesan rahasia tampil setelah dekripsi berhasil.</div>'
            elif result["status"] == "ok":
                msg_box = f'<div class="ss-message-box revealed">{html.escape(result["plaintext"])}</div>'
            else:
                msg_box = '<div class="ss-message-box locked">Autentikasi gagal. Pesan tidak ditampilkan.</div>'

            st.html(
                f"""
                <div class="ss-slot-label">Hasil Dekripsi</div>
                {msg_box}
                """
            )


# =========================================================
# PANEL HASIL ENKRIPSI
# =========================================================

def render_encryption_result():
    meta = st.session_state.get("encode_meta")
    done = meta is not None and st.session_state.get("stego_bytes") is not None

    if done:
        status_cls = " ok"
        status_txt = "Berhasil"
        hex_val = html.escape(meta["ciphertext_hex"])
        hex_cls = " hex"
        size_val = f'{meta["ciphertext_len"]} byte'
        size_cls = ""
    else:
        status_cls = ""
        status_txt = "Belum diproses"
        hex_val = "Belum tersedia"
        hex_cls = " muted"
        size_val = "Belum tersedia"
        size_cls = " muted"

    st.html(
        f"""
        <div class="ss-enc-card">
            <div class="ss-enc-top">
                <span class="ss-enc-title">Hasil Enkripsi</span>
                <span class="ss-enc-status{status_cls}">Status: {status_txt}</span>
            </div>
            <div class="ss-enc-grid">
                <div class="ss-enc-item">
                    <span class="ss-enc-k">Algoritma</span>
                    <span class="ss-enc-v">AES-256-GCM</span>
                </div>
                <div class="ss-enc-item">
                    <span class="ss-enc-k">Derivasi Kunci</span>
                    <span class="ss-enc-v">PBKDF2-HMAC-SHA256</span>
                </div>
                <div class="ss-enc-item">
                    <span class="ss-enc-k">Penyisipan</span>
                    <span class="ss-enc-v">LSB</span>
                </div>
                <div class="ss-enc-item">
                    <span class="ss-enc-k">Ciphertext (Hex)</span>
                    <span class="ss-enc-v{hex_cls}">{hex_val}</span>
                </div>
                <div class="ss-enc-item">
                    <span class="ss-enc-k">Ukuran Ciphertext</span>
                    <span class="ss-enc-v{size_cls}">{size_val}</span>
                </div>
            </div>
        </div>
        """
    )


# =========================================================
# BAGIAN BAWAH: 2 GAMBAR | 5 METRIK | HISTOGRAM + FOOTER
# =========================================================

def render_bottom_dashboard():
    metrics = st.session_state.get("eval_metrics")
    cipher_metrics = st.session_state.get("eval_cipher_metrics")
    robustness = st.session_state.get("eval_robustness")
    eval_error = st.session_state.get("eval_error")
    cover_bytes = st.session_state.get("cover_bytes")
    stego_bytes = st.session_state.get("stego_bytes")
    meta = st.session_state.get("encode_meta")

    has_eval = metrics is not None and robustness is not None

    if has_eval:
        mse_val = f"{metrics['MSE']:.6f}"
        psnr_val = "∞ dB" if metrics["PSNR"] == float("inf") else f"{metrics['PSNR']:.2f} dB"
        ber_val = f"{robustness[0]['ber']:.4f}%"
        npcr_val = f"{cipher_metrics['NPCR']:.2f}%" if cipher_metrics is not None else "Belum tersedia"
        uaci_val = f"{cipher_metrics['UACI']:.2f}%" if cipher_metrics is not None else "Belum tersedia"
        pending_cls = ""
        cipher_pending = " pending" if cipher_metrics is None else ""
        eval_sub = ""
    else:
        mse_val = psnr_val = ber_val = npcr_val = uaci_val = "Belum tersedia"
        pending_cls = cipher_pending = " pending"
        eval_sub = f"Gagal: {html.escape(eval_error)}" if eval_error else "Belum diuji"

    cover_slot = (
        f'<img src="{bytes_to_preview_uri(cover_bytes)}" alt="Gambar Asli" />'
        if cover_bytes is not None
        else '<div class="ss-empty-text">Belum ada gambar</div>'
    )
    stego_slot = (
        f'<img src="{bytes_to_preview_uri(stego_bytes)}" alt="Gambar Stego" />'
        if stego_bytes is not None
        else '<div class="ss-empty-text">Belum diproses</div>'
    )

    if cover_bytes is not None and stego_bytes is not None:
        hist_uri = build_histogram_uri(cover_bytes, stego_bytes)
        hist_content = f'<img src="{hist_uri}" alt="Grafik Histogram" />'
    else:
        hist_content = '<div class="ss-empty-text">Histogram tampil setelah penyisipan.</div>'

    size_sub = (
        f'{format_kb(meta["cover_file_size"])} &rarr; {format_kb(meta["stego_file_size"])}'
        if meta is not None
        else ""
    )
    time_sub = f'{meta["elapsed_ms"]:.0f} ms' if meta is not None else ""

    st.html(
        f"""
        <div class="ss-bottom-grid">
            <div class="ss-card">
                <div class="ss-card-top">
                    <span class="ss-card-title">Perbandingan Gambar</span>
                    <span class="ss-card-sub">{size_sub}</span>
                </div>
                <div class="ss-compare-grid">
                    <div>
                        <div class="ss-slot-label">Gambar Asli</div>
                        <div class="ss-stage">{cover_slot}</div>
                    </div>
                    <div>
                        <div class="ss-slot-label">Gambar Stego</div>
                        <div class="ss-stage">{stego_slot}</div>
                    </div>
                </div>
            </div>

            <div class="ss-card">
                <div class="ss-card-top">
                    <span class="ss-card-title">Hasil Pengujian</span>
                    <span class="ss-card-sub">{eval_sub}</span>
                </div>
                <table class="ss-table">
                    <thead>
                        <tr><th>Metrik</th><th>Nilai</th><th>Keterangan</th></tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td class="col-metric">MSE</td>
                            <td class="col-val{pending_cls}">{html.escape(mse_val)}</td>
                            <td class="col-desc">Perbedaan piksel (asli vs stego)</td>
                        </tr>
                        <tr>
                            <td class="col-metric">PSNR</td>
                            <td class="col-val{pending_cls}">{html.escape(psnr_val)}</td>
                            <td class="col-desc">Kualitas gambar stego</td>
                        </tr>
                        <tr>
                            <td class="col-metric">BER</td>
                            <td class="col-val{pending_cls}">{html.escape(ber_val)}</td>
                            <td class="col-desc">Perubahan bit payload</td>
                        </tr>
                        <tr>
                            <td class="col-metric">NPCR</td>
                            <td class="col-val{cipher_pending}">{html.escape(npcr_val)}</td>
                            <td class="col-desc">Perubahan byte ciphertext</td>
                        </tr>
                        <tr>
                            <td class="col-metric">UACI</td>
                            <td class="col-val{cipher_pending}">{html.escape(uaci_val)}</td>
                            <td class="col-desc">Intensitas perubahan ciphertext</td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <div class="ss-card">
                <div class="ss-card-top">
                    <span class="ss-card-title">Grafik Histogram</span>
                    <span class="ss-card-sub">{time_sub}</span>
                </div>
                <div class="ss-hist-stage">{hist_content}</div>
            </div>
        </div>

        <div class="ss-footer">AES-256-GCM &nbsp;|&nbsp; PBKDF2-HMAC-SHA256 &nbsp;|&nbsp; LSB</div>
        """
    )


# =========================================================
# MAIN
# =========================================================

def main():
    init_session_state()
    inject_styles()
    render_header()

    col_left, col_right = st.columns([1.0, 1.0], gap="small")
    with col_left:
        render_encode_panel()
    with col_right:
        render_decode_panel()

    render_encryption_result()
    render_bottom_dashboard()


if __name__ == "__main__":
    main()
