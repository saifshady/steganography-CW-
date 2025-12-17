
import os
import sys
import struct

# ---------------------------------------
# BASIC CONSTANTS
# ---------------------------------------

DESKTOP_STEGO_DIR = os.path.join(os.path.expanduser("~"), "Desktop", "steganography")
BMP_HEADER_SIZE_MIN = 54  # standard BMP header size

JPEG_MARKER = b"STEGMSGv1"
JPEG_MARKER_LEN = len(JPEG_MARKER)

# ---------------------------------------
# SIMPLE SAFE FOLDER SETUP
# ---------------------------------------

def ensure_stego_dir():
    try:
        if not os.path.isdir(DESKTOP_STEGO_DIR):
            print("Creating folder:", DESKTOP_STEGO_DIR)
            os.makedirs(DESKTOP_STEGO_DIR, exist_ok=True)
    except Exception as e:
        print("Error creating folder:", e)
        sys.exit(1)

# ---------------------------------------
# LIST IMAGES
# ---------------------------------------

def list_images():
    ensure_stego_dir()
    try:
        files = [
            f for f in os.listdir(DESKTOP_STEGO_DIR)
            if f.lower().endswith((".bmp", ".jpg", ".jpeg"))
        ]
        return files
    except Exception as e:
        print("Error listing files:", e)
        return []

# ---------------------------------------
# SAFE FILE SELECTION
# ---------------------------------------

def choose_file():
    files = list_images()
    if not files:
        print("No BMP/JPEG images found in the folder:\n", DESKTOP_STEGO_DIR)
        sys.exit(1)

    print("Files found:")
    for i, f in enumerate(files, 1):
        print(f" {i}. {f}")

    while True:
        choice = input("Choose file number or filename: ").strip()

        # number choice
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(files):
                return os.path.join(DESKTOP_STEGO_DIR, files[idx])

        # filename choice
        full = os.path.join(DESKTOP_STEGO_DIR, choice)
        if os.path.isfile(full):
            return full

        print("Invalid input. Try again.")

# ---------------------------------------
# SMALL UTILITY: number to bits
# ---------------------------------------

def _int_to_bits(n, bit_count):
    return [(n >> i) & 1 for i in range(bit_count)]

# ---------------------------------------
# HIDE INTO BMP (LSB)
# ---------------------------------------

def hide_in_bmp(bmp_path, message):
    try:
        with open(bmp_path, "rb") as f:
            data = bytearray(f.read())
    except:
        raise ValueError("Could not read BMP file.")

    # basic validations
    if len(data) < BMP_HEADER_SIZE_MIN:
        raise ValueError("File too small to be BMP.")
    if data[:2] != b"BM":
        raise ValueError("Not a BMP file.")

    # get offsets
    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    bits_per_pixel = struct.unpack_from("<H", data, 28)[0]

    if bits_per_pixel not in (24, 32):
        raise ValueError("Only 24/32-bit BMP supported.")

    # capacity
    available_bytes = len(data) - pixel_offset
    if available_bytes <= 0:
        raise ValueError("No pixel data found.")

    msg_bytes = message.encode("utf-8")
    msg_len = len(msg_bytes)

    if msg_len == 0:
        raise ValueError("Message is empty.")

    total_bits_needed = 32 + msg_len * 8

    if total_bits_needed > available_bytes:
        raise ValueError("Message too large for this BMP.")

    # build bitstream
    bits = []
    bits.extend(_int_to_bits(msg_len, 32))
    for b in msg_bytes:
        bits.extend(_int_to_bits(b, 8))

    # write bits
    for i, bit in enumerate(bits):
        idx = pixel_offset + i
        data[idx] = (data[idx] & 0xFE) | bit

    # output file
    base, ext = os.path.splitext(os.path.basename(bmp_path))
    out = os.path.join(os.path.dirname(bmp_path), f"{base}_steg{ext}")

    with open(out, "wb") as f:
        f.write(data)

    return out

# ---------------------------------------
# EXTRACT FROM BMP (LSB)
# ---------------------------------------

def extract_from_bmp(bmp_path):
    try:
        with open(bmp_path, "rb") as f:
            data = f.read()
    except:
        raise ValueError("Cannot read BMP file.")

    if len(data) < BMP_HEADER_SIZE_MIN or data[:2] != b"BM":
        raise ValueError("Not valid BMP.")

    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    bits_per_pixel = struct.unpack_from("<H", data, 28)[0]

    if bits_per_pixel not in (24, 32):
        raise ValueError("Unsupported BMP depth.")

    available_bytes = len(data) - pixel_offset
    if available_bytes < 32:
        raise ValueError("File too small to hold message length.")

    # READ LENGTH
    def bit_at(i): return data[pixel_offset + i] & 1

    msg_len = 0
    for i in range(32):
        msg_len |= (bit_at(i) << i)

    if msg_len < 0:
        raise ValueError("Invalid message length.")

    total_bits = 32 + msg_len * 8
    if total_bits > available_bytes:
        raise ValueError("Corrupted message or incorrect file.")

    # READ BYTES
    out = bytearray()
    pos = pixel_offset + 32

    for b in range(msg_len):
        val = 0
        for bit in range(8):
            val |= ((data[pos + b*8 + bit] & 1) << bit)
        out.append(val)

    return out.decode("utf-8", errors="replace")

# ---------------------------------------
# JPEG APPEND HIDE
# ---------------------------------------

def hide_in_jpeg_append(jpeg_path, message):
    if not os.path.isfile(jpeg_path):
        raise ValueError("JPEG file missing.")

    try:
        with open(jpeg_path, "rb") as f:
            data = f.read()
    except:
        raise ValueError("Cannot read JPEG.")

    msg_bytes = message.encode("utf-8")
    if len(msg_bytes) == 0:
        raise ValueError("Message empty.")

    out = data + JPEG_MARKER + struct.pack(">I", len(msg_bytes)) + msg_bytes

    base, ext = os.path.splitext(os.path.basename(jpeg_path))
    out_path = os.path.join(os.path.dirname(jpeg_path), f"{base}_steg{ext}")

    with open(out_path, "wb") as f:
        f.write(out)

    return out_path

# ---------------------------------------
# JPEG APPEND EXTRACT
# ---------------------------------------

def extract_from_jpeg_append(jpeg_path):
    try:
        with open(jpeg_path, "rb") as f:
            data = f.read()
    except:
        raise ValueError("Cannot read JPEG.")

    idx = data.rfind(JPEG_MARKER)
    if idx == -1:
        raise ValueError("No message found.")

    start = idx + JPEG_MARKER_LEN
    msg_len = struct.unpack_from(">I", data, start)[0]

    start_msg = start + 4
    end_msg = start_msg + msg_len

    if end_msg > len(data):
        raise ValueError("Corrupted message.")

    msg = data[start_msg:end_msg]
    return msg.decode("utf-8", errors="replace")

# ---------------------------------------
# READ MESSAGE
# ---------------------------------------

def read_message_from_user():
    print("Enter message (press Enter twice to finish):")
    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    msg = "\n".join(lines)
    return msg.strip()

# ---------------------------------------
# MENU ACTIONS
# ---------------------------------------

def do_hide():
    path = choose_file()
    msg = read_message_from_user()

    try:
        if path.lower().endswith(".bmp"):
            out = hide_in_bmp(path, msg)
        else:
            out = hide_in_jpeg_append(path, msg)
        print("Message hidden in:", out)
    except Exception as e:
        print("Error:", e)

def do_extract():
    path = choose_file()

    try:
        if path.lower().endswith(".bmp"):
            msg = extract_from_bmp(path)
        else:
            msg = extract_from_jpeg_append(path)

        print("\nExtracted message:\n-------------------")
        print(msg)
        print("-------------------\n")

    except Exception as e:
        print("Error:", e)

# ---------------------------------------
# MAIN MENU
# ---------------------------------------

def main_menu():
    ensure_stego_dir()
    print("==== Simple Steganography Tool ====")
    print("1) Hide message")
    print("2) Extract message")
    print("3) List images")
    print("4) Exit")

    while True:
        choice = input("Enter choice: ")

        if choice == "1":
            do_hide()
            return
        if choice == "2":
            do_extract()
            return
        if choice == "3":
            print("\n".join(list_images()) or "No images found.")
        if choice == "4":
            sys.exit(0)

# ---------------------------------------
# ENTRY POINT
# ---------------------------------------

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nGoodbye!")
