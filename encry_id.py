import argparse
import math
import re
from collections import Counter


# --- 1. HASH & ENCODING IDENTIFIER ---
HASH_PATTERNS = [
    (r"^[a-fA-F0-9]{32}$", "MD5 / NTLM / MD4"),
    (r"^[a-fA-F0-9]{40}$", "SHA-1 / RIPEMD-160"),
    (r"^[a-fA-F0-9]{56}$", "SHA-224"),
    (r"^[a-fA-F0-9]{64}$", "SHA-256 / HMAC-SHA256"),
    (r"^[a-fA-F0-9]{96}$", "SHA-384"),
    (r"^[a-fA-F0-9]{128}$", "SHA-512 / SHA3-512"),
    (r"^\$2[ayb]\$.{56}$", "bcrypt Hash"),
    (
        r"^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$",
        "JWT (JSON Web Token)",
    ),
    (
        r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$",
        "Base64 Encoded Text",
    ),
]


def identify_text(text: str) -> list[str]:
    """Identifies potential hash or encoding formats from an input string."""
    text = text.strip()
    matches = []

    for pattern, name in HASH_PATTERNS:
        if re.match(pattern, text):
            matches.append(name)

    return matches if matches else ["Unknown / Plaintext / Arbitrary Ciphertext"]


# --- 2. FILE SHANNON ENTROPY CALCULATOR ---
def calculate_entropy(data: bytes) -> float:
    """Calculates Shannon Entropy (0.0 to 8.0 bits per byte)."""
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)

    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 4)


def analyze_file(filepath: str):
    """Reads a file and evaluates whether it is plaintext, compressed, or encrypted."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        print(f"[!] Error: File '{filepath}' not found.")
        return

    size = len(data)
    entropy = calculate_entropy(data)

    # Classification threshold based on information randomness
    if entropy < 3.5:
        assessment = "Low Entropy -> Likely Plaintext, Source Code, or Sparse Data"
    elif entropy < 7.0:
        assessment = "Medium Entropy -> Executable (ELF/PE), Structured Data, or Media"
    elif entropy < 7.95:
        assessment = "High Entropy -> Compressed (ZIP/GZIP) or Packed Data"
    else:
        assessment = (
            "Maximum Entropy (>= 7.95) -> Highly likely Encrypted Data or High-Entropy Pack"
        )

    print(f"\n--- File Analysis Results ---")
    print(f"File Path : {filepath}")
    print(f"File Size : {size:,} bytes")
    print(f"Entropy   : {entropy} / 8.0 bits per byte")
    print(f"Status    : {assessment}")


# --- 3. CLI INTERFACE ---
def main():
    parser = argparse.ArgumentParser(
        description="Encryption, Hash, and File Entropy Identifier"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "-t", "--text", help="Analyze a string (hash or encoded string)"
    )
    group.add_argument(
        "-f", "--file", help="Analyze a file's entropy and encryption state"
    )

    args = parser.parse_args()

    if args.text:
        results = identify_text(args.text)
        print(f"\n--- Text Identification Results ---")
        print(f"Input: {args.text}")
        print("Possible Formats:")
        for r in results:
            print(f" - {r}")

    elif args.file:
        analyze_file(args.file)


if __name__ == "__main__":
    main()