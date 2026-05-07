import os
import hashlib
import magic
from PIL import Image
from PIL.ExifTags import TAGS

# A sample "blacklist" of known malicious SHA-256 hashes for the mini-project
MALICIOUS_HASHES = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", # Example hash
    "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
]

def get_file_hash(filepath):
    """Calculates the SHA-256 hash of a given file."""
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            # Read in chunks to handle large files efficiently
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        return f"Error calculating hash: {e}"

def check_magic_bytes(filepath):
    """Identifies the true file type regardless of its extension."""
    try:
        file_desc = magic.from_file(filepath)
        mime_type = magic.from_file(filepath, mime=True)
        return file_desc, mime_type
    except Exception as e:
        return None, f"Error reading magic bytes: {e}"

def extract_exif_metadata(filepath):
    """Extracts hidden EXIF data from image files."""
    metadata = {}
    try:
        image = Image.open(filepath)
        exif_data = image._getexif()
        if exif_data:
            for tag_id, value in exif_data.items():
                tag = TAGS.get(tag_id, tag_id)
                metadata[tag] = value
            return metadata
        else:
            return "No EXIF data found."
    except IOError:
        return "Not a valid image format or unable to open."
    except Exception as e:
        return f"Error extracting metadata: {e}"

def analyze_file(filepath):
    """Main function to run all forensic checks on a file."""
    print(f"\n[{'='*40}]")
    print(f"[*] Analyzing: {os.path.basename(filepath)}")
    print(f"[{'='*40}]")

    if not os.path.exists(filepath):
        print("[-] Error: File does not exist.")
        return

    # 1. Hashing and Threat Checking
    print("\n[+] Cryptographic Hashing:")
    file_hash = get_file_hash(filepath)
    print(f"    SHA-256: {file_hash}")
    
    if file_hash in MALICIOUS_HASHES:
        print("    [!] ALERT: Hash matches known malicious indicator!")
    else:
        print("    [✓] Hash not found in threat database.")

    # 2. Magic Byte Analysis
    print("\n[+] File Signature Analysis:")
    file_desc, mime_type = check_magic_bytes(filepath)
    print(f"    True Type: {file_desc}")
    print(f"    MIME Type: {mime_type}")
    
    # Simple logic to detect spoofing
    ext = os.path.splitext(filepath)[1].lower()
    if ext == '.pdf' and 'pdf' not in mime_type.lower():
        print("    [!] WARNING: File extension does not match true file signature (Possible Spoofing).")

    # 3. Metadata Extraction (if applicable)
    if 'image' in str(mime_type).lower():
        print("\n[+] EXIF Metadata Extraction:")
        exif_info = extract_exif_metadata(filepath)
        if isinstance(exif_info, dict):
            for key, val in list(exif_info.items())[:5]: # Showing top 5 for brevity
                print(f"    {key}: {val}")
            print("    ... (truncated)")
        else:
            print(f"    {exif_info}")

if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Usage: python pytriage.py <path_to_file>")
    else:
        target_file = sys.argv[1]
        analyze_file(target_file)