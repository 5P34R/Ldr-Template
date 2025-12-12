#!/usr/bin/env python3
"""
Extract and display all strings from a PE file.
No hardcoding - simply dumps all printable strings found in the binary.
"""

import sys
import os

def extract_strings(filepath, min_len=4):
    """Extract all printable ASCII strings from binary."""
    if not os.path.exists(filepath):
        print(f"[-] File not found: {filepath}")
        return []
    
    with open(filepath, "rb") as f:
        data = f.read()
    
    strings = []
    current = b""
    
    for byte in data:
        if 32 <= byte < 127:  # Printable ASCII
            current += bytes([byte])
        else:
            if len(current) >= min_len:
                strings.append(current.decode('ascii', errors='ignore'))
            current = b""
    
    if len(current) >= min_len:
        strings.append(current.decode('ascii', errors='ignore'))
    
    return strings

def main():
    binary = "bin/loader.exe"
    min_len = 4
    
    if len(sys.argv) > 1:
        binary = sys.argv[1]
    if len(sys.argv) > 2:
        min_len = int(sys.argv[2])
    
    print(f"[*] Extracting strings from: {binary}")
    print(f"[*] Minimum length: {min_len}")
    print("-" * 60)
    
    strings = extract_strings(binary, min_len)
    
    for i, s in enumerate(strings, 1):
        print(f"{i:4d}: {s}")
    
    print("-" * 60)
    print(f"[*] Total: {len(strings)} strings found")
    
    # Get file size
    size = os.path.getsize(binary)
    print(f"[*] File size: {size} bytes")

if __name__ == "__main__":
    main()