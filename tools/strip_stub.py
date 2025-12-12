#!/usr/bin/env python3
"""Strip DOS stub from PE file to remove 'This program cannot be run in DOS mode' string"""
import sys

def strip_dos_stub(filepath):
    with open(filepath, 'rb') as f:
        data = bytearray(f.read())
    
    if data[:2] != b'MZ':
        print(f"[-] Not a valid PE file: {filepath}")
        return False
    
    pe_offset = int.from_bytes(data[0x3C:0x40], 'little')
    
    if data[pe_offset:pe_offset+4] != b'PE\x00\x00':
        print(f"[-] PE signature not found at offset {pe_offset}")
        return False
    
    # Zero out the DOS stub (between DOS header and PE header)
    # Keep the DOS header (first 64 bytes) but zero the stub message
    stub_start = 0x40  # After DOS header
    stub_end = pe_offset
    
    for i in range(stub_start, stub_end):
        data[i] = 0x00
    
    # Write minimal DOS stub that just exits
    # This replaces "This program cannot be run in DOS mode"
    minimal_stub = bytes([
        0x0E,        # push cs
        0x1F,        # pop ds
        0xBA, 0x0E, 0x00,  # mov dx, 0x0E (offset to message, but we have none)
        0xB4, 0x09,  # mov ah, 9
        0xCD, 0x21,  # int 21h
        0xB8, 0x01, 0x4C,  # mov ax, 4C01h
        0xCD, 0x21,  # int 21h
    ])
    
    # Don't write the stub, just leave it zeroed
    
    with open(filepath, 'wb') as f:
        f.write(data)
    
    print(f"[+] Stripped DOS stub from {filepath}")
    return True

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <pe_file>")
        sys.exit(1)
    
    for filepath in sys.argv[1:]:
        strip_dos_stub(filepath)