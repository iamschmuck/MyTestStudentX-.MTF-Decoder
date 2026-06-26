#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MyTestX .mtf reference decoder  (MyTestX 10.2, "MyTestStudent.exe")
Reverse-engineered 2026-06-26. Verified byte-exact against the live program (IDA debugger).

Pipeline:
  .mtf bytes
    --(1) XCrypt feedback stream cipher decrypt-->
       header: "MyTestX"(UTF-16) + u32 verlen + version(UTF-16) + zlib stream (78 da ...)
    --(2) zlib inflate the body-->
       UTF-16LE serialization: length-prefixed strings (u32 char-count + 2*count bytes),
       interleaved with small binary fields (counts / question types / correct-answer flags).
       Question & answer texts are RTF (\\ansicpg1251).

Cipher (FUN_0066523c). Universal key for unprotected files:
  C1 = 0x6CA9   (multiplier, low 16 bits of key dword)
  C2 = 0xCE1C   (addend,    high 16 bits of key dword)
  SEED = 0x0101 (initial 16-bit state)
Per byte:  k = state & 0xFF;  out = in ^ k;  fb = (out + k) & 0xFF;  state = (fb*C1 + C2) & 0xFFFF
(The key is built by FUN_00665498(a,b): C1=|a|/|b|, C2=(|a|^|b|)&0xFFFF, seed=(|a|&|b|)&0xFFFF.
 For password-protected tests a,b derive from the password; unprotected -> the constants above.)
"""
import sys, zlib, struct

C1, C2, SEED = 0x6CA9, 0xCE1C, 0x0101

def xcrypt_decrypt(data: bytes, c1=C1, c2=C2, seed=SEED) -> bytes:
    out = bytearray(len(data)); state = seed
    for i, b in enumerate(data):
        k = state & 0xFF
        x = (b ^ k) & 0xFF
        out[i] = x
        fb = (x + k) & 0xFF
        state = (fb * c1 + c2) & 0xFFFF
    return bytes(out)

def decode_mtf(path: str):
    raw = open(path, 'rb').read()
    dec = xcrypt_decrypt(raw)
    # magic check
    magic = dec[:14].decode('utf-16-le', 'replace')
    if not magic.startswith('MyTestX'):
        raise ValueError('Bad magic after decrypt: %r (wrong key / protected test?)' % magic)
    # version string: u32 char-count at offset 14
    vlen = struct.unpack_from('<I', dec, 14)[0]
    version = dec[18:18 + 2*vlen].decode('utf-16-le', 'replace')
    # body = zlib stream right after the header
    z = dec.find(b'\x78\xda')
    if z < 0:
        for h in (b'\x78\x9c', b'\x78\x01', b'\x78\x5e'):
            z = dec.find(h)
            if z >= 0: break
    body = zlib.decompressobj().decompress(dec[z:])
    return version, body

def read_strings(body: bytes):
    """Walk length-prefixed UTF-16LE strings; yield (offset, char_len, text)."""
    i, n = 0, len(body)
    while i + 4 <= n:
        ln = struct.unpack_from('<I', body, i)[0]
        if 0 < ln < 100000 and i + 4 + 2*ln <= n:
            chunk = body[i+4:i+4+2*ln]
            try:
                s = chunk.decode('utf-16-le')
                ok = sum(1 for c in s if c in '\r\n\t' or 0x20 <= ord(c) < 0x500 or 0x2000 <= ord(c) < 0x2100)
                if ok / max(1, len(s)) > 0.9:
                    yield (i, ln, s); i += 4 + 2*ln; continue
            except Exception:
                pass
        i += 1

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("usage: mtf_decode.py <file.mtf>"); sys.exit(1)
    version, body = decode_mtf(sys.argv[1])
    print("MyTestX version:", version)
    print("inflated body:", len(body), "bytes")
    print("--- length-prefixed strings (name / author / RTF questions & answers) ---")
    for off, ln, s in read_strings(body):
        disp = s.replace('\r', '\\r').replace('\n', '\\n')
        print(f"@{off:6d} [{ln:5d}] {disp[:120]}")
