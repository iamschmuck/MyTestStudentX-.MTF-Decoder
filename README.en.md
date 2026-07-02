<h1 align="center">mytestx-decoder</h1>

<p align="center">
  Reverse-engineered decoder for <b>MyTestX</b> (МойТестХ&nbsp;10.x) <code>.mtf</code> test files —<br>
  the encrypted format used by the Russian computer-testing program <i>MyTest / MyTestStudent</i>.<br>
  Decrypts, decompresses and extracts the whole test as <b>JSON</b>:
  questions, answer options and which ones are correct.
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.7%2B-3776AB?logo=python&logoColor=white">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-0-2ea44f">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="Reverse-engineered" src="https://img.shields.io/badge/reverse--engineered-MyTestX%2010.x-8A2BE2">
</p>

<p align="center">
  <a href="README.md">🇷🇺 Русский</a> &nbsp;·&nbsp; <b>🇬🇧 English</b>
</p>

---

> Pure-Python, **zero dependencies** (standard library only).
> No Windows and no MyTest install required — reads `.mtf` anywhere.

## 📦 Quick start

```bash
# full parse -> JSON with questions, answers and correct flags
python mtf_parse.py test.mtf out.json

# low level: print the format version + raw strings
python mtf_decode.py test.mtf
```

Example output — [`sample_output.json`](sample_output.json):

```jsonc
{
  "name": "Demo test",
  "author": "BAS",
  "count": 42,
  "questions": [
    {
      "text": "Capital of France?",
      "multiple": false,
      "answers": [
        { "text": "Paris",     "correct": true  },
        { "text": "Lyon",      "correct": false },
        { "text": "Marseille", "correct": false }
      ]
    }
  ]
}
```

## 🤔 Why

`.mtf` files are encrypted and compressed, so a test that only opens in the Windows program
can't be read or studied anywhere else. This decoder reads them with **no Windows and no
MyTest** install — handy for converting **your own** tests to other apps/platforms
(e.g. a phone).

## 🧬 The format (fully reverse-engineered)

```
.mtf file
  └─ XCrypt feedback stream cipher  (decrypt)         ── universal key, see below
       └─ "MyTestX" + version + zlib stream (78 da)
            └─ zlib inflate
                 └─ UTF-16LE serialization
                      • length-prefixed strings (u32 charCount + UTF-16 chars)
                      • question / answer text is RTF (\ansicpg1251)
                      • a binary "gap" before each blob encodes its role:
                          large gap  → QUESTION
                          medium gap → CORRECT answer
                          ~0 gap     → wrong answer
```

Full byte-level spec — in [FORMAT.md](FORMAT.md).

## 🔑 Cipher

16-bit feedback stream cipher (`FUN_0066523c` in `MyTestStudent.exe`).
For unprotected tests the key is constant:

```python
C1, C2, SEED = 0x6CA9, 0xCE1C, 0x0101
state = SEED
for b in data:                 # b = ciphertext byte
    k   = state & 0xFF
    out = b ^ k                # plaintext byte
    fb  = (out + k) & 0xFF
    state = (fb*C1 + C2) & 0xFFFF
```

The key is derived in `FUN_00665498(a, b)` as
`C1=|a|/|b|, C2=(|a|^|b|)&0xFFFF, SEED=(|a|&|b|)&0xFFFF`.
Password-protected tests derive `a,b` from the open-password.

## 🧩 How it was cracked

A short write-up of the reverse-engineering, because it was a fun case:

1. **Triage.** All `.mtf` share a fixed 14-byte prefix and ~8.0 bit/byte entropy → encrypted.
   `MyTestStudent.exe` is Borland Delphi; strings show a custom `XCrypt` unit + zlib, no AES/DCP.
2. **Dead ends.** Tried RC4 / XOR / Borland-LCG brute force — all failed (and an LCG that
   *looked* right for ~13 KB was a coincidence). Static tracing died on Delphi's gettext +
   VMT indirection.
3. **Decompile.** Ghidra (Delphi mode) dumped 8071 functions; the only feedback-style cipher
   was `FUN_0066523c`. Brute-forcing its effective 3-byte key still failed — because the
   plaintext is **UTF-16** (every other byte `0x00`) and the brute-force "printable" filter
   excluded `0x00`. 🤦
4. **Ground truth via debugger.** Drove **IDA 7.7** headless, breakpoint on `FUN_0066523c`
   entry + return address, dumped input/key/output for a real test. Output started
   `4D 00 79 00 54 00 65 00 73 00 74 00 58 00` = **"MyTestX"** + a `78 da` **zlib** stream.
   Done — the Python decrypt then matched the live program **byte-for-byte**.
5. **Format.** Inflate → UTF-16 + RTF. The correct answer turned out to be encoded by the
   **size of the binary gap** before each RTF blob (question / correct / wrong), verified on a
   real pharmacology test (the marked answers are all medically correct).

> **Tools used:** Ghidra 12 + JDK 21, IDA Pro 7.7 (Hex-Rays + headless debugger),
> Python (pefile / capstone / numpy).

## 📁 Files

| file | what |
|---|---|
| [`mtf_decode.py`](mtf_decode.py) | decrypt + inflate, low-level string walk |
| [`mtf_parse.py`](mtf_parse.py)   | full parser → questions / answers / correct → JSON |
| [`FORMAT.md`](FORMAT.md)         | byte-level format specification |

## ⚠️ Status / limits

- Works on unprotected MyTestX 10.x `.mtf` (single & multiple choice). Verified on real tests.
- Password-protected tests need the password-derived key (`a,b`) — not implemented.
- "Manual input" (type a number/word) questions have no wrong options and are currently skipped.

## 📜 License & disclaimer

Code is [MIT](LICENSE)-licensed. Built for interoperability and reading **your own** tests.
MyTest is © its author (mytest.klyaksa.net). This repository contains **no** MyTest binaries
and no copyrighted test content.
