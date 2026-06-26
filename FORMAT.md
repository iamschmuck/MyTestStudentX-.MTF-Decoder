# MyTestX `.mtf` format — reverse-engineered spec (MyTestX 10.2)

Verified byte-exact against the live `MyTestStudent.exe` via IDA debugger (2026-06-26).

## 1. Decryption (XCrypt feedback stream cipher)
The whole file is one stream-cipher pass. Universal key for **unprotected** tests:
```
C1 = 0x6CA9   C2 = 0xCE1C   SEED = 0x0101
state = SEED
for each byte b:
    k     = state & 0xFF
    out   = b ^ k
    fb    = (out + k) & 0xFF
    state = (fb*C1 + C2) & 0xFFFF
```
Binary refs: cipher loop `FUN_0066523c`; key builder `FUN_00665498(a,b)` →
`C1=|a|/|b|, C2=(|a|^|b|)&0xFFFF, SEED=(|a|&|b|)&0xFFFF`. Password-protected tests derive `a,b`
from the open-password; unprotected → the constants above (debugger key bytes `a9 6c 1c ce 01 01`).

## 2. After decrypt — header + compressed body
```
"MyTestX"               (7 chars, UTF-16LE, NO length prefix = 14 bytes)
u32  verLen             (char count)
version                 (verLen UTF-16 chars, e.g. "10.2.0.0 ToNewVersion.exe")
zlib stream             (starts 78 da; deflate)   <-- inflate this
```

## 3. Inflated body — UTF-16LE serialization
Stream of records. Strings are Delphi-style: `u32 charCount` then `2*charCount` bytes UTF-16LE.
Small fixed binary fields (u32 little-endian counts / enums / flags) sit between strings.

Observed top-level layout (DemoTest03):
- `str` test **name**            ("Демонстрационный тест №3- использование тем (групп)")
- `str` **author**               ("БАС")
- `str` **description** RTF       (`{\rtf1\ansi\ansicpg1251 ...}`)
- `str` **intro/instructions** RTF
- settings block: grade scale = 5 levels with thresholds (`...32`=50, `4b`=75, `64`=100), flags
- `str` test **GUID**            ("{FD339333-08A0-4659-9D56-D3FA46D4A986}")
- **themes/groups**: each = `str` name + small int fields (id/count). Demo: "Общий список…",
  "Сложение","Вычитание","Умножение","Деление"
- **questions**: per question a binary record + RTF strings:
  - question metadata ints (type enum, points/weight, theme id, #answers, flags)
  - `str` question text **RTF**
  - per answer: `str` answer **RTF** + correct-flag/int fields
  - (answer text RTF uses `\ansicpg1252` template blocks)

Question **types** (from program format strings): 1=single choice, 2=multiple choice,
true/false, matching, ordering ("порядок следования"), manual number, manual text, fill-gaps.
Exact enum values + the per-question field offsets are the remaining mapping work
(straightforward from the inflated bytes; see scratchpad structural dumps).

## 4. Rendering
Question/answer text is **RTF** (codepage 1251). Android: convert RTF→plain/styled text
(strip control words, decode `\'xx` as cp1251), or render minimal RTF.

## Reference implementation
`mtf_decode.py` here: `decode_mtf(path)` → (version, inflated_body); `read_strings(body)`.
