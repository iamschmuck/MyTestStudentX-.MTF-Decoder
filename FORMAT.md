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

### Role discriminator & question type (verified on MDK02_01_MPS / MDK01_02_PTsU)
Each RTF text blob is preceded by a small binary header. The **u32 right before the
char-length prefix** (at `off-8`) is the role:

| u32 @ off-8 | gap before blob | meaning |
|---|---|---|
| `5`  | large | **QUESTION** — the byte at `off-9` is the question TYPE |
| `10` | medium | a **marked** answer/item (a metadata block precedes it) |
| —    | ~0 (contiguous) | a plain following answer/item |

**Question TYPE byte** (`off-9`): `1`=single choice, `2`=multiple choice,
`3`=ordering (порядок), `4`=matching (соответствие), `8`=mark-on-image (метка на картинке).

**Correct answers (1 / 2) — the authoritative flag array.** Do NOT infer correctness from
the `marked`/gap (the first answer always has a metadata gap, so "first = correct" only
works for tests that happen to store the correct option first). The real flags live **after
the last answer RTF**: a marker `0a 00 00 00` followed by **one u32 per answer** in answer
order — `1` = correct, `0` = wrong. Multiple-choice → several `1`s.
Example (3 answers, 2nd correct): `0a 00 00 00 | 00 00 00 00 | 01 00 00 00 | 00 00 00 00`.

Per-type interpretation of the answer list:
- **1 / 2** — correctness = the flag array above (NOT the gap).
- **3 (ordering)** — the items, **in file order, ARE the correct order** (the program
  shuffles them on screen). Verified: structural→functional→schematic; full product life-cycle.
- **4 (matching)** — the answer list is two sub-groups, each starting with a *marked* item:
  group 0 = left column, group 1 = right column. The correct pairing is an explicit
  **1-based permutation** array stored in the gap *between* the columns (right after the
  last left item), again preceded by a `0a 00 00 00` marker: one u32 per left item giving
  the 1-based index of its matching right item. `pair[i] = (left[i], right[perm[i]-1])`.
  Pairing is NOT positional — that only works when `perm` is the identity. Verified on
  Flynn's taxonomy, ГОСТ element designations, and IC-scale matching (МИС→100 … СБИС→10k+).
- **8 (mark-on-image)** — the correct answer is a target **region**. Like the flag and
  permutation arrays, it is stored in the question's **trailing area** (just before the NEXT
  question) as a polygon: `[u32 count][count × (u32 X, u32 Y)]`, in image pixels with the
  origin at the **top-left** (no Y flip). The bounding box of the points is the accept-area
  (`count=4` = a rectangle). Verified byte-for-byte against the official export on an
  Arduino UNO photo (digital pin 5, reset button, +5V pin).

Embedded images: RTF `\pict` blobs and/or raw PNG/JPEG/BMP/GIF near end of body, referenced
by a `{GUID}.ext` filename string.

## 4. Rendering
Question/answer text is **RTF** (codepage 1251). Android: convert RTF→plain/styled text
(strip control words, decode `\'xx` as cp1251), or render minimal RTF.

## Reference implementation
`mtf_decode.py` here: `decode_mtf(path)` → (version, inflated_body); `read_strings(body)`.
