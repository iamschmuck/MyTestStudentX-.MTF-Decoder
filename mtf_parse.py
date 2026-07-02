#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MyTestX .mtf -> structured test (questions, answers, correct flags, question types).

After decrypt+inflate (see mtf_decode.py) the body is a UTF-16LE serialization.
Every question/answer text is an RTF blob preceded by a u32 char-length.

Each RTF text blob is preceded by a small binary header. The u32 sitting right
before the char-length prefix (at off-8) is the role discriminator:
    pre == 5   -> this blob is a QUESTION; the byte at off-9 is the question TYPE
    pre == 10  -> this blob is a "marked" answer (a metadata block precedes it)
    (contiguous, gap≈0) -> a plain following answer

Question TYPE byte:
    1 = single choice      2 = multiple choice
    3 = ordering (порядок) 4 = matching (соответствие)
    8 = mark-on-image (метка на картинке)   [needs the embedded image — see FORMAT.md]

Interpretation per type:
    1/2  -> correct answers = the "marked" ones; the rest are wrong.
    3    -> the items, in FILE ORDER, ARE the correct order (program shuffles on show).
    4    -> answers split into sub-groups at each "marked" item (left, right);
            correct pairing is positional: left[i] <-> right[i].
Verified on real tests (pharmacology + MDK02_01_MPS + MDK01_02_PTsU).
"""
import struct, re, zlib
from mtf_decode import xcrypt_decrypt

RTF_MARK = b'\x7b\x00\x5c\x00\x72\x00\x74\x00\x66\x00\x31\x00'  # "{\rtf1" UTF-16LE
FLAG_MARK = b'\x0a\x00\x00\x00'  # marker before the per-answer correct-flag array
GAP_MIN = 30        # gap below this => contiguous (plain following answer)

TYPE_NAME = {1: 'single', 2: 'multiple', 3: 'ordering', 4: 'matching', 8: 'image_mark'}

def rtf_to_text(rtf):
    rtf = re.sub(r"\{\\fonttbl.*?\}\}", "", rtf, flags=re.S)
    rtf = re.sub(r"\{\\colortbl[^}]*\}", "", rtf, flags=re.S)
    rtf = re.sub(r"\{\\\*.*?\}", "", rtf, flags=re.S)
    rtf = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1),16)]).decode('cp1251','replace'), rtf)
    rtf = re.sub(r"\\([a-zA-Z]+)-?\d*\s?",
                 lambda m: {'par': '\n', 'line': '\n', 'tab': '\t',
                            'ldblquote': '“', 'rdblquote': '”',
                            'lquote': '‘', 'rquote': '’',
                            'emdash': '—', 'endash': '–',
                            'bullet': '•'}.get(m.group(1), ''), rtf)
    rtf = rtf.replace('\\-', '').replace('\\~', ' ').replace('\\_', '-')  # control symbols
    rtf = rtf.replace('\\{', '{').replace('\\}', '}')
    rtf = re.sub(r"[{}]", "", rtf).replace('\r', '')
    return re.sub(r'\n[ \t]*\n+', '\n', re.sub(r'[ \t]+', ' ', rtf)).strip()

def decode_body(path):
    dec = xcrypt_decrypt(open(path, 'rb').read())
    z = dec.find(b'\x78\xda')
    return zlib.decompressobj().decompress(dec[z:])

def _u32(b, o):
    return struct.unpack_from('<I', b, o)[0] if 0 <= o and o + 4 <= len(b) else -1

def _plain_strings(body, limit=6):
    out = []; i = 0
    while i + 4 <= len(body) and len(out) < limit:
        ln = _u32(body, i)
        if 0 < ln < 500 and i + 4 + 2*ln <= len(body):
            try:
                s = body[i+4:i+4+2*ln].decode('utf-16-le')
                if 'rtf1' not in s and sum(1 for c in s if 0x20 <= ord(c) < 0x500)/len(s) > 0.9:
                    out.append(s); i += 4 + 2*ln; continue
            except Exception:
                pass
        i += 1
    return out

PICT_MARK = '\\pict'.encode('utf-16-le')

def _blobs(body):
    """All RTF text blobs. Image questions embed the picture inline as {\\pict ...},
    so such a blob is huge; we cap text extraction at the \\pict marker (keep the
    question text, drop the image hex) and still treat it as a normal question."""
    out = []; i = 0; n = len(body)
    while True:
        j = body.find(RTF_MARK, i)
        if j < 0: break
        i = j + 2
        if j < 9: continue
        ln = _u32(body, j-4)
        if not (0 < ln < 4_000_000 and j + 2*ln <= n): continue
        end = j + 2*ln
        pk = body.find(PICT_MARK, j, end)          # inline picture -> question + image in one blob
        is_img = pk >= 0
        text = rtf_to_text(body[j:(pk if is_img else end)].decode('utf-16-le', 'replace'))
        out.append({'off': j, 'end': end, 'len': ln, 'img': is_img,
                    'text': text, 'pre': _u32(body, j-8), 'type': body[j-9]})
    return out

def _read_polygon(body, lastend, nextoff):
    """Type-8 (mark-on-image) target region. Like the flag/permutation arrays, it lives in
    the question's TRAILING area (just before the NEXT question), as
    [u32 count][count×(u32 X, u32 Y)] in image pixels, origin at top-left.
    Returns the bounding box [x0, y0, x1, y1], or None if no region is set."""
    for c in range(1, 17):
        cp = nextoff - 18 - 8 * c
        if cp < lastend or cp < 0:
            break
        if _u32(body, cp) != c:
            continue
        xs = []; ys = []; ok = True
        for k in range(c):
            xx = _u32(body, cp + 4 + 8 * k); yy = _u32(body, cp + 8 + 8 * k)
            if not (0 <= xx <= 5000 and 0 <= yy <= 5000):
                ok = False; break
            xs.append(xx); ys.append(yy)
        if ok and xs and max(xs) > min(xs):
            return [min(xs), min(ys), max(xs), max(ys)]
    return None

def _read_perm(body, frm, to, n, right_count):
    """Matching pairing: after a FLAG_MARK come n u32 = 1-based right index per left.
    Returns a permutation list[int] (1-based), or None."""
    pos = frm
    while True:
        m = body.find(FLAG_MARK, pos, to)
        if m < 0:
            return None
        perm = []; ok = True
        for k in range(n):
            v = _u32(body, m + 4 + 4*k)
            if 1 <= v <= right_count: perm.append(v)
            else: ok = False; break
        if ok and len(set(perm)) == n:
            return perm
        pos = m + 4

def _read_flags(body, frm, to, n):
    """Correctness array: after a FLAG_MARK (0a 00 00 00) come n u32 (1=correct/0=wrong).
    Returns a list[bool] of length n, or None if not found / not a clean 0/1 array."""
    pos = frm
    while True:
        m = body.find(FLAG_MARK, pos, to)
        if m < 0:
            return None
        flags = []; ok = True; s = 0
        for k in range(n):
            v = _u32(body, m + 4 + 4*k)
            if v == 1: flags.append(True); s += 1
            elif v == 0: flags.append(False)
            else: ok = False; break
        if ok and s >= 1:
            return flags
        pos = m + 4

def parse(path):
    body = decode_body(path)
    blobs = _blobs(body)

    questions = []; cur = None; prev_end = 0
    for b in blobs:
        gap = (b['off'] - 4) - prev_end
        prev_end = b['end']
        if not b['text']:                           # pure-image / empty blob -> skip
            continue
        if gap >= GAP_MIN and b['pre'] == 5:        # a QUESTION (may carry an inline image)
            if questions: questions[-1]['nextoff'] = b['off']
            cur = {'type': b['type'], 'text': b['text'], 'items': [], 'has_image': b['img'],
                   'mark': None, 'lastend': b['end'], 'nextoff': len(body)}
            questions.append(cur)
        elif cur is not None:                        # an answer/item of current question
            # 'marked' (gap-based) splits matching sub-groups; off/end locate the flag arrays
            cur['items'].append({'text': b['text'], 'marked': (gap >= GAP_MIN and b['pre'] == 10),
                                 'off': b['off'], 'end': b['end']})
            cur['lastend'] = b['end']

    # post-process each question by type
    for q in questions:
        items = q['items']
        t = q['type']
        if t == 3:                                  # ordering: file order = correct order
            q['order'] = [it['text'] for it in items]
        elif t == 4:                                # matching: left/right columns + permutation
            marked_idx = [i for i, it in enumerate(items) if it['marked']]
            split = marked_idx[1] if len(marked_idx) >= 2 else -1
            if split > 0:
                left = items[:split]; right = items[split:]
                # correct pairing = 1-based permutation in the gap before the right column
                perm = _read_perm(body, left[-1]['end'], right[0]['off'] - 4, len(left), len(right))
                pairs = []
                for i in range(len(left)):
                    ri = (perm[i] if perm else i + 1) - 1
                    if 0 <= ri < len(right):
                        pairs.append([left[i]['text'], right[ri]['text']])
                q['pairs'] = pairs
            else:
                q['pairs'] = []
        elif t == 8:                                # mark-on-image: polygon in the trailing area
            q['mark'] = _read_polygon(body, q['lastend'], q['nextoff'])
        else:                                       # 1/2 choice: REAL correctness = flag array
            n = len(items)
            flags = _read_flags(body, q['lastend'], min(q['nextoff'], q['lastend'] + 512), n)
            if flags is None:                       # fallback (older format): first marked
                flags = [it['marked'] for it in items]
            q['answers'] = [{'text': items[i]['text'], 'correct': bool(flags[i])} for i in range(n)]

    meta = _plain_strings(body)
    return {'name': meta[0] if meta else '', 'author': meta[1] if len(meta) > 1 else '',
            'questions': questions}

def _ok(q):
    """Keep only questions that have usable content."""
    t = q['type']
    if t == 3:   return len(q.get('order', [])) >= 2
    if t == 4:   return len(q.get('pairs', [])) >= 2 and all(p[1] for p in q['pairs'])
    if t == 8:   return True             # mark-on-image (region in q['mark'], may be None)
    a = q.get('answers', [])
    return any(x['correct'] for x in a) and len(a) >= 2

def to_dict(t):
    qs = []
    for q in t['questions']:
        if not _ok(q): continue
        kind = TYPE_NAME.get(q['type'], 'single')
        d = {'type': q['type'], 'kind': kind, 'text': q['text']}
        if q['type'] == 3:
            d['order'] = q['order']
        elif q['type'] == 4:
            d['pairs'] = q['pairs']
        elif q['type'] == 8:
            d['mark'] = q.get('mark')            # [x0,y0,x1,y1] в пикселях (Y снизу) или null
        else:
            d['multiple'] = (q['type'] == 2) or sum(a['correct'] for a in q['answers']) > 1
            d['answers'] = q['answers']
        qs.append(d)
    return {'name': t['name'], 'author': t['author'], 'count': len(qs), 'questions': qs}

if __name__ == '__main__':
    import sys, json
    t = parse(sys.argv[1])
    d = to_dict(t)
    print("Тест:", d['name'], "| вопросов:", d['count'])
    from collections import Counter
    print("типы:", dict(Counter(q['kind'] for q in d['questions'])))
    for k, q in enumerate(d['questions'][:8], 1):
        print(f"\n[{k}] ({q['kind']}) {q['text'][:90]}")
        if q['kind'] == 'ordering':
            for i, s in enumerate(q['order'], 1): print(f"   {i}. {s[:80]}")
        elif q['kind'] == 'matching':
            for l, r in q['pairs']: print(f"   {l[:35]:35s} <-> {r[:40]}")
        else:
            for a in q['answers']:
                print(("   [+] " if a['correct'] else "   [-] ") + a['text'][:80])
    if len(sys.argv) > 2:
        json.dump(d, open(sys.argv[2], 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
        print("\nJSON ->", sys.argv[2], "(", d['count'], "questions )")
