#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MyTestX .mtf -> structured test (questions, answers, correct flags).

After decrypt+inflate (see mtf_decode.py) the body is a UTF-16LE serialization.
Every question/answer text is an RTF blob preceded by a u32 char-length.
Records are separated by a small binary "metadata" gap whose SIZE encodes the role:
    gap large  (question settings block)  -> QUESTION
    gap medium (answer settings + correct)-> CORRECT answer
    gap ~0     (contiguous)               -> WRONG answer
Verified on a real pharmacology test (ацикловир/винпоцетин/гентамицин/стрептомицин all medically correct).
Multiple correct answers per question (multi-choice) are supported.
"""
import struct, re, zlib
from mtf_decode import xcrypt_decrypt

RTF_MARK = b'\x7b\x00\x5c\x00\x72\x00\x74\x00\x66\x00\x31\x00'  # "{\rtf1" UTF-16LE
GAP_WRONG = 30   # gap below this => contiguous => wrong answer; above => question/correct

def rtf_to_text(rtf):
    rtf = re.sub(r"\{\\fonttbl.*?\}\}", "", rtf, flags=re.S)
    rtf = re.sub(r"\{\\\*.*?\}", "", rtf, flags=re.S)
    rtf = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1),16)]).decode('cp1251','replace'), rtf)
    # one pass over control words: \par/\line -> newline, \tab -> tab, rest dropped
    rtf = re.sub(r"\\([a-zA-Z]+)-?\d*\s?",
                 lambda m: {'par': '\n', 'line': '\n', 'tab': '\t'}.get(m.group(1), ''), rtf)
    rtf = rtf.replace('\\{', '{').replace('\\}', '}')
    rtf = re.sub(r"[{}]", "", rtf).replace('\r', '')
    return re.sub(r'\n[ \t]*\n+', '\n', re.sub(r'[ \t]+', ' ', rtf)).strip()

def decode_body(path):
    dec = xcrypt_decrypt(open(path, 'rb').read())
    z = dec.find(b'\x78\xda')
    return zlib.decompressobj().decompress(dec[z:])

def _u32(b, o):
    return struct.unpack_from('<I', b, o)[0]

def find_grade_scale(body):
    """Шкала оценок: count(2..10) + count*[u32 grade][u32 percent 0..100][u32]."""
    for i in range(40, min(len(body) - 4, 600)):
        c = _u32(body, i)
        if 2 <= c <= 10 and i + 4 + c * 12 <= len(body):
            recs = []
            ok = True
            for r in range(c):
                g = _u32(body, i + 4 + r * 12); t = _u32(body, i + 8 + r * 12)
                if not (0 <= g <= 10 and 0 <= t <= 100): ok = False; break
                recs.append((g, t))
            if ok and recs[0][1] > 0 and all(recs[k][1] <= recs[k + 1][1] for k in range(len(recs) - 1)):
                return recs
    return []

def _first_plain_end(body, limit):
    end = 0; i = 0
    while i + 4 <= limit:
        ln = _u32(body, i)
        if 0 < ln < 500 and i + 4 + 2 * ln <= len(body):
            try:
                s = body[i + 4:i + 4 + 2 * ln].decode('utf-16-le')
                if 'rtf1' not in s and sum(1 for c in s if 0x20 <= ord(c) < 0x500) / len(s) > 0.85:
                    end = i + 4 + 2 * ln; i = end; continue
            except Exception:
                pass
        i += 1
    return end

def _plain_strings(body, limit=6):
    out = []; i = 0
    while i + 4 <= len(body) and len(out) < limit:
        ln = struct.unpack_from('<I', body, i)[0]
        if 0 < ln < 500 and i + 4 + 2*ln <= len(body):
            try:
                s = body[i+4:i+4+2*ln].decode('utf-16-le')
                if 'rtf1' not in s and sum(1 for c in s if 0x20 <= ord(c) < 0x500)/len(s) > 0.9:
                    out.append(s); i += 4 + 2*ln; continue
            except Exception:
                pass
        i += 1
    return out

def parse(path):
    body = decode_body(path)

    # all RTF blobs in order
    rtfs = []
    i = 0
    while True:
        j = body.find(RTF_MARK, i)
        if j < 0: break
        i = j + 2
        if j < 4: continue
        ln = struct.unpack_from('<I', body, j-4)[0]
        if not (0 < ln < 200000 and j + 2*ln <= len(body)):
            continue
        try:
            text = rtf_to_text(body[j:j+2*ln].decode('utf-16-le'))
        except Exception:
            continue
        rtfs.append({'off': j, 'len': ln, 'end': j + 2*ln, 'text': text})

    # gap-based grouping
    questions = []
    cur = None
    last_wrong = True
    prev_end = 0
    for r in rtfs:
        gap = (r['off'] - 4) - prev_end
        prev_end = r['end']
        if gap < GAP_WRONG:                 # contiguous -> wrong answer
            if cur is not None and r['text']:
                cur['wrong'].append(r['text'])
            last_wrong = True
        else:                               # metadata block -> question or correct
            if last_wrong:                  # first after wrongs -> new question
                cur = {'text': r['text'], 'correct': [], 'wrong': []}
                questions.append(cur)
                last_wrong = False
            else:                           # right after question/correct -> correct answer
                if cur is not None and r['text']:
                    cur['correct'].append(r['text'])

    questions = [q for q in questions if q['correct'] and (q['wrong'] or len(q['correct']) > 1)]

    meta = _plain_strings(body)
    return {'name': meta[0] if meta else '', 'author': meta[1] if len(meta) > 1 else '',
            'questions': questions}

def to_dict(t):
    qs = []
    for q in t['questions']:
        ans = [{'text': a, 'correct': True} for a in q['correct']] + \
              [{'text': a, 'correct': False} for a in q['wrong']]
        qs.append({'text': q['text'],
                   'multiple': len(q['correct']) > 1,
                   'answers': ans})
    return {'name': t['name'], 'author': t['author'], 'count': len(qs), 'questions': qs}

if __name__ == '__main__':
    import sys, json
    t = parse(sys.argv[1])
    print("Тест:", t['name'], "| вопросов:", len(t['questions']))
    for k, q in enumerate(t['questions'][:6], 1):
        print(f"\n[{k}] {q['text']}")
        for a in q['correct']: print("   ✔", a)
        for a in q['wrong']:   print("   ·", a)
    if len(sys.argv) > 2:
        json.dump(to_dict(t), open(sys.argv[2], 'w', encoding='utf-8'),
                  ensure_ascii=False, indent=1)
        print("\nJSON ->", sys.argv[2], "(", len(t['questions']), "questions )")
