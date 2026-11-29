"""R3 共通部 (標準ライブラリのみ)。要求の組み立て・出力の読み取り・載せ替え場所の定義。"""
import os, sys, json, base64, re
HERE = os.path.dirname(os.path.abspath(__file__)); D = HERE + '/../data'; R3 = D + '/r3'; ENG = D + '/engine'
EXPECT_SKIP = {949110, 949111, 959100, 980130}
STD_HEADERS = [(b'User-Agent', b'OWASP CRS test agent'), (b'Host', b'localhost'),
               (b'Accept', b'text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5')]
def b64d(s):
    # ドライバの b64 と同じ寛容さ: 英数字と +/ 以外は読み飛ばし、端数ビットは捨てる
    A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    val = 0; valb = -8; out = bytearray()
    for ch in s:
        i = A.find(ch)
        if i < 0: continue
        val = (val << 6) + i; valb += 6
        if valb >= 0: out.append((val >> valb) & 0xFF); valb -= 8
        val &= 0xFFFFFF
    return bytes(out)
def b64e(b): return base64.b64encode(b).decode()
def pct(b):
    return ''.join(chr(c) if (48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 or c in b'-_.~') else '%%%02X' % c for c in b)
def mkline(method, uri, headers, body=b''):
    """headers: [(name bytes, value bytes)] -> tsv 行 (str)。body があれば Content-Length を足す。"""
    hs = list(headers)
    if body: hs = hs + [(b'Content-Length', str(len(body)).encode())]
    hb = b'\x01'.join(n + b'\x00' + v for n, v in hs)
    return '\t'.join([method, b64e(uri if isinstance(uri, bytes) else uri.encode()), 'HTTP/1.1', b64e(hb), b64e(body)])
def load_tests():
    rows = []
    for l in open(D + '/r2/tests.tsv', 'rb'):
        f = l.decode().rstrip('\n').split('\t')
        f += [''] * (5 - len(f))
        meta_h = []
        for p in b64d(f[3]).split(b'\x01'):
            if b'\x00' in p:
                n, v = p.split(b'\x00', 1); meta_h.append((n, v))
        rows.append(dict(method=f[0], uri=b64d(f[1]), headers=meta_h, body=b64d(f[4])))
    return rows
def load_meta(): return [json.loads(l) for l in open(D + '/r2/tests_meta.jsonl')]
def load_base(path):
    """ドライバ出力 (-v) -> [{ids:set, fired:[(id,var)], args:[(name,value)], int:0/1}]"""
    out = []
    for l in open(path, 'rb'):
        p = l.rstrip(b'\n').split(b'\t')
        j = json.loads(p[2].decode('utf-8', 'replace')) if len(p) > 2 and p[2] else {'fired': [], 'args': [], 'int': 0}
        out.append(dict(ids={int(x) for x in p[1].decode().split(',') if x}, fired=[(a, b) for a, b in j['fired']], args=[tuple(x) for x in j['args']], int=j['int']))
    return out
def parse_out(raw):
    """ドライバ出力 (-v あり・なし両対応) -> [(ids set, int)]"""
    out = []
    for l in raw.split(b'\n'):
        if not l: continue
        p = l.split(b'\t')
        if len(p) > 1 and p[1] == b'CRASH': out.append(({-1}, 9)); continue   # Coraza の実行時の失敗 (ドライバが 1 要求ごとに回収)
        ids = {int(x) for x in p[1].decode().split(',') if x} if len(p) > 1 else set()
        it = 0
        if len(p) > 2:
            m = re.search(rb'"int":(\d)', p[2]); it = int(m.group(1)) if m else 0
        out.append((ids, it))
    return out
# ---- 載せ替え場所の種類 c ----
CLASSES = ['GET', 'POST', 'NAMES', 'COOKIE', 'HEADER', 'BODY']
FIXED_KEY = {'GET': b'x', 'POST': b'x', 'COOKIE': b'c', 'HEADER': b'X-Test'}
def place(c, key, payload):
    """c: 場所の種類、key: 鍵 (bytes。鍵なし COLL は固定語)、payload: bytes -> tsv 行。載せ替えられなければ None。"""
    if c == 'GET': return mkline('GET', b'/?' + pct(key).encode() + b'=' + pct(payload).encode(), STD_HEADERS)
    if c == 'POST':
        body = pct(key).encode() + b'=' + pct(payload).encode()
        return mkline('POST', b'/', STD_HEADERS + [(b'Content-Type', b'application/x-www-form-urlencoded')], body)
    if c == 'NAMES': return mkline('GET', b'/?' + pct(payload).encode() + b'=1', STD_HEADERS)
    if c == 'COOKIE':
        if b'\r' in payload or b'\n' in payload or b'\x00' in payload or b';' in payload: return None
        return mkline('GET', b'/', STD_HEADERS + [(b'Cookie', key + b'=' + payload)])
    if c == 'HEADER':
        if b'\r' in payload or b'\n' in payload or b'\x00' in payload: return None
        return mkline('GET', b'/', [h for h in STD_HEADERS if h[0].lower() != key.lower()] + [(key, payload)])
    if c == 'BODY': return mkline('POST', b'/', STD_HEADERS + [(b'Content-Type', b'text/plain')], payload)
    return None
def locations_of(rec):
    """IR レコード (ut_*/ctl_target_*) -> ([(c, key bytes, kind)], skipped理由 or None)。kind = 'KEY'|'COLL'。"""
    t = rec.get('target')
    if not t: return [], None
    if t['kind'] == 'KEYRE': return [], 'T_KEYRE'
    coll, kind, key = t['coll'], t['kind'], t['key'].encode()
    out = []
    if coll == 'ARGS':
        out = [('GET', key or FIXED_KEY['GET'], kind), ('POST', key or FIXED_KEY['POST'], kind)]
    elif coll == 'ARGS_GET': out = [('GET', key or FIXED_KEY['GET'], kind)]
    elif coll == 'ARGS_POST': out = [('POST', key or FIXED_KEY['POST'], kind)]
    elif coll in ('ARGS_NAMES', 'ARGS_GET_NAMES', 'ARGS_POST_NAMES'):
        out = [('NAMES', b'', kind)]
    elif coll == 'REQUEST_COOKIES': out = [('COOKIE', key or FIXED_KEY['COOKIE'], kind)]
    elif coll == 'REQUEST_HEADERS': out = [('HEADER', key or FIXED_KEY['HEADER'], kind)]
    elif coll == 'REQUEST_BODY' and kind == 'COLL': out = [('BODY', b'', kind)]
    else: return [], 'out_of_scope:' + coll
    return out, None
