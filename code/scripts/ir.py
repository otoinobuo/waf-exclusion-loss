#!/usr/bin/env python3
"""R2: 除外設定の中間表現 (plan.md R2 §1-2)。 python3 ir.py build  -> data/ir.jsonl (data/ 配下、git 管理外)。
モジュールとして: parse_file(text) -> {recs, units}、labels(rec) -> 型の集合。"""
import re, os, sys, json, glob
HERE = os.path.dirname(os.path.abspath(__file__)); D = HERE + '/../data'
CRSDIR = D + '/crs/coreruleset-4.18.0/rules'
# ---------- 文の抽出 ----------
TOK = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|(\S+)')
def tokens(s):
    out = []
    for m in TOK.finditer(s):
        out.append(m.group(1) if m.group(1) is not None else m.group(2) if m.group(2) is not None else m.group(3))
    return out
def preprocess(text):
    t = text.replace('\r\n', '\n').replace('\r', '\n')
    if '\\n' in t and re.search(r'Sec(Rule|Action)\w*', t) and (t.count('\n') < 6 or 'modsecurity-snippet' in t):
        t = t.replace('\\n', '\n').replace('\\"', '"').replace('\\t', ' ')
    return t
def statements(text):
    """-> [(directive, rawline, scope_loc)] 論理行 (継続結合)・コメント除去・Location 囲みの追跡。"""
    out = []; stack = []; buf = None
    for l in preprocess(text).split('\n'):
        s = l.strip()
        if buf is not None:
            buf += ' ' + s.lstrip(); 
            if buf.endswith('\\'): buf = buf[:len(buf) - 1].rstrip(); continue
            s, buf = buf, None
        elif not s or s.startswith('#'): continue
        m = re.match(r'^</?(\w+)', s)
        if m and s.startswith('<'):
            nm = m.group(1).lower()
            if s.startswith('</'):
                if nm in stack: 
                    while stack and stack.pop() != nm: pass
            else: stack.append(nm)
            continue
        s = re.sub(r'^[-\s"\'|>]+(?=Sec[A-Za-z]+\b)', '', s)
        m = re.match(r'^(Sec[A-Za-z]+)\b', s)
        if not m: continue
        if s.endswith('\\'): buf = s[:len(s) - 1].rstrip(); continue
        if s.count('"') % 2 == 1 and s.endswith('"'): s = s[:len(s) - 1]
        loc = any(x in ('location', 'locationmatch', 'if', 'files', 'filesmatch', 'directory', 'directorymatch') for x in stack)
        out.append((m.group(1).lower(), s, loc))
    return out
# ---------- CRS 規則メタ (v4.18.0) ----------
_CRS = None
def crs_rules():
    global _CRS
    if _CRS is None:
        _CRS = {}
        for f in sorted(glob.glob(CRSDIR + '/*.conf')):
            for d, s, _ in statements(open(f, encoding='utf-8', errors='replace').read()):
                if d != 'secrule': continue
                m = re.search(r'\bid:(\d+)', s)
                if m: _CRS[int(m.group(1))] = (re.findall(r"tag:'([^']*)'", s), (re.search(r"msg:'([^']*)'", s) or [None, ''])[1])
    return _CRS
def split_actions(a):
    out = []; cur = ''; q = False
    for ch in a:
        if ch == "'": q = not q
        if ch == ',' and not q: out.append(cur.strip()); cur = ''
        else: cur += ch
    out.append(cur.strip()); return [x for x in out if x]
def expand_ids(spec):
    """'941100', '941100-941199' (空白区切り複数) -> (ids, bad)"""
    ids = set(); bad = False; R = crs_rules()
    for p in spec.replace(',', ' ').split():
        m = re.fullmatch(r'(\d+)(?:-(\d+))?', p)
        if not m: bad = True; continue
        a = int(m.group(1)); b = int(m.group(2) or a)
        if b - a > 10**7: bad = True; continue
        ids |= {i for i in R if a <= i <= b}
        if a == b and a not in R: ids.add(-a)   # 実在しない id は負で保持 (n_rules には数えない)
    return ids, bad
def expand_re(pat, field):
    R = crs_rules()
    try: rx = re.compile(pat)
    except re.error: rx = re.compile(re.escape(pat))
    out = set()
    for i, (tags, msg) in R.items():
        if field == 'tag':
            if any(rx.search(t) for t in tags): out.add(i)
        elif rx.search(msg): out.add(i)
    return out
TGT = re.compile(r'([!&]?)([A-Za-z_]+)(?::(/(?:\\.|[^/\\])*/|[^|]*))?')
MATCHALL = {'.*', '.+', '^.*$', '^.+$', '^.*', '.*$', '^.+', '.+$', '(.*)', '(.+)', '^(.*)$', '^(.+)$', '(?s).*', '[^]*', '.*?'}
def parse_targets(s, negated_only):
    out = []
    for neg, coll, key in TGT.findall(s):
        coll = coll.upper()
        if negated_only and neg != '!': continue
        if key == '': kind, k = 'COLL', ''
        elif key.startswith('/') and key.endswith('/') and len(key) >= 2:
            inner = key[1:-1]
            kind, k = ('COLL', inner) if inner in MATCHALL else ('KEYRE', inner)
        else: kind, k = 'KEY', key
        out.append(dict(coll=coll, kind=kind, key=k))
    return out
URIV = re.compile(r'\b(REQUEST_URI|REQUEST_FILENAME|REQUEST_LINE|REQUEST_BASENAME|PATH_INFO|REQUEST_URI_RAW)\b', re.I)
def ctl_items(actions):
    out = []
    for a in split_actions(actions):
        m = re.match(r'ctl:(\w+)=(.*)$', a, re.I | re.S)
        if m: out.append((m.group(1).lower(), m.group(2).strip().strip("'")))
    return out
def parse_file(text):
    sts = statements(text); recs = []; units = []; i = 0
    def rec(**kw):
        kw.setdefault('n_rules', 0); kw.setdefault('fam', []); recs.append(kw)
    def rm_rec(kind, ids, bad, scope, phase, ui):
        real = {x for x in ids if x > 0}
        rec(kind=kind, n_rules=len(real), fam=sorted({str(x)[:3] for x in real}), ids=sorted(real)[:700], bad=bad, scope=scope, phase=phase, unit=ui, target=None)
    while i < len(sts):
        d, s, loc = sts[i]; sc = 'loc' if loc else 'none'; tk = tokens(s)
        if d == 'secruleremovebyid':
            ids, bad = expand_ids(' '.join(tk[1:])); units.append(dict(mode='static', raw=s)); rm_rec('remove_id', ids, bad, sc, 'static', len(units) - 1)
        elif d in ('secruleremovebytag', 'secruleremovebymsg') and len(tk) > 1:
            field = 'tag' if d.endswith('tag') else 'msg'; ids = set()
            for p in tk[1:]: ids |= expand_re(p, field)
            units.append(dict(mode='static', raw=s)); rm_rec('remove_' + field, ids, False, sc, 'static', len(units) - 1)
        elif d in ('secruleupdatetargetbyid', 'secruleupdatetargetbytag', 'secruleupdatetargetbymsg') and len(tk) > 2:
            if d.endswith('id'): ids, bad = expand_ids(tk[1])
            else: ids, bad = expand_re(tk[1], 'tag' if d.endswith('tag') else 'msg'), False
            tg = parse_targets(tk[2], True)
            if tg:
                units.append(dict(mode='static', raw=s)); u = len(units) - 1
                for t in tg:
                    real = {x for x in ids if x > 0}
                    rec(kind='ut_' + ('id' if d.endswith('id') else 'tag' if d.endswith('tag') else 'msg'), n_rules=len(real), fam=sorted({str(x)[:3] for x in real}), ids=sorted(real)[:700], bad=bad, scope=sc, phase='static', unit=u, target=t)
        elif d in ('secruleupdateactionbyid', 'secruleupdateactionbymsg') and len(tk) > 2:
            ids, bad = expand_ids(tk[1]) if d.endswith('id') else (expand_re(tk[1], 'msg'), False)
            units.append(dict(mode='static', raw=s)); real = {x for x in ids if x > 0}
            rec(kind='ua', n_rules=len(real), fam=sorted({str(x)[:3] for x in real}), ids=sorted(real)[:700], bad=bad, scope=sc, phase='static', unit=len(units) - 1, target=None, down=bool(re.search(r'\b(pass|nolog)\b', tk[2])))
        elif d == 'secruleengine' and len(tk) > 1 and tk[1].lower() in ('off', 'detectiononly'):
            units.append(dict(mode='static', raw=s)); rec(kind='engine', sub=tk[1].lower(), scope=sc, phase='static', unit=len(units) - 1, target=None)
        elif d == 'secrequestbodyaccess' and len(tk) > 1 and tk[1].lower() == 'off':
            units.append(dict(mode='static', raw=s)); rec(kind='engine', sub='bodyoff', scope=sc, phase='static', unit=len(units) - 1, target=None)
        elif d in ('secrule', 'secaction'):
            chain = [(d, s)]; j = i + 1
            def has_chain(st):
                tt = tokens(st[1]); act = tt[3] if st[0] == 'secrule' and len(tt) > 3 else (tt[1] if st[0] == 'secaction' and len(tt) > 1 else '')
                return any(a.lower() == 'chain' for a in split_actions(act))
            while has_chain(chain[-1]) and j < len(sts) and sts[j][0] == 'secrule': chain.append((sts[j][0], sts[j][1])); j += 1
            ctls = []; vars_ = ''
            for dd, ss in chain:
                tt = tokens(ss)
                if dd == 'secrule' and len(tt) > 1: vars_ += ' ' + tt[1]
                act = tt[3] if dd == 'secrule' and len(tt) > 3 else (tt[1] if dd == 'secaction' and len(tt) > 1 else '')
                ctls += ctl_items(act)
            if ctls:
                scope = 'loc' if loc else ('uri' if URIV.search(vars_) else ('other' if d == 'secrule' else 'none'))
                units.append(dict(mode='runtime', raw='\n'.join(x[1] for x in chain), ctl=[f'ctl:{a}={b}' for a, b in ctls])); u = len(units) - 1
                for a, b in ctls:
                    if a == 'ruleremovebyid': ids, bad = expand_ids(b.replace(';', ' ')); rm_rec('ctl_remove_id', ids, bad, scope, 'runtime', u)
                    elif a in ('ruleremovebytag', 'ruleremovebymsg'): rm_rec('ctl_remove_' + ('tag' if a.endswith('tag') else 'msg'), expand_re(b, 'tag' if a.endswith('tag') else 'msg'), False, scope, 'runtime', u)
                    elif a in ('ruleremovetargetbyid', 'ruleremovetargetbytag', 'ruleremovetargetbymsg') and ';' in b:
                        sel, tgs = b.split(';', 1)
                        ids = expand_ids(sel)[0] if a.endswith('id') else expand_re(sel, 'tag' if a.endswith('tag') else 'msg')
                        real = {x for x in ids if x > 0}
                        for t in parse_targets(tgs, False):
                            rec(kind='ctl_target_' + ('id' if a.endswith('id') else 'tag' if a.endswith('tag') else 'msg'), n_rules=len(real), fam=sorted({str(x)[:3] for x in real}), ids=sorted(real)[:700], bad=False, scope=scope, phase='runtime', unit=u, target=t)
                    elif a == 'ruleengine' and b.lower() in ('off', 'detectiononly'): rec(kind='engine', sub=b.lower(), scope=scope, phase='runtime', unit=u, target=None)
                    elif a == 'requestbodyaccess' and b.lower() == 'off': rec(kind='engine', sub='bodyoff', scope=scope, phase='runtime', unit=u, target=None)
            i = j; continue
        i += 1
    return dict(recs=recs, units=units)
AUTH = re.compile(r'pass(word|wd)?|pwd|secret|token|auth|credential|otp|api[_-]?key', re.I)
BLOCKEVAL = {949110, 949111, 959100}
def labels(r):
    """レコード -> 型ラベルの集合 (plan §2)"""
    L = set(); k = r['kind']
    if k in ('remove_id', 'ctl_remove_id'):
        n = r['n_rules']
        L.add('R_UNMATCHED' if n == 0 else 'R_ID' if n < 10 else 'R_WIDE')
    if k in ('remove_tag', 'remove_msg', 'ctl_remove_tag', 'ctl_remove_msg'):
        n = r['n_rules']
        L.add('R_UNMATCHED' if n == 0 else 'R_TAG_NARROW' if n < 10 else 'R_TAG_WIDE')
        if n >= 30: L.add('R_TAG_HUGE')
    if k in ('remove_id', 'remove_tag', 'remove_msg', 'ctl_remove_id', 'ctl_remove_tag', 'ctl_remove_msg') and BLOCKEVAL & set(r.get('ids', [])): L.add('R_BLOCKEVAL')
    t = r.get('target')
    if t:
        L.add('T_' + t['kind'] if t['kind'] != 'COLL' else 'T_COLL')
        if t['kind'] == 'COLL':
            c = t['coll']; L.add('T_COLL:' + ('ARGS' if c in ('ARGS', 'ARGS_GET', 'ARGS_POST') else 'ARGS_NAMES' if c.startswith('ARGS_') else c if c in ('REQUEST_COOKIES', 'REQUEST_HEADERS', 'REQUEST_COOKIES_NAMES') else 'BODY' if c in ('REQUEST_BODY', 'XML', 'FILES', 'FILES_NAMES', 'MULTIPART_PART_HEADERS') else 'OTHER'))
        if AUTH.search(t['key']): L.add('T_AUTH')
    if k == 'engine': L.add('ENGINE'); L.add('ENGINE:' + r['sub'])
    if k == 'ua' and r.get('down'): L.add('ACTION_DOWN')
    if r['scope'] == 'none' and L & {'R_WIDE', 'R_TAG_WIDE', 'T_COLL', 'R_BLOCKEVAL', 'ENGINE'}: L.add('G_BROAD')
    return L
def main():
    pop = [json.loads(l) for l in open(D + '/pop_r2.jsonl')]
    n0 = 0
    with open(D + '/ir.jsonl', 'w') as f:
        for p in pop:
            txt = open(f"{D}/blobs/{p['sha']}", 'rb').read().decode('utf-8', 'replace')
            ir = parse_file(txt); ir.update(repo=p['repo'], path=p['path'], sha=p['sha'], sets=p['sets'])
            f.write(json.dumps(ir) + '\n'); n0 += bool(ir['recs'])
    print('files', len(pop), 'with records', n0)
if __name__ == '__main__': main()
