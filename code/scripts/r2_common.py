import os, sys, json, re, collections
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); D = HERE + '/../data'; R = HERE + '/../results'
sys.path.insert(0, HERE)
import ir as IR
LABELS = ['R_ID', 'R_WIDE', 'R_TAG_NARROW', 'R_TAG_WIDE', 'R_TAG_HUGE', 'R_UNMATCHED', 'R_BLOCKEVAL', 'T_COLL', 'T_COLL:ARGS', 'T_COLL:ARGS_NAMES', 'T_COLL:REQUEST_COOKIES', 'T_COLL:REQUEST_HEADERS', 'T_COLL:BODY', 'T_COLL:OTHER', 'T_KEYRE', 'T_KEY', 'T_AUTH', 'ENGINE', 'ENGINE:off', 'ENGINE:detectiononly', 'ENGINE:bodyoff', 'ACTION_DOWN', 'G_BROAD']
def load_ir():
    rows = [json.loads(l) for l in open(D + '/ir.jsonl')]
    for r in rows:
        r['labels'] = set(); [r['labels'].update(IR.labels(x)) for x in r['recs']]
    return rows
def zero_reason(r):
    t = open(f"{D}/blobs/{r['sha']}", 'rb').read().decode('utf-8', 'replace')
    if 'modsecurity-snippet' in t: return 'snippet に除外なし (エンジン設定等のみ)'
    ext = r['path'].rsplit('.', 1)[-1].lower() if '.' in r['path'].rsplit('/', 1)[-1] else ''
    if ext in ('go', 'py', 'js', 'ts', 'java', 'rs', 'rb', 'php', 'lua', 'sh', 'cc', 'll', 'tf', 'j2', 'json', 'yaml', 'yml', 'mdx', 'changes', ''): return 'ソース・データ内の文字列 (設定ではない)'
    return 'その他 (抽出器が読めない書式)'
def boot_ratio(groups, num, den, B=2000, seed=17):
    """groups: クラスタ id の配列、num/den: 配列。ratio = sum(num)/sum(den)、クラスタ bootstrap の 95% 区間"""
    g = {}; 
    for k, a, b in zip(groups, num, den):
        x = g.setdefault(k, [0.0, 0.0]); x[0] += a; x[1] += b
    A = np.array(list(g.values())); rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(A), (B, len(A)))
    s = A[idx].sum(axis=1); ok = s[:, 1] > 0
    r = s[ok, 0] / s[ok, 1]
    pt = A[:, 0].sum() / A[:, 1].sum() if A[:, 1].sum() > 0 else float('nan')
    return pt, np.percentile(r, 2.5), np.percentile(r, 97.5)
def boot_stat(groups, values, fn, B=2000, seed=17):
    """クラスタ bootstrap で fn(values) (中央値など) の区間。groups と values は同じ長さ。"""
    g = collections.defaultdict(list)
    for k, v in zip(groups, values): g[k].append(v)
    ks = list(g); rng = np.random.default_rng(seed); out = []
    for _ in range(B):
        samp = [v for k in rng.integers(0, len(ks), len(ks)) for v in g[ks[k]]]
        out.append(fn(samp))
    return fn(list(values)), np.percentile(out, 2.5), np.percentile(out, 97.5)
