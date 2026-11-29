#!/usr/bin/env python3
"""R2 冒頭の R1 宿題: S4a(パス規則)と公式ハッシュ12版の妥当性を、行単位の被覆率で点検する。集計だけを results/r1_check.md に出す。"""
import os, re, sys, glob, tarfile, json, collections
HERE = os.path.dirname(os.path.abspath(__file__))
src = open(HERE + '/analyze.py').read().split('stages = []')[0]   # 定義部だけ (analyze.py は変更しない)
exec(src, globals())
def nl(b):
    out = []
    for l in b.decode('utf-8', 'replace').replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        l = l.strip()
        if not l or l.startswith('#'): continue
        out.append(re.sub(r'\s+', ' ', l))
    return out
off_lines = set(); off_excl = set()
for t in glob.glob(D + '/crs/*.tgz'):
    with tarfile.open(t) as tf:
        for m in tf.getmembers():
            if m.isfile() and re.search(r'\.(conf|example|data)$', m.name):
                for l in nl(tf.extractfile(m).read()):
                    off_lines.add(l)
                    if DIR.match(l) or CTL.search(l): off_excl.add(l)
def prof(k):
    ls = nl(txt[k]); ex = [l for l in ls if DIR.match(l) or CTL.search(l) or SNIP.search(l)]
    cov = sum(l in off_lines for l in ls) / max(1, len(ls))
    own_ex = sum(l not in off_excl for l in ex)
    return cov, len(ls), len(ex), own_ex
cur = dict(files)
cur = {k: v for k, v in cur.items() if meta.get(k[0]) and not meta[k[0]]['fork'] and not meta[k[0]]['archived']}
txt = {k: open(f"{D}/blobs/{v['sha']}", 'rb').read() for k, v in cur.items()}
cur = {k: v for k, v in cur.items() if has_directive(txt[k].decode('utf-8', 'replace'))}
cur = {k: v for k, v in cur.items() if not DOC.search(k[1])}
removed4a = {k for k in cur if VENDOR.search(k[1])}
kept = {k for k in cur if k not in removed4a}
def bins(keys, label):
    c = collections.Counter(); own = 0; ownrepo = set()
    for k in keys:
        cov, n, ne, oe = prof(k)
        b = 'cov>=0.99' if cov >= .99 else 'cov 0.9-0.99' if cov >= .9 else 'cov 0.5-0.9' if cov >= .5 else 'cov<0.5'
        c[b] += 1
        if oe > 0: own += 1; ownrepo.add(k[0])
    return label, len(keys), c, own, len(ownrepo)
rows = [bins(removed4a, 'S4a で除去 (本体/ベンダ配下)')]
# 母集団(最終): analyze.py の最終 population.jsonl
pop = [json.loads(l) for l in open(D + '/population.jsonl')]
popk = {(p['repo'], p['path']) for p in pop}
rows.append(bins(popk, '最終母集団 (S5 後)'))
# S4a 除去のうち「非公式の除外行を持つ」ファイル (取りすぎ候補) の、除外行が全て非公式のものと、一部のみのもの
ov = [(k, prof(k)) for k in removed4a]
over_all = sum(1 for k, p in ov if p[2] > 0 and p[3] == p[2])
# 最終母集団のうち、除外行が全て公式に存在する (= 公式サンプルのコピー・改変版の可能性、取りこぼし候補)
miss = [k for k in popk if prof(k)[2] > 0 and prof(k)[3] == 0]
miss_cov = [k for k in popk if prof(k)[0] >= .9]
# パス規則: ディレクトリ名別の内訳 (S4a で効いた規則)
pat = collections.Counter()
for k in removed4a:
    m = VENDOR.search(k[1]); pat[m.group(0).strip('/').lower()[:12] if m else '?'] += 1
# 公式ハッシュ 12 版が足りるか: 最終母集団で、公式の最新版 (v4.30.0) 以外に由来しそうな「行被覆率>=0.99」ファイル数
L = ['# R1 宿題: S4a のパス規則と公式ハッシュ集合の妥当性 (自動生成: scripts/r1_check.py)\n',
     '方法: 公式 12 版の全 .conf/.example/.data の正規化行集合 (%d 行、うち除外ディレクティブ行 %d) に対する、各ファイルの行被覆率 (cov) と、公式にない除外ディレクティブ行 (非公式の除外行) の有無。\n' % (len(off_lines), len(off_excl)),
     '| 集合 | ファイル数 | cov>=0.99 | cov 0.9-0.99 | cov 0.5-0.9 | cov<0.5 | 非公式の除外行を持つ | 同リポジトリ数 |', '|---|---|---|---|---|---|---|---|']
for label, n, c, own, orp in rows:
    L.append(f"| {label} | {n} | {c['cov>=0.99']} | {c['cov 0.9-0.99']} | {c['cov 0.5-0.9']} | {c['cov<0.5']} | {own} | {orp} |")
L += ['', '## 取りすぎ(S4a が実運用設定を除いた)の見積もり', '',
      f'- S4a 除去 {len(removed4a)} ファイルのうち、除外ディレクティブ行の一部または全部が公式にないもの: {rows[0][3]} ({rows[0][3]/len(removed4a):.1%})。うち除外行がすべて非公式のもの: {over_all}。',
      '- 解釈: これらはベンダ配下に置かれた運用者の改変済み除外ファイルの可能性がある。cov>=0.99 でも非公式の除外行を持つものは、公式本文に運用者の 1 行を足した形。',
      '', '## 取りこぼし(最終母集団に残った CRS 由来)の見積もり', '',
      f'- 最終母集団 {len(popk)} ファイルのうち、除外ディレクティブ行がすべて公式 12 版の行集合に存在: {len(miss)} ({len(miss)/len(popk):.1%})。',
      f'- 最終母集団のうち cov>=0.9 (本文のほとんどが公式の行): {len(miss_cov)} ({len(miss_cov)/len(popk):.1%})。',
      '- 解釈: 前者は、公式サンプルの版違い・断片・順序違いのコピーで、運用者の判断を含まない可能性が高い取りこぼし候補。', '',
      '## S4a のパス規則の内訳 (規則が効いた件数)', '', '| 規則に当たった語 | ファイル数 |', '|---|---|'] + [f'| {a} | {b} |' for a, b in pat.most_common(12)]
open(HERE + '/../results/r1_check.md', 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
