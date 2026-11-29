#!/usr/bin/env python3
"""Apply plan.md section 3 removal stages. Writes results/r1_population.md (counts only) and data/population.jsonl."""
import json, glob, os, re, tarfile, hashlib, collections
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data'); R = D + '/../results'
def norm(b):
    t = b.decode('utf-8', 'replace').replace('\r\n', '\n').replace('\r', '\n')
    out = []
    for l in t.split('\n'):
        l = l.strip()
        if not l or l.startswith('#'): continue
        out.append(re.sub(r'\s+', ' ', l))
    return hashlib.sha256('\n'.join(out).encode()).hexdigest()
hits = [json.loads(l) | {'qid': os.path.basename(f)[:-6]} for f in sorted(glob.glob(D + '/hits/*.jsonl')) for l in open(f)]
byq = collections.Counter(h['qid'] for h in hits)
files = {}
for h in hits: files.setdefault((h['repo'], h['path']), h)
meta = json.load(open(D + '/repos.json'))
# official hashes
official = set()
for t in glob.glob(D + '/crs/*.tgz'):
    with tarfile.open(t) as tf:
        for m in tf.getmembers():
            if m.isfile() and re.search(r'\.(conf|example|data)$', m.name):
                official.add(norm(tf.extractfile(m).read()))
DIR = re.compile(r'^\s*(SecRuleRemoveBy(Id|Tag|Msg)|SecRuleUpdateTarget(ById|ByTag|ByMsg)|SecRuleUpdateAction(ById|ByMsg))\b', re.I | re.M)
CTL = re.compile(r'ctl:ruleRemove(ById|ByTag|TargetById|TargetByTag|TargetByMsg|ByMsg)', re.I)
SNIP = re.compile(r'modsecurity-snippet"?\s*:\s*(.*)$')
def has_directive(txt):
    lines = txt.replace('\r\n', '\n').split('\n')
    for i, l in enumerate(lines):
        s = l.strip()
        if s.startswith('#'): continue
        if DIR.match(l) or CTL.search(l): return True
        m = SNIP.search(l)
        if m:
            v = m.group(1).strip()
            if v and v[0] in '|>' :
                ind = len(l) - len(l.lstrip())
                for l2 in lines[i+1:i+6]:
                    if l2.strip() and len(l2) - len(l2.lstrip()) > ind: return True
            elif v and v not in ('""', "''", '|', '>'): return True
    return False
VENDOR = re.compile(r'(^|/)(coreruleset|owasp-modsecurity-crs|owasp-crs|crs[-_]?\d[^/]*|ModSecurity|modsecurity-crs|coraza[^/]*)(/|$)|(^|/)crs/rules/', re.I)
OFFICIAL_OWNERS = {'coreruleset', 'owasp-modsecurity', 'corazawaf', 'spiderlabs', 'owasp-crs', 'owasp'}
DOC = re.compile(r'\.(md|markdown|rst|txt|adoc|html|htm)$', re.I)
stages = []
def stage(name, cur): stages.append((name, len(cur), len({k[0] for k in cur}))); return cur
cur = dict(files)
stages.append(('S0 ヒット行総数(合算,重複含む)', len(hits), len({h['repo'] for h in hits})))
cur = stage('S1 (repo,path) 統合', cur)
cur = stage('S2 フォーク/アーカイブ/取得不能リポジトリ除外', {k: v for k, v in cur.items() if meta.get(k[0]) and not meta[k[0]]['fork'] and not meta[k[0]]['archived']})
txt = {k: open(f"{D}/blobs/{v['sha']}", 'rb').read() for k, v in cur.items()}
cur = stage('S3 除外ディレクティブ実在せず除去', {k: v for k, v in cur.items() if has_directive(txt[k].decode('utf-8', 'replace'))})
cur = stage('S3b 文書ファイル除去', {k: v for k, v in cur.items() if not DOC.search(k[1])})
s4a = {k: v for k, v in cur.items() if not VENDOR.search(k[1])}
cur = stage('S4a 本体/ベンダディレクトリ配下除去', s4a)
cur = stage('S4b 公式オーナー所有リポジトリ除去', {k: v for k, v in cur.items() if meta[k[0]]['owner'].lower() not in OFFICIAL_OWNERS})
cur = stage('S4c CRS公式リリース同一(正規化ハッシュ)除去', {k: v for k, v in cur.items() if norm(txt[k]) not in official})
hs = {k: norm(txt[k]) for k in cur}
groups = collections.defaultdict(list)
for k in sorted(cur): groups[hs[k]].append(k)
rep = {g[0]: len(g) for g in groups.values()}
cur = stage('S5 正規化ハッシュ重複除去(代表1件)', {k: cur[k] for k in rep})
stages.append(('S6 固有リポジトリ数', len(cur), len({k[0] for k in cur})))
with open(D + '/population.jsonl', 'w') as f:
    for k, v in cur.items(): f.write(json.dumps({'repo': k[0], 'path': k[1], 'sha': v['sha'], 'qids': sorted({h['qid'] for h in hits if (h['repo'], h['path']) == k}), 'dup_n': rep[k]}) + '\n')
qlog = [json.loads(l) for l in open(D + '/query_log.jsonl')]
lines = ['# R1 母集団の件数表 (自動生成: scripts/analyze.py)\n', f'公式サンプル正規化ハッシュ数: {len(official)}\n', '## クエリ別ヒット数 (範囲分割後に実際に取得した件数 / 分割リーフ数 / 飽和リーフ)\n', '| qid | 範囲指定なしの total_count | 取得ヒット行 | 範囲呼び出し数 | 飽和 |', '|---|---|---|---|---|']
for q in sorted(byq):
    ql = [x for x in qlog if x['qid'] == q]
    lines.append(f"| {q} | {[x for x in ql if 'total' in x][0]['total']} | {byq[q]} | {sum(1 for x in ql if 'total' in x)} | {sum(1 for x in ql if x.get('saturated'))} |")
lines += ['\n注: 検索索引は呼び出しごとに件数が数%揺れるため、取得ヒット行と total_count は一致しない（範囲分割で 1,000 件上限は超えている。飽和範囲は 0）。\n', '\n## 除去段ごとの件数\n', '| 段 | ファイル数 | リポジトリ数 |', '|---|---|---|'] + [f'| {n} | {a} | {b} |' for n, a, b in stages]
open(R + '/r1_population.md', 'w').write('\n'.join(lines) + '\n')
print('\n'.join(lines))
