#!/usr/bin/env python3
"""R6 段 1 の照合 (docs/plan.md R6 §8 段 1)。標準ライブラリのみ。
v1 の基準・出力と、R6 の PL4 の基準・較正の出力 (測定した場所から取ったもの) を照らし、results/r6_env.md を書く。
名前・パス・設定の中身は出さない (件数と一致の有無だけ)。終了コード 0 = 合格、1 = 不合格。"""
import os, sys, json, hashlib, subprocess, datetime, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from r3_common import load_meta, load_base
D = os.path.normpath(HERE + '/../data'); R6 = D + '/r6'; RES = os.path.normpath(HERE + '/../results'); REPO = os.path.normpath(HERE + '/..')
PLAN = ('6d80e53', '2026-11-30T03:20:30+09:00'); EPS = 1e-12
def rj(p): return [json.loads(l) for l in open(p)]
def fkey(x): return hashlib.sha1(f"{x['repo']}\0{x['path']}\0{x['sha']}".encode()).hexdigest()
def r2parse(raw):
    out = []
    for l in raw.decode().split('\n'):
        if l: a, _, b = l.partition('\t'); out.append({int(x) for x in b.split(',') if x})
    return out
def ts(s): return datetime.datetime.fromisoformat(s)
def git(*a): return subprocess.run(['git', '-C', REPO, *a], capture_output=True, text=True).stdout.strip()
meta = load_meta(); P = [m['idx'] for m in meta if m['expect']]; N = len(meta)
def sets_r2(B): return [i for i in P if set(meta[i]['expect']) <= B[i]], [i for i in P if 949110 in B[i]]
def sets_r3(bd, bo):
    Df = [i for i in P if set(meta[i]['expect']) <= bd[i]['ids']]; return Df, [i for i in Df if bo[i]['int']]
L = []; ok_all = True
# ---------- (a) 基準 ----------
v1a = r2parse(open(D + '/r2/base_pl4.tsv', 'rb').read()); r6a = r2parse(open(R6 + '/pl4/base_asis.tsv', 'rb').read())
Dv, DBv = sets_r2(v1a); Dr, DBr = sets_r2(r6a)
nd_a = sum(1 for i in range(N) if v1a[i] != r6a[i])
v1d, v1o = load_base(D + '/r3/base_det.modsec.tsv'), load_base(D + '/r3/base.modsec.tsv')
r6d, r6o = load_base(R6 + '/pl4/base_det.tsv'), load_base(R6 + '/pl4/base_on.tsv')
Dfv, DBIv = sets_r3(v1d, v1o); Dfr, DBIr = sets_r3(r6d, r6o)
nd_d = sum(1 for i in range(N) if v1d[i]['ids'] != r6d[i]['ids']); nd_oi = sum(1 for i in range(N) if v1o[i]['ids'] != r6o[i]['ids'])
nd_oint = sum(1 for i in range(N) if v1o[i]['int'] != r6o[i]['int'])
ga = len(v1a) == len(r6a) == N and Dv == Dr and DBv == DBr
gf = len(v1d) == len(r6d) == len(v1o) == len(r6o) == N and Dfv == Dfr and DBIv == DBIr
ok_all &= ga and gf
# ---------- (b) ファイル ----------
cal = [l.strip() for l in open(R6 + '/lists/cal.txt') if l.strip()]
V2 = {fkey(x): x for x in rj(D + '/loss.jsonl')}; V3 = {fkey(x): x for x in rj(D + '/r3/all.modsec.jsonl')}
A6 = {r['key']: r for r in rj(R6 + '/cal/asis.jsonl')}; F6 = {r['key']: r for r in rj(R6 + '/cal/all.jsonl')}
def feq(a, b): return a == b if (a is None or b is None) else abs(a - b) <= EPS
def cmp_asis(v, r):
    bad = [f for f in ('status', 'dropped_n') if v.get(f) != r.get(f)]
    for var in ('w', 't'):
        a, b = v.get(var), r.get(var)
        if (a is None) != (b is None): bad.append(var); continue
        if a is None: continue
        bad += [f'{var}.lost'] if a['lost'] != b['lost'] else []
        bad += [f'{var}.{f}' for f in ('loss', 'loss_block') if not feq(a[f], b[f])]
    return bad
def cmp_full(v, r):
    bad = [f for f in ('status', 'dropped_n') if v.get(f) != r.get(f)]
    a, b = v.get('t'), r.get('t')
    if (a is None) != (b is None): bad.append('t')
    elif a is not None:
        bad += [f't.{f}' for f in ('lost', 'lost_block', 'n_D', 'n_DB') if a[f] != b[f]]
        bad += [f't.{f}' for f in ('loss', 'loss_block') if not feq(a[f], b[f])]
    return bad
res_a, res_f, cat_a, cat_f = [], [], 0, 0
for j, k in enumerate(cal, 1):
    ra = cmp_asis(V2[k], A6[k]) if k in A6 else ['missing']; rf = cmp_full(V3[k], F6[k]) if k in F6 else ['missing']
    res_a.append((j, ra)); res_f.append((j, rf))
    cat_a += k in A6 and dict(V2[k].get('dropped') or {}) != dict(A6[k].get('dropped') or {})
    cat_f += k in F6 and dict(V3[k].get('dropped') or {}) != dict(F6[k].get('dropped') or {})
na = sum(1 for _, b in res_a if not b); nf = sum(1 for _, b in res_f if not b)
fa, ff = na == len(cal), nf == len(cal); ok_all &= fa and ff
six = [k for k in cal if k in V2 and k in V3 and V2[k].get('t') and V3[k].get('t') and abs(V2[k]['t']['loss'] - V3[k]['t']['loss']) > 1e-9]
six_r2 = sum(1 for k in six if k in A6 and A6[k].get('t') and feq(A6[k]['t']['loss'], V2[k]['t']['loss']))
six_r3 = sum(1 for k in six if k in A6 and A6[k].get('t') and feq(A6[k]['t']['loss'], V3[k]['t']['loss']))
# ---------- 環境・時刻 ----------
B = dict(l.rstrip('\n').split('=', 1) for l in open(R6 + '/build.txt') if '=' in l)
bs = {p: json.load(open(f'{R6}/pl{p}/base_sets.json')) for p in (1, 2, 4)}
code_sha = next(iter(A6.values()))['env']['git'] if A6 else 'none'
code_time = git('show', '-s', '--format=%cI', code_sha) if code_sha != 'none' else ''
starts = [ts(b['t_start']) for b in bs.values()] + [ts(r['t_start']) for r in list(A6.values()) + list(F6.values())]
first = min(starts)
def wall(rows): return (max(ts(r['t_end']) for r in rows) - min(ts(r['t_start']) for r in rows)).total_seconds() if rows else 0
def busy(rows): return sum((ts(r['t_end']) - ts(r['t_start'])).total_seconds() for r in rows)
E = next(iter(A6.values()))['env'] if A6 else {}
# ---------- 書き出し ----------
yn = lambda b: '一致' if b else '不一致'
L += ['# R6 の環境・ビルド・較正（自動生成: scripts/r6_calcheck.py）', '',
      f'- 計画: docs/plan.md R6 節（{PLAN[0]}、{PLAN[1]}）。実行のコード: {code_sha}（{code_time}）。',
      f'- 最初の出力（段 0 の基準の開始）: {first.isoformat()}。計画の commit より{"後" if first > ts(PLAN[1]) else "前"}、実行のコードの commit より{"後" if code_time and first > ts(code_time) else "前（または不明）"}。',
      '- 報告のスクリプト（scripts/r6_report.py）は、段 2 の出力を取り込む前に commit する（plan R6 §7）。§9 の「実行のコードと報告のスクリプトの commit → 段 0」からは、報告のスクリプトだけ順が後になる（逸脱）。',
      '', '## 実行場所とビルド', '',
      f'- 場所: {B.get("host")}。コードは commit {B.get("git", "")[:12]} を git archive で送った。',
      f'- libmodsecurity: ヘッダの版 {B.get("modsecurity_header")}、tarball の sha256 {B.get("ms_tgz_sha256", "")[:16]}…、libmodsecurity.so.3.0.17 の sha256 {B.get("lib_sha256", "")[:16]}…。PCRE: {B.get("pcre")}。',
      f'- ドライバ（{B.get("gxx")}）: modsecr {B.get("modsecr_sha256", "")[:16]}…（ソース {B.get("src_modsecr_sha256", "")[:16]}…）、modsecr_i {B.get("modsecr_i_sha256", "")[:16]}…（ソース {B.get("src_modsecr_i_sha256", "")[:16]}…）。',
      f'- リンク先: modsecr = {B.get("ldd_modsecr", "").strip()}、modsecr_i = {B.get("ldd_modsecr_i", "").strip()}。',
      f'- 行の env 欄（較正の行）: lib {E.get("lib")}、modsecr {E.get("drv_a")}、modsecr_i {E.get("drv_f")}。',
      '', '## 段 0: 基準（記述。判定には使わない）', '',
      '| PL | 試験 | 正例 P | D（as-is、modsecr） | DB949 | D（全文構成、modsecr_i） | DBint | 2 つの D の一致 | 発火 ID が同じ試験（modsecr と modsecr_i） |', '|---|---|---|---|---|---|---|---|---|']
for p in (1, 2, 4):
    b = bs[p]; L.append(f'| {p} | {b["n_tests"]} | {b["n_P"]} | {b["n_D_asis"]} | {b["n_DB949"]} | {b["n_D_full"]} | {b["n_DBint"]} | {yn(b["D_equal"])} | {b["tests_same_ids_asis_vs_full"]} |')
L += ['', '## 段 1: 較正（PL4、v1 と照合）', '',
      '### (a) 基準', '',
      '| 段 | v1 の出どころ | D | DB | 発火集合が v1 と違う試験 | 判定 |', '|---|---|---|---|---|---|',
      f'| as-is | data/r2/base_pl4.tsv（brew 版） | v1 {len(Dv)}・R6 {len(Dr)}（{yn(Dv == Dr)}） | DB949 v1 {len(DBv)}・R6 {len(DBr)}（{yn(DBv == DBr)}） | {nd_a} / {N} | {"合格" if ga else "不合格"} |',
      f'| 全文構成 | data/r3/base_det.modsec.tsv・base.modsec.tsv | v1 {len(Dfv)}・R6 {len(Dfr)}（{yn(Dfv == Dfr)}） | DBint v1 {len(DBIv)}・R6 {len(DBIr)}（{yn(DBIv == DBIr)}） | 検知 {nd_d} / {N}、介入の構成の発火 {nd_oi} / {N}、介入の有無 {nd_oint} / {N} | {"合格" if gf else "不合格"} |',
      '', f'### (b) ファイル（{len(cal)} 件。計画どおりの集合 P0 の 3 層から 20 件ずつと、v1 で R2 と R3 の t が違った {len(six)} 件）', '',
      '照らした欄: as-is = status・dropped_n・w と t の lost・loss・loss_block。全文構成 = status・dropped_n・t の lost・loss・loss_block・lost_block・n_D・n_DB。',
      '', '| 段 | 一致 | 不一致 | 除いた文の理由の区分が違う（参考、判定に使わない） | 判定 |', '|---|---|---|---|---|',
      f'| as-is（v1 = R2） | {na} | {len(cal) - na} | {cat_a} | {"合格" if fa else "不合格"} |',
      f'| 全文構成（v1 = R3） | {nf} | {len(cal) - nf} | {cat_f} | {"合格" if ff else "不合格"} |', '']
bad = [(j, 'as-is', b) for j, b in res_a if b] + [(j, '全文構成', b) for j, b in res_f if b]
if bad: L += ['不一致の行（番号は一覧の中の順。名前は出さない）:', ''] + [f'- #{j} {s}: {", ".join(b)}' for j, s, b in bad] + ['']
btimes = '、'.join('PL%d %.0f 秒' % (p, (ts(b['t_end']) - ts(b['t_start'])).total_seconds()) for p, b in bs.items())
L += [f'- v1 で R2 の t と R3 の t が違った {len(six)} 件:R6 の as-is の t は v1 の R2 と同じ {six_r2} 件、R3 と同じ {six_r3} 件（R2 と同じなら、v1 の違いは手順（settle の違い）から来ていて、ビルドからではない）。', '',
      f'**較正の判定: {"合格（段 2 へ進む）" if ok_all else "不合格（止める）"}**', '',
      '## 時間（較正の実測）', '',
      f'- 基準: PL ごとに {btimes}（3 本の実行）。',
      f'- as-is: {len(A6)} 件、経過 {wall(list(A6.values())):.0f} 秒、1 件あたり {busy(list(A6.values())) / max(1, len(A6)):.1f} ワーカー秒（8 並列）。',
      f'- 全文構成: {len(F6)} 件、経過 {wall(list(F6.values())):.0f} 秒、1 件あたり {busy(list(F6.values())) / max(1, len(F6)):.1f} ワーカー秒（8 並列）。', '']
open(RES + '/r6_env.md', 'w').write('\n'.join(L) + '\n')
print(f'base asis {"OK" if ga else "NG"} (diff tests {nd_a}) | base full {"OK" if gf else "NG"} (det {nd_d}, on-int {nd_oint}) | files asis {na}/{len(cal)} full {nf}/{len(cal)} | six {len(six)}: =R2 {six_r2}, =R3 {six_r3}')
print(f'D pl1/2/4 = {bs[1]["n_D_asis"]}/{bs[2]["n_D_asis"]}/{bs[4]["n_D_asis"]}; asis {busy(list(A6.values())) / max(1, len(A6)):.1f} ws/file, full {busy(list(F6.values())) / max(1, len(F6)):.1f} ws/file')
print('CALIBRATION', 'PASS' if ok_all else 'FAIL')
sys.exit(0 if ok_all else 1)
