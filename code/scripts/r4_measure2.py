#!/usr/bin/env python3.10
"""R4 追加の集計その 2 (系統をそろえた損失・回帰テストの変換・R3 の実行時刻・再試行) -> results/r4_measure2.md。新しい測定なし。
表示は件数・数値・型の名前・CRS の規則 ID・状態・時刻だけ。ファイル名・パス・リポジトリ名・試験の入力の値は出さない。事後 (2026-11-29)。"""
import os, re, json, glob, subprocess, datetime, collections
from r3_lib import *
import ir as IRM
TODAY = '事後（2026-11-29）'
OUT = []
def w(*a): OUT.extend(a)
def table(head, rows):
    OUT.append('| ' + ' | '.join(head) + ' |'); OUT.append('|' + '---|' * len(head))
    for r in rows: OUT.append('| ' + ' | '.join(str(c) for c in r) + ' |')
    OUT.append('')
def P(x, d=1): return f'{100*x:.{d}f}%' if x == x else '-'
ROOT = os.path.abspath(HERE + '/..')
def git(*a, cwd=ROOT): return subprocess.run(['git'] + list(a), cwd=cwd, capture_output=True, text=True).stdout.strip()
def lineno(path, needle, last=False):
    r = None
    for i, l in enumerate(open(path, encoding='utf-8'), 1):
        if needle in l:
            if not last: return i
            r = i
    return r
LSD = {(x['repo'], x['path']): x for x in (json.loads(l) for l in open(D + '/loss.jsonl'))}
ALLM = {(x['repo'], x['path']): x for x in read_jsonl(R3 + '/all.modsec.jsonl')}
def okf(x, v): return x['status'] in OK_STATUS and bool(x.get(v)) and (v != 't' or bool(x.get('w')) or 'w' not in x)
w('# R4 追加の集計その 2: 系統をそろえた損失・回帰テストの変換・R3 の実行時刻・再試行 (自動生成: scripts/r4_measure2.py)', '',
  f'すべて{TODAY}の集計。既存の出力 (loss.jsonl、data/r3/*.jsonl、ir.jsonl、ログの時刻欄、git の履歴) だけを使い、新しい測定はしていない。表示は件数・数値・型の名前・CRS の規則 ID・状態・時刻だけ。', '')

# ===== 1 =====
w('## 1. 系統をそろえた損失 loss_eq (感度)', '',
  '定義: 各ファイル・各系統 f について loss_f = (失った要求の数 fam[f]) / (その系統の D の件数 D_f)。系統は loss.jsonl の fam と同じ (試験の規則 ID の上位 3 桁、r2_loss.py:84)。loss_eq = D > 0 の系統の loss_f の単純平均 (系統に重みをつけない)。loss は従来の値 (失った要求の総数 / |D|、要求に重みがある)。', '')
meta_rule = {m['idx']: str(m['rule'])[:3] for m in meta}
fam_D = collections.Counter(meta_rule[i] for i in DSET)
FAMS = sorted(fam_D); FAMS50 = [f for f in FAMS if fam_D[f] >= 50]
rules = IRM.crs_rules(); RPL = {}
for rid, (tags, _) in rules.items():
    pl = [int(m.group(1)) for t in tags for m in [re.match(r'paranoia-level/(\d)', t)] if m]; RPL[rid] = max(pl) if pl else 0
plc = collections.defaultdict(collections.Counter)
for i in DSET: plc[meta_rule[i]][RPL.get(meta[i]['rule'], -1)] += 1
w(f'### 1.1 系統の数と各系統の D の件数 ({TODAY}。集合 = D の {len(DSET)} 要求、分母 = 同数。系統の数 = {len(FAMS)} (D>0)、うち D ≥50 件の系統 = {len(FAMS50)}。PL = 試験の規則の paranoia-level タグ)', '')
table(['系統', 'D の件数', 'D 全体に占める割合', 'D ≥50', 'PL1', 'PL2', 'PL3', 'PL4', 'PL 不明'], [[f, fam_D[f], P(fam_D[f]/len(DSET)), '○' if f in FAMS50 else '', plc[f].get(1, 0), plc[f].get(2, 0), plc[f].get(3, 0), plc[f].get(4, 0), plc[f].get(0, 0) + plc[f].get(-1, 0)] for f in FAMS])
GROUP = {'R_WIDE', 'R_TAG_WIDE', 'R_TAG_HUGE', 'ENGINE:off', 'ENGINE:bodyoff'}
def sets_of(name):
    if name == 'plan_t': return {k: x for k, x in LSD.items() if okf(x, 't') and okf(x, 'w')}, 't'
    if name == 'plan_w': return {k: x for k, x in LSD.items() if okf(x, 't') and okf(x, 'w')}, 'w'
    return {k: x for k, x in ALLM.items() if x['status'] in OK_STATUS and x.get('t')}, 't'
def eq(x, v, fams): return float(np.mean([x[v]['fam'].get(f, 0) / fam_D[f] for f in fams]))
def stats(keys, vals, grp):
    a = np.array(vals); n = len(a); big = a >= .05
    g = np.array([grp[k] for k in keys]); has = g.sum()
    return [n, P(float(np.median(a)), 2), P(float(np.percentile(a, 75)), 2), P(float(np.percentile(a, 90)), 2), P(float((a >= .01).mean())), P(float(big.mean())), P(float((a >= .2).mean())), P(float((a == 0).mean())),
            f'{int(has)}', P(float(big[g].mean())) if has else '-', P(float(big[~g].mean())) if (~g).sum() else '-', P(float(g[big].mean())) if big.sum() else '-']
HEAD = ['指標', 'n', '中央値', '75%', '90%', '≥1%', '≥5%', '≥20%', '=0', '広い削除/Off を持つ n', '持つうち ≥5%', '持たないうち ≥5%', '≥5% のうち持つ割合']
n_ = 0
for name, lab in (('plan_t', '計画どおりの集合 (loss.jsonl で t と w が読めた P0 の 817。P1 は同条件の P1) の変種 t'), ('plan_w', '同じ集合の変種 w (原文のまま)'), ('all_t', '全文構成の集合 (R3 の all.modsec、読めたファイル。変種 t)')):
    ds, v = sets_of(name)
    for S in ('P0', 'P1'):
        keys = [k for k in ds if S in ds[k]['sets']]
        grp = {k: bool(IRD[k]['labels'] & GROUP) for k in keys}
        n_ += 1
        w(f'### 1.{n_+1} {lab}、{S} ({TODAY}。集合 = {S} で {len(keys)} ファイル、分母 = {len(keys)}。「広い削除/Off を持つ」= R_WIDE・R_TAG_WIDE・R_TAG_HUGE・ENGINE:off・ENGINE:bodyoff のいずれかを持つファイル (r4_dist §3.1 と同じ定義)。行 loss_eq14 = {len(FAMS)} 系統の平均、loss_eq7 = D ≥50 の {len(FAMS50)} 系統だけの平均)', '')
        L = [ds[k][v]['loss'] for k in keys]; E14 = [eq(ds[k], v, FAMS) for k in keys]; E7 = [eq(ds[k], v, FAMS50) for k in keys]
        rows = [['loss (従来)'] + stats(keys, L, grp), [f'loss_eq{len(FAMS)}'] + stats(keys, E14, grp), [f'loss_eq{len(FAMS50)}'] + stats(keys, E7, grp)]
        table(HEAD, rows)
        w(f'Spearman (同順位は平均順位): loss と loss_eq{len(FAMS)} = {spearman(L, E14):.3f}、loss と loss_eq{len(FAMS50)} = {spearman(L, E7):.3f}。', '')
w('注: 全文構成の集合は R3 の all.modsec.jsonl (ModSecurity、変種 t) で、loss.jsonl と同じ fam の定義 (r3_run.py:249) を持つ。評価に使った 958・960 の別は、R3 の報告での Coraza の一致の集合に由来し、ここでは ModSecurity で t が読めたファイルの全数を使っている。', '')

# ===== 2 =====
WB = os.environ.get('CONVERSION_REPO_DIR', os.path.join(ROOT, '..', 'conversion')); src = WB + '/scripts/r2_tests.py'
w('## 2. 回帰テストの変換の決まり', '')
w(f'### 2.1 変換の内容 ({TODAY}。コードだけを読んだ。対象 = 変換スクリプト scripts/r2_tests.py {sum(1 for _ in open(src))} 行。試験の入力の値は読んでいない)', '')
L_ENC = lineno(src, 'if "encoded_request" in i'); L_BODY = lineno(src, 'body = (d or'); L_CL = lineno(src, 'not in names')
log = git('log', '--format=%h %ad %s', '--date=iso', '--', 'scripts/r2_tests.py', cwd=WB).split('\n')
w(f'- git: {log[0]} (そのファイルの変更履歴は {len(log)} 件。変換スクリプトの git log)。', '',
  f'- 入力: CRS 4.18.0 の tests/regression/tests/REQUEST-9*/*.yaml を名前順に読む (r2_tests.py:{lineno(src, "glob.glob")})。試験 (tests) ごと・段 (stages) ごとに 1 要求を作る (:{lineno(src, "for si, st")})。',
  f'- 変換 (3 通り、:{L_ENC}-{L_BODY}): (a) `input.encoded_request` があれば base64 を戻し、CRLF 空行で頭部と本体に分けて、要求行 (メソッド・URI・版)・ヘッダ・本体にする。(b) `input.raw_request` があれば同様に分ける (文字列は latin1・置換で bytes にする)。(c) どちらもなければ `method` (既定 GET)、`uri` (既定 /)、`version` (既定 HTTP/1.1)、`headers` (辞書)、`data` (文字列、または文字列の列を連結) を使う。',
  f'- 補う欄: 本体があり Content-Length も Transfer-Encoding もなければ Content-Length を足す (:{L_CL})。出力は 1 要求 1 行の TSV (メソッド, URI, 版, ヘッダ, 本体 — URI・ヘッダ・本体は base64) と、tests_meta.jsonl (idx, rule, file, test, stage, expect, no_expect)。',
  f'- 変換しない欄 (コード中に参照がない): `input` の method・uri・version・headers・data・encoded_request・raw_request 以外の欄 (たとえば port・dest_addr・protocol・encoding・save_cookie など。CRS の試験の形式にある欄のうちどれが実際に使われているかは入力を読まないと数えられないので、有無は確認していない)。期待のうち `output.log.expect_ids` と `no_expect_ids` だけを取り、`output.status` などの応答側の期待・`log.match_regex` は取らない。',
  f'- 捨てる条件: 変換中に例外が出た段は数えて飛ばす (:{lineno(src, "except Exception")}、件数は標準出力にだけ出て、保存されていない)。それ以外は、期待規則がない段 (expect が空) も含めて全段を残す (期待の有無は meta で後から分ける)。tests_meta.jsonl は 3,967 行で、R2 の測定の全要求と一致する。', '')
w(f'### 2.2 D から外れた 1,008 件の理由の候補 ({TODAY}。断定しない。コードから言える範囲)', '',
  '先に分かっていること (results/r4_measure.md §1.2): 外れた 1,008 件はすべて期待規則が 1 つで、その規則が基準で発火しない。欠けた規則の phase は 2 が 1,005、1 が 3。ファミリは 942 が 607、932 が 186、941 が 74、933 が 52、944 が 51。949110 は 99.4% で発火している。そのうえで、変換のコードから候補になるもの:', '',
  '1. 文字の変換: 文字列の入力 (YAML の `data`・`uri`・`raw_request`) を latin1 で、変換できない文字を `?` に置き換える (:9、:35、:38-42)。latin1 に入らない文字を使う試験は入力が変わり、期待規則が出ない可能性がある (どの試験かは入力を読まないと分からない)。',
  '2. 頭部と本体の区切り: `raw_request`・`encoded_request` は CRLF 2 回で区切る (:13)。改行が LF だけの入力は本体が空になり、本体を見る規則 (phase 2 のもの) が発火しない可能性がある。',
  '3. 使わない欄: 上の「変換しない欄」のうち、要求の構成に効くもの (版・ポート・本体の符号化など) があれば、基準で試験の意図と違う要求になる。コードに参照がないことだけが言える。',
  '4. 本体の扱い: Content-Length を足すのは Content-Type の有無を見ず (:46-47)、本体の解析 (URL エンコード・JSON・XML・マルチパート) はドライバとエンジンの側で決まる。phase 2 の規則が欠けている点とは整合するが、この変換のコードだけでは原因を決められない。',
  '5. 段の独立: 複数の段を持つ試験 (たとえばクッキーを引き継ぐ段) も、1 段 1 要求を独立に流す (:29)。段をまたぐ状態を前提にした試験は、期待規則が出ない可能性がある。',
  '6. エンジン側の差: 欠けた規則はほぼ phase 2 の規則なので、ModSecurity v3 (libmodsecurity 3.0.17) の実装差・基準の設定 (PL4・DetectionOnly・検出閾値) も候補になる。要求の変換だけでは切り分けられず、同じ要求を別のエンジンで流す (新しい測定) ことが要る。',
  '7. 選び方: 「D = 期待規則がすべて基準で発火する試験」という定義自体が、この 1,008 件を分母から外す選択になっている (r2_loss.py:18)。外れた件数に偏りがある (942 が 607) ので、系統別の損失は D の系統構成に依存する (1 の loss_eq はこれへの感度)。', '')

# ===== 3 =====
w('## 3. R3 の各段の実行の時刻と、計画の commit との前後', '')
def ts(p):
    s = os.stat(p); return datetime.datetime.fromtimestamp(s.st_mtime), datetime.datetime.fromtimestamp(s.st_birthtime)
def fmt(d): return d.strftime('%m-%d %H:%M:%S')
def gtime(h): return datetime.datetime.fromisoformat(git('show', '-s', '--format=%ad', '--date=format:%Y-%m-%d %H:%M:%S', h).replace(' ', 'T'))
PLAN = gtime('9d9dedd'); STATE = gtime('4bbca2e')
hd = [l for l in open(ROOT + '/docs/plan.md', encoding='utf-8') if l.startswith('# R3 (')][0]
mt = re.search(r'測る前に固定: (\d{4})-(\d\d)-(\d\d)', hd); HEADD = datetime.date(int(mt[1]), int(mt[2]), int(mt[3]))
w(f'### 3.1 比べる時刻 ({TODAY})', '')
table(['基準', '時刻', '出どころ'], [
    ['docs/plan.md の R3 節を初めて入れた commit', f'{PLAN} (9d9dedd)', 'git log -S"R3 (" -- docs/plan.md の最古'],
    ['進捗の記録ファイルの「R3 節 (測る前に固定)」の commit', f'{STATE} (4bbca2e)', 'git log -S"R3 節 (測る前に固定)" -- <進捗の記録ファイル>'],
    ['R3 節の見出しの日付', f'{HEADD} (日付だけ。時刻なし)', '見出し "測る前に固定: ' + str(HEADD) + '"'],
    ['4bbca2e の時点の docs/plan.md に R3 節があるか', 'ある' if '# R3 (' in git('show', '4bbca2e:docs/plan.md') else '無い (見出し "# R3 (" の一致 0 件)', 'git show 4bbca2e:docs/plan.md'],
    ['現在の docs/plan.md の更新時刻 (作業ツリー)', fmt(ts(ROOT + '/docs/plan.md')[0]), 'ファイルの更新時刻。9d9dedd との差分: ' + ('なし (内容は 9d9dedd と同じ)' if not git('diff', '9d9dedd', '--', 'docs/plan.md') else 'あり') + '。9d9dedd 以後の docs/plan.md の commit: ' + str(len([x for x in git('log', '--format=%h', '9d9dedd..HEAD', '--', 'docs/plan.md').split() if x])) + ' 件'],
])
w('出力の各行 (jsonl) には時刻の欄がない (キー名: sets, n_units, dropped, dropped_n, status, t または locs など)。ログ (log.*) は進捗の数字と標準エラーだけで、時刻の欄を探した結果を下の表に示す。使えるのは (a) 出力・ログの最終更新時刻 (b) 出力ファイルの作成時刻 (c) 実行系スクリプトと STATE の commit 時刻だけである。出力ファイルは作成時刻 = 最終更新時刻 (書き直されたか、最後に作り直された) なので、「最初の記録の時刻」は取れない。', '')
rows = []
STAGES = [('基準 base (ModSecurity)', 'base.modsec.tsv'), ('基準 base_det (ModSecurity)', 'base_det.modsec.tsv'), ('基準 base (Coraza)', 'base.coraza.tsv'), ('基準 base_det (Coraza)', 'base_det.coraza.tsv'), ('ペイロードの表 pool', 'pool.jsonl'),
          ('locbase.modsec', 'locbase.modsec.jsonl'), ('locbase.coraza', 'locbase.coraza.jsonl'), ('FP 削減 fp_files (S4)', 'fp_files.jsonl'),
          ('all.modsec (現行)', 'all.modsec.jsonl'), ('tgt.modsec (現行)', 'tgt.modsec.jsonl'), ('tgt.coraza (現行)', 'tgt.coraza.jsonl'), ('all.coraza (現行)', 'all.coraza.jsonl'), ('fp_files_loc (S4 場所別)', 'fp_files_loc.jsonl'),
          ('旧版: ctl 名の大小の誤り tgt.coraza', 'old_ctlcase/tgt.coraza.jsonl'), ('旧版: ctl 名の大小の誤り all.coraza', 'old_ctlcase/all.coraza.jsonl'), ('旧版: Coraza run_fail 行 tgt', 'old_runfail/tgt.coraza.jsonl'), ('旧版: Coraza run_fail 行 all', 'old_runfail/all.coraza.jsonl')]
def rel(t): return ('前' if t < STATE else '後') + ' / ' + ('前' if t < PLAN else '後') + ' / ' + ('前' if t.date() < HEADD else '同日以降' if t.date() == HEADD else '後')
for lab, fn in STAGES:
    m, b = ts(R3 + '/' + fn); rows.append([lab, f'{fmt(b)}', f'{fmt(m)}', rel(m)])
w(f'### 3.2 出力ファイルの時刻と、3 つの基準との前後 ({TODAY}。集合 = data/r3 の出力ファイル。「前後」は最終更新時刻が 4bbca2e / 9d9dedd / 見出しの日付 {HEADD} より 前か後か)', '')
table(['段', '作成時刻', '最終更新時刻', '最終更新: 4bbca2e より / 9d9dedd より / 見出しの日付より'], rows)
lrows = []
for lab, fn in (('log.base.modsec', 'log.base.modsec'), ('log.base.coraza', 'log.base.coraza'), ('log.tgt.modsec', 'log.tgt.modsec'), ('log.tgt.coraza', 'log.tgt.coraza'), ('log.all.modsec', 'log.all.modsec'), ('log.all.coraza', 'log.all.coraza'), ('old_ctlcase/log.tgt.coraza', 'old_ctlcase/log.tgt.coraza'), ('old_ctlcase/log.all.coraza', 'old_ctlcase/log.all.coraza')):
    txt = open(R3 + '/' + fn, errors='replace').read(); f = re.findall(r'\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d', txt); m, b = ts(R3 + '/' + fn)
    lrows.append([lab, len(txt.split('\n')) - 1, len(f), f'{f[0]} 〜 {f[-1]}' if f else '時刻の欄なし', fmt(m)])
w('### 3.3 ログの時刻欄', '')
table(['ログ', '行数', '時刻らしい欄の数', '欄の最初〜最後', 'ログの最終更新'], lrows)
cs = []
for lab, paths in (('実行系 r3_run.py', ['scripts/r3_run.py']), ('実行系 r3_common.py・r3_pool.py・r3_base.sh・ドライバ', ['scripts/r3_common.py', 'scripts/r3_pool.py', 'scripts/r3_base.sh']), ('測り直し r3_fix.sh・r3_fix2.sh', ['scripts/r3_fix.sh', 'scripts/r3_fix2.sh']), ('報告系 r3_lib.py・r3_report.py', ['scripts/r3_lib.py', 'scripts/r3_report.py'])):
    for l in git('log', '--reverse', '--format=%h %ad %s', '--date=format:%m-%d %H:%M:%S', '--', *paths).split('\n'):
        if l: h_, d_, t_, sub_ = l.split(' ', 3); cs.append([lab, h_, d_ + ' ' + t_, sub_[:70]])
w('### 3.4 実行系・報告系スクリプトの commit 時刻 (git log。同じ commit が複数行に出ることがある)', '')
table(['種類', 'commit', '時刻', '題'], cs)
w('### 3.5 どの段のどの部分が、どの基準より前に走ったか (3.2〜3.4 からの読み。断定できる範囲)', '',
  f'- 4bbca2e ({STATE}) より前に完了: 基準の発火表 base・base_det (06:34〜06:41)、ペイロードの表 pool (06:43)、locbase.modsec (07:08)・locbase.coraza (07:17)、S4 の fp_files (10:37)。これらは plan の R3 節が commit された 9d9dedd ({PLAN}) より前に走った。',
  f'- 旧版 (ctl 名の大小の誤り、無効として集計に使っていない): tgt.coraza は 10-04 07:23、all.coraza は 10-04 16:17。どちらも 9d9dedd より前。現行の tgt.coraza・all.coraza は 10-05 に作り直したもの (最終更新 03:45〜04:17、9d9dedd より後)。',
  f'- all.modsec (現行): 最終更新 10-04 16:32:37 で、4bbca2e より後・9d9dedd より前。つまり ModSecurity の全文構成の測定は plan の commit より前に完了している。',
  f'- tgt.modsec (現行): 最終更新 10-05 01:28:36 で、9d9dedd より後。4bbca2e の STATE には「tgt.modsec 実行中: 88/388 書き出し済み」とあり、残り (STATE の確定の記述では欠け 21 件を測り直し) は 9d9dedd の後に走った。行ごとの時刻がないので、388 行のうちどの行がどちらの側かは出力から取れない (STATE の 88 行は 4bbca2e の前、少なくとも 21 件は 9d9dedd より後)。',
  f'- Coraza の run_fail 再実行 (old_runfail、10-05 02:06) と tgt・all の作り直しは、すべて 9d9dedd より後。',
  f'- 重要な限定: 4bbca2e の時点の docs/plan.md に R3 節はない。STATE の「R3 節 (測る前に固定)」は 4bbca2e の文言だが、plan.md の R3 節が commit に入ったのは 9d9dedd (10-05 00:28) で、その時点で上の base・locbase・all.modsec・旧版はすでに走り終えていた。R3 節の見出しは "測る前に固定: 2026-10-04" で日付だけを持つ。R3 節を書いた時刻が測定の前だったことを直接示す git の記録はない。参考になるのは作業ツリーの docs/plan.md の更新時刻 (3.1 の表。内容は 9d9dedd と同じ): この時刻が 10-04 06:37 なら、R3 節の最後の書き込みは base (06:34) の後・base_det (06:41)・pool・locbase・tgt・all の前になる。ただし更新時刻はコピー・同期・復元で変わるので、固定の証拠としては弱い (この確認はファイルの時刻だけで、内容の版は残っていない)。', '')

# ===== 4 =====
w('## 4. 再試行の上限', '')
def ret_rows():
    rows = []
    for lab, p, cap_src in (('R2 loss.jsonl (ModSecurity)', D + '/loss.jsonl', 'r2_loss.py'), ('R3 tgt.modsec', R3 + '/tgt.modsec.jsonl', 'r3_run.py'), ('R3 all.modsec', R3 + '/all.modsec.jsonl', 'r3_run.py'), ('R3 tgt.coraza', R3 + '/tgt.coraza.jsonl', 'r3_run.py'), ('R3 all.coraza', R3 + '/all.coraza.jsonl', 'r3_run.py')):
        r = read_jsonl(p); ok = [x for x in r if x['status'] in OK_STATUS]
        big = [x for x in ok if x.get('dropped_n', 0) > 30]
        unl = [x for x in r if x['status'] == 'unloadable']
        rows.append([lab, len(r), len(ok), max((x.get('dropped_n', 0) for x in ok), default=0), len(big), len(unl), sum(1 for x in unl if x.get('dropped_n', 0) >= 30), f"{sum(1 for x in r if 'dropped_n' in x)} / {len(r)} 行"])
    return rows
w(f'### 4.1 「30 回を超えて初めて読めたファイル」の数 ({TODAY}。集合 = 各出力の全行、分母 = 行数。再試行の回数そのものは出力に記録がなく、除いた文の数 dropped_n だけがある。1 回の再試行で除く文が 1 つなら 回数 = dropped_n)', '')
table(['出力', '行数', '読めた (asis + after_drop)', '読めたうち dropped_n の最大', '読めたうち dropped_n > 30', 'unloadable', 'unloadable のうち dropped_n ≥ 30', 'dropped_n の記録'], ret_rows())
for lab, p in (('R2 loss.jsonl', D + '/loss.jsonl'), ('R3 all.coraza', R3 + '/all.coraza.jsonl')):
    for x in read_jsonl(p):
        if x['status'] in OK_STATUS and x.get('dropped_n', 0) > 30:
            w(f'- {lab} の該当 1 件: 状態 {x["status"]}、変種 t の損失あり = {bool(x.get("t"))}、構成の文の数 {x["n_units"]}、除いた文 {x["dropped_n"]}、理由別 {dict(x["dropped"])}。')
w('')
s2 = ROOT + '/scripts/r2_loss.py'; s3 = ROOT + '/scripts/r3_run.py'
w('### 4.2 コードから言えること', '',
  f'- 上限は 60 回 (r2_loss.py:{lineno(s2, "for _ in range(60)")}、r3_run.py:{lineno(s3, "for _ in range(60)")})。計画の文は R2 が「最大 30 回」、R3 が 60 回 (docs/plan.md R2 §3・R3 S1) で、R2 のコードは計画の 30 でなく 60。',
  f'- R2 (r2_loss.py settle): 1 回の再試行で除く文は 1 つ (:{lineno(s2, "cur = [(kk, u) for kk, u in cur if kk != k]")})。上限の 60 回に達しても、最後の `return cur, dropped` (:{lineno(s2, "return cur, dropped", True)}) が、読めたかを確かめずに返す。60 回目まで除き続けた構成は、読めるかどうか未確認のまま after_drop として扱われうる。上の表の R2 の 1 件 (dropped_n = 60) がこれに当たる可能性がある。',
  f'- R3 (r3_run.py settle): 位置が特定できないとき、1 回の再試行で複数の文を除く (:{lineno(s3, "bad.append")})。このため dropped_n は再試行の回数より大きくなりうる。上限を使い切ると for-else の else 側 (:{lineno(s3, "unlocated")}) で、残りをすべて unlocated として除き、unloadable にする (読めたことにはしない)。',
  '- 結論: ModSecurity の R3 (tgt・all) は dropped_n の最大が 2 と 11 で、30 を超えて読めたファイルはない。Coraza の tgt も最大 9 で 0 件。**Coraza の all は 1 件が dropped_n = 107 (>30) で読めた状態になっており、「30 回を超えて初めて読めたファイルは 0 件」は Coraza の段では言えない**。ただし再試行の回数は記録がなく、複数の文を 1 回で除く経路 (R3 のコード) のため、107 の文が 60 回以内の少数回で除かれた可能性が高い (R3 のコードは上限を使い切ると unloadable にする)。回数 > 30 かどうかは出力から決められない (記録なし)。', '')
open(os.path.join(RES, 'r4_measure2.md'), 'w').write('\n'.join(OUT) + '\n'); print(len(OUT), 'lines')
