#!/usr/bin/env python3.10
"""R4 追加の集計 (エンジン・遮断・条件) -> results/r4_engine.md。新しい測定はしない (ModSecurity・Coraza は動かさない)。
使うもの: 既存の測定の出力 (data/loss.jsonl, data/r3/*.jsonl)、data/ir.jsonl (型・エンジンの値・scope・件数だけ。raw は表示しない)、
CRS 4.18.0 の規則定義 (id・phase だけ)、回帰テストの表 data/r2/tests_meta.jsonl (テスト ID と期待規則 ID だけ)。
表示するのは件数・数値・型の名前・CRS の規則 ID・状態の区分だけ。設定の原文・対象の鍵・パス・リポジトリ名は出さない。"""
import sys, os, re, json, glob, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from r3_lib import *          # IR (labels 付き), IRD, load_meta, read_jsonl, qs, pct, OK_STATUS, truth, R3, D, RES
import ir as IRM
import r2_loss as RL          # DSET, DB, BASE, meta (読み込みだけ。測定は動かさない)

POST = '事後（2026-11-29）'
L = []
def w(s=''): L.append(s)
def tab(h, rows):
    w('| ' + ' | '.join(h) + ' |'); w('|' + '---|' * len(h))
    for r in rows: w('| ' + ' | '.join(str(x) for x in r) + ' |')
    w()
def cap(title, setname, denom, variant, P):
    w(f'**{title}**  [{POST}｜集合: {setname}｜分母: {denom}｜変種: {variant}｜{P}]'); w()
def pc(a, b): return f'{100*a/b:.1f}%' if b else 'n/a'
def med(v): return f'{100*float(np.median(v)):.1f}%' if len(v) else 'n/a'
def qq(v): return ' / '.join(f'{100*x:.1f}' for x in qs(v)) if len(v) else 'n/a'
def sets(r, P): return P in r['sets']

# ---------------- 共通: 型・エンジンの組み合わせ ----------------
def eng_combo(r):
    return '+'.join(sorted({f"{x['sub']}/{x['phase']}" for x in r['recs'] if x['kind'] == 'engine'}))
def eng_subs(r): return {x['sub'] for x in r['recs'] if x['kind'] == 'engine'}
LOSS = {(r['repo'], r['path']): r for r in read_jsonl(D + '/loss.jsonl')}
AM = {(r['repo'], r['path']): r for r in read_jsonl(R3 + '/all.modsec.jsonl')}
AC = {(r['repo'], r['path']): r for r in read_jsonl(R3 + '/all.coraza.jsonl')}
TM = {(r['repo'], r['path']): r for r in read_jsonl(R3 + '/tgt.modsec.jsonl')}
TC = {(r['repo'], r['path']): r for r in read_jsonl(R3 + '/tgt.coraza.jsonl')}
KEY = lambda r: (r['repo'], r['path'])
ENG_T = 1997 / 2261
w('# R4 追加の集計: エンジンの切替・遮断・条件 (r4_engine)')
w()
w('作成: 2026-11-29。scripts/r4_engine.py が生成する。新しい測定はしていない (ModSecurity も Coraza も動かしていない)。')
w('使った入力: data/loss.jsonl、data/r3/{all,tgt}.{modsec,coraza}.jsonl (測定の出力の件数・数値・状態の区分だけ)、data/ir.jsonl (型・エンジンの値・scope・指令の種類・件数だけ。原文・対象の鍵・パス・リポジトリ名は出していない)、CRS 4.18.0 の規則定義 (id・phase だけ)、回帰テストの表 data/r2/tests_meta.jsonl (テスト ID と期待規則 ID だけ。入力は読んでいない)。')
w('すべて事後の集計 (測る前に固定した分析ではない)。表の見出しに集合・分母・変種 (t は ctl の除外を条件なしで当てた上限、w は条件を原文のまま評価)・P0 / P1 を書く。')
w()

# =============== 1. 264 件の phase ===============
w('## 1. 88.3% で残る 264 件の期待規則の phase'); w()
phase = {}
for f in sorted(glob.glob(IRM.CRSDIR + '/*.conf')):
    for d, s, _ in IRM.statements(open(f, encoding='utf-8', errors='replace').read()):
        if d not in ('secrule', 'secaction'): continue
        m = re.search(r'\bid:(\d+)', s)
        if not m: continue
        p = re.search(r'\bphase:(\w+)', s)
        pv = {'request': '2', 'response': '4', 'logging': '5'}.get(p.group(1), p.group(1)) if p else '?'
        phase[int(m.group(1))] = pv
meta = RL.meta; DSET = RL.DSET
w(f'CRS 4.18.0 の規則定義 (data/crs/coreruleset-4.18.0/rules/*.conf) から id と phase だけを引いた (scripts/ir.py L4・L19・L47 の statements() を使用)。規則 {len(phase)} 本。期待規則 ID は data/r2/tests_meta.jsonl の expect 欄 (scripts/r2_loss.py L9・L17・L18 の D = 期待規則がすべて基準で発火するテスト、|D| = {len(DSET)})。')
w()
# 88.3% ちょうどの 42 ファイルの fam (全部同一か確認)
fams = collections.Counter(); n88 = []
for k, r in LOSS.items():
    t = r.get('t')
    if t and abs(t['loss'] - ENG_T) < 1e-9 and sets(r, 'P0'):
        n88.append(k); fams[json.dumps(t['fam'], sort_keys=True)] += 1
lostfam = json.loads(fams.most_common(1)[0][0])
dfam = collections.Counter(str(meta[i]['rule'])[:3] for i in DSET)
def tphase(i): return tuple(sorted({phase.get(x, '?') for x in meta[i]['expect']}))
p1fam = collections.Counter(str(meta[i]['rule'])[:3] for i in DSET if tphase(i) == ('1',))
cat = collections.Counter(tphase(i) for i in DSET)
cap('表 1a: D の各テストの期待規則の phase (全 D)', 'D (t が測れる回帰テスト)', f'{len(DSET)} テスト', '基準 (DetectionOnly)', 'P0・P1 共通')
tab(['期待規則の phase', 'テスト数', '割合'], [(('+'.join(k)), v, pc(v, len(DSET))) for k, v in sorted(cat.items(), key=lambda x: -x[1])])
rows = []; tot = [0, 0, 0, 0]; allmatch = True
for f in sorted(dfam):
    ret = dfam[f] - lostfam.get(f, 0); mt = (ret == p1fam.get(f, 0)); allmatch &= mt
    rows.append((f, dfam[f], lostfam.get(f, 0), ret, p1fam.get(f, 0), 'はい' if mt else 'いいえ'))
    tot[0] += dfam[f]; tot[1] += lostfam.get(f, 0); tot[2] += ret; tot[3] += p1fam.get(f, 0)
rows.append(('合計', *tot, 'はい' if allmatch else 'いいえ'))
cap('表 1b: 規則ファミリ (テストのある規則の上 3 桁) ごとの D・失われた数・残った数と、phase 1 だけを期待するテスト数', '損失がちょうど 0.8832 (= 1,997 / 2,261) の P0 の 42 ファイル。fam が全 42 ファイルで同一か: ' + ('同一' if len(fams) == 1 else f'同一でない ({len(fams)} 通り)'), '残った数 = D − 失われた数 (loss.jsonl の t.fam)', 't', 'P0')
tab(['ファミリ', 'D のテスト数', '失われた数 (42 ファイル共通)', '残った数', 'phase 1 だけを期待するテスト数', '残った数 = phase 1 だけ'], rows)
w('読み方: 失われたテストは loss.jsonl にファミリ別の件数でしか残っていない (テストごとの発火集合は保存されていない)。そのため、残った 264 件が具体的にどのテストかは直接は出せない。上の表は、ファミリごとの「残った数」が「phase 1 だけを期待するテストの数」と一致するかを見たもので、' + ('全ファミリで一致する (残った 264 件は、期待規則がすべて phase 1 のテストと件数の上で一致する。ファミリ別の件数の一致であり、テスト単位の同定ではない)。' if allmatch else '一致しないファミリがある (上の表の「いいえ」の行)。'))
w()
# phase 1 のテストが全部残るか: 残った合計 vs phase 1 全体
w(f'補足: phase 1 だけを期待するテストは全 D で {sum(p1fam.values())} 件。残った数の合計は {tot[2]} 件。')
w()
w('根拠 (コード): ファイルの全規則を落とす書き方ではなく、runtime の ctl:ruleEngine=Off・ctl:requestBodyAccess=Off を phase:1 の SecAction に置き換えて CRS の前に置く (scripts/r2_loss.py L29〜L31、L34〜L41)。検査器は libmodsecurity 3.0.17 (drivers/modsecr_i/main.cc L66〜L72 の processConnection → processURI → processRequestHeaders → processRequestBody)。')
w()

# =============== 2. 25 件と bodyoff の重なり ===============
w('## 2. 全文構成で「ModSecurity で ≥5%、Coraza で <5%」の件数と bodyoff の重なり'); w()
def pairs(P, excl_crash):
    out = []
    for k, am in AM.items():
        ir = IRD.get(k)
        if not ir or not sets(ir, P): continue
        ac = AC.get(k)
        if not ac or 't' not in am or 't' not in ac: continue
        if am['status'] not in OK_STATUS or ac.get('status') not in OK_STATUS: continue
        if excl_crash and ac.get('n_crash'): continue
        out.append((k, ir, am['t']['loss'], ac['t']['loss']))
    return out
for P in ('P0', 'P1'):
    for excl in (False, True):
        pr = pairs(P, excl); n = len(pr)
        a = [(m >= .05, c >= .05) for _, _, m, c in pr]
        x = sum(1 for u, v in a if u and not v); y = sum(1 for u, v in a if v and not u)
        sel = [(k, ir) for (k, ir, m, c) in pr if m >= .05 and c < .05]
        ov = lambda f: sum(1 for k, ir in sel if f(ir))
        if P == 'P0' or True:
            cap(f'表 2a: ModSecurity ≥5% かつ Coraza <5% のファイルと、エンジン指令の重なり ({"Coraza の run-time failure を含む" if not excl else "Coraza の run-time failure のあるファイルを除く"})', '両エンジンで全文構成が読めたファイル', f'{n} ファイル', 't (全文構成)', P)
            tab(['項目', '件数'], [
                ('ModSecurity ≥5% かつ Coraza <5%', x), ('Coraza ≥5% かつ ModSecurity <5%', y),
                ('ModSecurity ≥5%', sum(1 for u, v in a if u)), ('Coraza ≥5%', sum(1 for u, v in a if v)),
                ('「ModSec ≥5%・Coraza <5%」のうち bodyoff (RequestBodyAccess Off、static か runtime) を持つ', ov(lambda ir: 'bodyoff' in eng_subs(ir))),
                ('  うち runtime の bodyoff を持つ', ov(lambda ir: any(r['kind'] == 'engine' and r['sub'] == 'bodyoff' and r['phase'] == 'runtime' for r in ir['recs']))),
                ('「同」のうち Off (ruleEngine Off、static か runtime) を持つ', ov(lambda ir: 'off' in eng_subs(ir))),
                ('「同」のうち DetectionOnly を持つ', ov(lambda ir: 'detectiononly' in eng_subs(ir))),
                ('「同」のうち ENGINE レコードを 1 つでも持つ', ov(lambda ir: bool(eng_subs(ir)))),
                ('「同」のうち ENGINE も持たない', ov(lambda ir: not eng_subs(ir))),
                ('「同」のうち ModSecurity の損失がちょうど 0.8832 (1,997 / 2,261)', sum(1 for (k, ir, m, c) in pr if m >= .05 and c < .05 and abs(m - ENG_T) < 1e-9)),
            ])
w('読み取り: 「ModSecurity ≥5% かつ Coraza <5%」の 25 件 (P0、Coraza の run-time failure を含む 949 件の集合) は、ENGINE レコードを 1 つも持たない。bodyoff・Off・DetectionOnly のいずれとも重ならない (重なり 0)。bodyoff の 27 件との重なりは成り立たない。25 は Coraza の run-time failure を除く 895 件の集合では 18 件。')
w()
# 表 2b: エンジン指令の群ごとの両エンジンの損失 (run-time failure を除いた集合)
for P in ('P0', 'P1'):
    pr = pairs(P, True)
    def grp(ir):
        s = eng_subs(ir); rts = {(x['sub'], x['phase']) for x in ir['recs'] if x['kind'] == 'engine'}
        if 'bodyoff' in s:
            ph = {p for sb, p in rts if sb == 'bodyoff'}
            return 'bodyoff を含む (' + '+'.join(sorted(ph)) + ')'
        if 'off' in s: return 'Off を含む (bodyoff なし)'
        if 'detectiononly' in s: return 'DetectionOnly のみ'
        return 'ENGINE なし'
    G = collections.defaultdict(list)
    for k, ir, m, c in pr: G[grp(ir)].append((m, c))
    rows = []
    for g in sorted(G, key=lambda g: (g == 'ENGINE なし', g)):
        v = G[g]; mm = [m for m, _ in v]; cc = [c for _, c in v]
        rows.append((g, len(v), pc(sum(1 for m in mm if m >= .05), len(v)), pc(sum(1 for c in cc if c >= .05), len(v)), med(mm), med(cc), pc(sum(1 for m, c in v if abs(m - c) < .01), len(v))))
    cap('表 2b: エンジン指令の群ごとの全文構成の損失 loss(t)', '両エンジンで読め、Coraza の run-time failure がないファイル', f'{len(pr)} ファイル', 't (全文構成)', P)
    tab(['群', 'n', 'ModSecurity ≥5%', 'Coraza ≥5%', 'ModSecurity 中央値', 'Coraza 中央値', '両エンジンの差が 1pt 未満'], rows)

w('読み取り (表 2b、事後): ruleEngine Off を含むファイルは両エンジンとも ≥5% が 98.8% で、損失の大きさも近い (中央値 89.5% 対 92.7%)。bodyoff を含むファイルは両エンジンとも ≥5% が 100% だが、損失の大きさは違う (runtime の bodyoff: ModSecurity 88.3%、Coraza 56.9%。両エンジンの差が 1pt 未満のファイルは 9.1%)。bodyoff の「88.3% で同じ入力が残る」値は ModSecurity (libmodsecurity 3.0.17) での値で、Coraza では同じ値にならない。これはエンジン実装の性質である疑いと合う (原因の切り分けは新しい測定が要る)。')
w()
# =============== 3. 42 件の w ===============
w('## 3. 損失がちょうど 88.3% の 42 ファイルの w'); w()
for P in ('P0', 'P1'):
    sel = [r for r in LOSS.values() if sets(r, P) and r.get('t') and abs(r['t']['loss'] - ENG_T) < 1e-9]
    ws = [r['w']['loss'] if r.get('w') else None for r in sel]
    wv = [x for x in ws if x is not None]
    cap('表 3: 損失がちょうど 0.8832 (t) のファイルの w (原文の条件を評価した損失)', f'{P} の loss.jsonl で t の損失 = 1,997 / 2,261 のファイル', f'{len(sel)} ファイル (w が測れた {len(wv)})', 'w と t', P)
    tab(['項目', '件数'], [
        ('w = 0 ちょうど', sum(1 for x in wv if x == 0)), ('0 < w < 5%', sum(1 for x in wv if 0 < x < .05)), ('w ≥ 5%', sum(1 for x in wv if x >= .05)),
        ('w = t (0.8832)', sum(1 for x in wv if abs(x - ENG_T) < 1e-9)), ('w が測れない (run_fail など)', len(ws) - len(wv)),
        ('w の分位点 0/25/50/75/90/100 (%)', qq(wv)),
        ('runtime の ENGINE レコードだけを持つ (static の ENGINE なし)', sum(1 for r in sel if all(x['phase'] == 'runtime' for x in IRD[KEY(r)]['recs'] if x['kind'] == 'engine') and eng_subs(IRD[KEY(r)]))),
    ])
    allw = [r for r in LOSS.values() if sets(r, P) and r.get('t') and r.get('w')]
    w(f'参考: {P} で t と w の両方が測れたファイル {len(allw)} 件のうち w ≥5% は {sum(1 for r in allw if r["w"]["loss"] >= .05)} 件 ({pc(sum(1 for r in allw if r["w"]["loss"] >= .05), len(allw))})。t ≥5% は {sum(1 for r in allw if r["t"]["loss"] >= .05)} 件 ({pc(sum(1 for r in allw if r["t"]["loss"] >= .05), len(allw))})。')
    w()

# =============== 4. 遮断の測り方 ===============
w('## 4. 遮断を何で測っていたか'); w()
cap('表 4a: 遮断の量の測り方 (コードの行)', '段ごと', '段ごとに別 (下の分母を参照)', '全段 t を主とする (R2 は w も)', 'P0・P1 共通')
tab(['段', '測っているもの', '根拠 (ファイル・行)'], [
    ('as-is の段 (loss_block)', '949110 の発火。基準は SecRuleEngine DetectionOnly (介入は起きない設定) で、基準で 949110 が発火する D のテスト (DB) のうち、949110 が発火しなくなった割合。介入は読んでいない', 'scripts/r2_loss.py L19 (DB = P のうち 949110 in BASE[i])、L83 (lb = DB のうち 949110 not in out[i])、L85 (loss_block)。出力の読み取りは L10〜L15 (ids だけ。-v なし、L77)。基準の設定は data/engine/base_pl4.conf L1 (SecRuleEngine DetectionOnly)'),
    ('載せ替えの段 (場所別の loss_block)', '介入の有無。検知は DetectionOnly の発火集合、遮断は SecRuleEngine On にして -v の "int" (介入) を読む。場所の基準で介入があったもの (blk) のうち、介入がなくなった割合', 'scripts/r3_run.py L47 (as_on)、L88〜L92 (det_on)、L125〜L129 (基準 blk = 介入あり)、L196〜L202 (lost_block・loss_block)。"int" の読み取り: scripts/r3_common.py L54〜L58。ドライバ: drivers/modsecr_i/main.cc の intervention 取得 (blocked)'),
    ('全文構成の段 (all の loss_block)', '介入の有無 (載せ替えと同じ)。基準 DB は SecRuleEngine On の基準実行で介入があった D のテスト', 'scripts/r3_run.py L95〜L99 (DBset = Dset のうち bo[i]["int"])、L242・L244〜L248 (lb = 介入なしの数、loss_block = lb / 評価できた DB)。基準の作り方: scripts/r3_base.sh L3・L7・L11 (base_on.conf = SecRuleEngine On、-v)'),
    ('G_blk (チェック器の真値)', '全文構成の介入の損失と、場所最大の介入の損失の大きい方', 'scripts/r3_lib.py L54〜L57 (blk = max(t.loss_block, tgt の maxb))。r3_linter_l3.py L12 に定義'),
    ('as_on の注意', 'SecRuleEngine On への置き換えは最初の 1 行だけ (count=1)。ファイル自身の static な SecRuleEngine は CRS の後に置かれ、置き換えられない', 'scripts/r3_run.py L47 (re.sub ... count=1)、L38〜L46 (static は CRS の後)'),
])
# 4b
def combo_rows(P, inc):
    rows = []; groups = collections.defaultdict(list)
    for k, ir in IRD.items():
        if not sets(ir, P) or not eng_subs(ir): continue
        groups[eng_combo(ir)].append(k)
    allk = [k for g in groups.values() for k in g]
    def rowof(name, ks):
        # R2 (loss.jsonl, t): 949110 発火で測った遮断損失
        ls = [LOSS[k]['t'] for k in ks if k in LOSS and LOSS[k].get('t')]
        det = [x['loss'] for x in ls]; lb = [x['loss_block'] for x in ls]
        # R3 all modsec: 介入で測った遮断損失
        ms = [AM[k]['t'] for k in ks if k in AM and AM[k].get('t') and AM[k]['status'] in OK_STATUS]
        ci = [AC[k]['t'] for k in ks if k in AC and AC[k].get('t') and AC[k]['status'] in OK_STATUS and not AC[k].get('n_crash')]
        return (name, len(ls), med(det), med(lb), pc(sum(1 for x in lb if x >= .5), len(lb)),
                len(ms), med([x['loss'] for x in ms]), med([x['loss_block'] for x in ms]), pc(sum(1 for x in ms if x['loss_block'] >= .5), len(ms)),
                len(ci), med([x['loss_block'] for x in ci]), pc(sum(1 for x in ci if x['loss_block'] >= .5), len(ci)))
    rows.append(rowof('ENGINE を持つ全ファイル', allk))
    for g in sorted(groups, key=lambda g: -len(groups[g])):
        if len(groups[g]) >= 3: rows.append(rowof('のみ: ' + g, groups[g]))
    return rows
w('全文構成の実行には介入の記録がある: data/r3/all.modsec.jsonl と all.coraza.jsonl の各行の t.loss_block・t.lost_block・t.n_DB は、SecRuleEngine On の実行の介入の有無から数えたファイル単位の集計値 (scripts/r3_run.py L242〜L248)。要求ごとの介入は保存されていない (保存されているのは基準の data/r3/base.{modsec,coraza}.tsv だけ)。したがって表 2 に介入で測った遮断損失の列は足せる (下の表 4b)。')
w()
H4 = ['ENGINE レコードの組み合わせ (値/指令の種類)', 'R2 n', 'R2 検知損失 loss(t) 中央値', 'R2 遮断損失 (949110 の発火) 中央値', 'R2 遮断 ≥50%',
      'R3 ModSec n', 'R3 検知損失 中央値', 'R3 遮断損失 (介入) 中央値', 'R3 遮断 (介入) ≥50%', 'R3 Coraza n (run-time failure 除く)', 'Coraza 遮断 (介入) 中央値', 'Coraza 遮断 (介入) ≥50%']
for P in ('P0', 'P1'):
    cap('表 4b: ENGINE の内訳に、介入で測った遮断損失を足した表 (「のみ」= そのファイルの ENGINE レコードが全部その組み合わせ。値はファイル全体の損失で、ENGINE 以外のレコードの影響を含む)',
        'R2 = loss.jsonl で t が測れたファイル、R3 = all.{modsec,coraza}.jsonl で読めたファイル (別の集合。並べて比べない)', 'n は各列の左端の数', 't', P)
    tab(H4, combo_rows(P, None))

w('読み取り (表 4b、事後): 静的な DetectionOnly の 55 ファイル (P0) は、949110 の発火で測ると遮断損失の中央値 0.0% (≥50% は 5.5%)、介入で測ると 100.0% (≥50% は 100%) で、測り方で向きが逆になる。基準は DetectionOnly なので、949110 の発火で測る方法では DetectionOnly のファイルは遮断を失わない。介入で測る方法では、ファイル自身の SecRuleEngine DetectionOnly が CRS の後に置かれて残る (as_on は最初の 1 行だけ置き換える) ため、介入がなくなる。「DetectionOnly は検知を失わず遮断だけを失う」は、介入で測った遮断損失 (R3) に基づく文であり、949110 の発火で測った loss_block (R2) からは出ない。runtime の DetectionOnly (10 ファイル) は R2 の検知損失の中央値が 54.6% で、同じファイルの他の ctl の影響を含む。Coraza の bodyoff の行は、介入で測った遮断損失の中央値が 24.9% (≥50% は 8.0%) で、ModSecurity の 100% と違う。')
w()
# =============== 5. 条件・置き場所 ===============
w('## 5. 条件・置き場所・検査器が送る要求'); w()
SET = {P: [r for r in IRD.values() if sets(r, P)] for P in ('P0', 'P1')}
# 5a
rows = []
for P in ('P0', 'P1'):
    fl = [r for r in SET[P] if any(x['scope'] == 'loc' for x in r['recs'])]
    nrec = sum(len(r['recs']) for r in SET[P]); nloc = sum(1 for r in SET[P] for x in r['recs'] if x['scope'] == 'loc')
    ms = [r for r in fl if KEY(r) in LOSS and LOSS[KEY(r)].get('w') and LOSS[KEY(r)].get('t')]
    rows.append((P, len([r for r in SET[P] if r['recs']]), len(fl), f'{nloc} / {nrec} ({pc(nloc, nrec)})', len(ms), sum(1 for r in ms if LOSS[KEY(r)]['w']['loss'] >= .05), sum(1 for r in ms if LOSS[KEY(r)]['t']['loss'] >= .05)))
cap('表 5a: scope=loc のレコード (Location・If などの囲みの中) を持つファイル', '除外レコードを 1 つ以上持つファイル', '列のとおり', 'w と t', 'P0・P1')
tab(['集合', 'レコードを持つファイル', 'scope=loc を持つファイル', 'scope=loc のレコード / 全レコード', 'うち w・t が測れたファイル', 'うち w ≥5%', 'うち t ≥5%'], rows)
w('根拠: scripts/ir.py L42 (loc = Location・LocationMatch・If・Files・Directory などの囲みの中)、L114 (scope = loc)。囲みは読み込み時に外れるので、loc のレコードは w でも全体に効く (build は raw を並べるだけ、scripts/r2_loss.py L28〜L41)。')
w()
# 5b 置き場所の逆
BEF = re.compile(r'before[-_ ]?crs', re.I); AFT = re.compile(r'after[-_ ]?crs', re.I)
rows = []
for P in ('P0', 'P1'):
    S = SET[P]; nb = [r for r in S if BEF.search(r['path']) and not AFT.search(r['path'])]; na = [r for r in S if AFT.search(r['path']) and not BEF.search(r['path'])]
    bad_b = [r for r in nb if any(x['phase'] == 'static' for x in r['recs'])]; bad_a = [r for r in na if any(x['phase'] == 'runtime' for x in r['recs'])]
    def ms(rs, v): return sum(1 for r in rs if KEY(r) in LOSS and LOSS[KEY(r)].get(v) and LOSS[KEY(r)][v]['loss'] >= .05)
    rows.append((P, len(nb), len(na), len(bad_b), len(bad_a), len(set(map(KEY, bad_b + bad_a))), sum(1 for r in bad_b + bad_a if KEY(r) in LOSS and LOSS[KEY(r)].get('t')), ms(bad_b + bad_a, 't'), ms(bad_b + bad_a, 'w')))
cap('表 5b: ファイル名のパターンと置き場所が逆のレコードを持つファイル (パスは表示しない。パターンに当てた件数だけ)', 'パスが before-crs / after-crs (大文字小文字・区切り -_空白 を問わない) に当たるファイル (両方に当たるものは除く)', '列のとおり', 't と w', 'P0・P1')
tab(['集合', 'BEFORE-CRS 名のファイル', 'AFTER-CRS 名のファイル', 'BEFORE 名で static のレコードを持つ', 'AFTER 名で runtime のレコードを持つ', '逆のレコードを持つファイル (合計)', 'うち t が測れた', 'うち t ≥5%', 'うち w ≥5%'], rows)
w('置き場所の定義 (検査器の側): runtime (SecRule の ctl) は CRS の前、static (SecRuleRemoveById・ByTag・ByMsg ほか) は CRS の後に置く (scripts/r2_loss.py L34〜L40、scripts/r3_run.py L38〜L46)。BEFORE-CRS 名のファイルの static な除外は、実際の配備では CRS の規則が定義される前に書かれる (ModSecurity では効かない・エラーになる書き方) が、検査器は CRS の後に置いて効かせる。AFTER-CRS 名のファイルの runtime の ctl は、実際は CRS の規則の後に書かれる (先に走る CRS の規則には効かない) が、検査器は CRS の前に置く。')
w()
# 5c ctl 以外の動作
BEH = {'setvar','block','allow','deny','drop','redirect','skipafter','skip','exec','initcol','setenv','status','proxy','pause','multimatch','expirevar','deprecatevar','setuid','setsid','setrsc','append','prepend','sanitisearg','sanitisematched','sanitiserequestheader','sanitiseresponseheader','sanitisematchedbytes','xmlns'}
UNREC = '(認識できない書式)'
META_ACT = {'id', 'phase', 'pass', 'nolog', 'log', 'auditlog', 'noauditlog', 'msg', 'tag', 'severity', 'rev', 'ver', 'maturity', 'accuracy', 't', 'chain', 'capture', 'logdata', 'ctl'}
rows = []; act_names = {}
for P in ('P0', 'P1'):
    nu = nrt = nbeh = nchain = nunrec = 0; fs = set(); fb = set(); cnt = collections.Counter(); n_ctl_other = 0
    for r in SET[P]:
        for u in r['units']:
            if u['mode'] != 'runtime': continue
            lines = u['raw'].split('\n')
            if not lines[0].lstrip().lower().startswith('secrule'): continue
            nrt += 1; fs.add(KEY(r)); beh = set()
            if len(lines) > 1: nchain += 1
            for ln in lines:
                tt = IRM.tokens(ln)
                if tt and tt[0].lower() == 'secrule' and len(tt) > 3:
                    for a in IRM.split_actions(tt[3]):
                        nm = re.sub(r'^[\\"\' ]+', '', re.split(r'[:=]', a, 1)[0].strip().lower())
                        if nm in META_ACT: continue
                        beh.add(nm if nm in BEH else UNREC)
            if beh - {UNREC}:
                nbeh += 1; fb.add(KEY(r))
                for a in beh - {UNREC}: cnt[a] += 1
            if UNREC in beh: nunrec += 1
    rows.append((P, nrt, len(fs), nchain, nbeh, len(fb), nunrec))
    act_names[P] = cnt
cap('表 5c: 変種 t が置き換えで落とす、ctl 以外の動作を持つ runtime の SecRule', 'runtime の ctl を持つ SecRule の unit (ir.jsonl の units。読み込み後に落ちた文は区別しない)', 'unit 数 (ファイルを数えた列はファイル数)', 't', 'P0・P1')
tab(['集合', 'runtime の SecRule の unit', 'そのファイル数', 'うち chain (複数行)', 'ctl・メタ情報以外の既知の動作 (setvar・block・allow・deny・skipAfter など) を持つ unit', 'そのファイル数', '(参考) 動作名を読み取れない書式の unit'], rows)
for P in ('P0', 'P1'):
    w(f'{P}: 動作名ごとの unit 数 (id・phase・pass・nolog・log・msg・tag・severity・rev・ver・maturity・accuracy・t・chain・capture・logdata・ctl を除く。unit が複数の動作を持てば複数に数える): ' + ', '.join(f'{k} {v}' for k, v in act_names[P].most_common()) + '。')
w()
w('根拠: scripts/r2_loss.py L29〜L31 (runtime の SecRule は SecAction "id:…,phase:1,pass,nolog,<ctl だけ>" に置き換える。変数・演算子・ctl 以外の動作・chain はすべて落ちる)、scripts/r3_run.py L35〜L37。')
w()
# 5d 条件の種類が other
VAR = re.compile(r'[!&]?([A-Za-z_]+)')
LOOP = re.compile(r'127\.|::1|localhost|0\.0\.0\.0', re.I)
rows = []; colls_out = {}
for P in ('P0', 'P1'):
    meas = [r for r in SET[P] if KEY(r) in LOSS and LOSS[KEY(r)].get('w') and LOSS[KEY(r)].get('t')]
    wpos = [r for r in meas if LOSS[KEY(r)]['w']['loss'] > 0]
    oth = [r for r in wpos if any(x['scope'] == 'other' for x in r['recs'])]
    allother = [r for r in meas if any(x['scope'] == 'other' for x in r['recs'])]
    ncoll = collections.Counter(); addr_loop = 0; host_cond = 0
    for r in oth:
        cs = set(); loopf = False; hostf = False
        for x in r['recs']:
            if x['scope'] != 'other': continue
            first = r['units'][x['unit']]['raw'].split('\n')[0]; tt = IRM.tokens(first)
            if len(tt) < 3: continue
            for v in tt[1].split('|'):
                m = VAR.match(v)
                if m: cs.add(m.group(1).upper())
                if m and m.group(1).upper() == 'REQUEST_HEADERS' and re.search(r':host\b', v, re.I): hostf = True
            if 'REMOTE_ADDR' in tt[1].upper() and LOOP.search(tt[2]): loopf = True
        for c in cs: ncoll[c] += 1
        addr_loop += loopf; host_cond += hostf
    rows.append((P, len(meas), len(wpos), len(allother), len(oth), pc(len(oth), len(wpos)), addr_loop, host_cond))
    colls_out[P] = ncoll
cap('表 5d: w > 0 のファイルのうち、条件の種類が other (アドレス・ホストなど URI 以外の変数) のレコードを持つもの', 'w・t が測れたファイル', 'w > 0 のファイル', 'w', 'P0・P1')
tab(['集合', 'w・t が測れたファイル', 'w > 0', 'scope=other を持つ (全体)', 'w > 0 かつ scope=other を持つ', '割合 (w > 0 に対する)', 'うち REMOTE_ADDR の条件の演算子に loopback らしい値 (127.・::1・localhost・0.0.0.0) を含む', 'うち REQUEST_HEADERS の Host を条件の変数に含む'], rows)
for P in ('P0', 'P1'):
    w(f'{P}: w > 0 かつ scope=other のファイルの条件の変数のコレクション名 (ファイル数。1 ファイルが複数に数えられる): ' + ', '.join(f'{k} {v}' for k, v in colls_out[P].most_common(12)) + '。')
w()
w('scope の定義: scripts/ir.py L151 (囲みの中 = loc、URI 系の変数 REQUEST_URI・REQUEST_FILENAME・REQUEST_LINE・REQUEST_BASENAME・PATH_INFO を含む = uri、それ以外の SecRule = other、SecAction = none)。')
w()
cap('表 5e: 検査器が送る要求の送信元アドレス・Host・URI (コードから)', '検査器 (ModSecurity と Coraza の両ドライバ)', '-', 'w の条件の評価に効く部分', 'P0・P1 共通')
tab(['項目', '値', '根拠'], [
    ('送信元アドレス・ポート / 宛先アドレス・ポート', '127.0.0.1:50000 → 127.0.0.1:80 (全要求で固定)', 'drivers/modsecr_i/main.cc L66 (processConnection)、drivers/corazar_i/main.go L50 (ProcessConnection)'),
    ('Host (R3 の載せ替えで組み立てる要求)', 'localhost (標準ヘッダの 1 つ。HEADER の載せ替えで鍵が Host のときだけ置き換わる)', 'scripts/r3_common.py L5〜L6 (STD_HEADERS)、L75'),
    ('URI (R3 の載せ替え)', 'GET: /?<鍵>=<ペイロード>、POST・COOKIE・HEADER・BODY: /、NAMES: /?<ペイロード>=1', 'scripts/r3_common.py L63〜L76 (place)'),
    ('R2 の要求 (as-is の測定、t・w とも)', 'data/r2/tests.tsv の各行 (CRS 回帰テストの入力から作った要求。Host・URI はテストごとに違う。入力の欄は読まない決まりなので値は出さない)。同じドライバに流す (processConnection は上と同じ)', 'scripts/r2_loss.py L77 (modsecr に tests.tsv を渡す)、drivers/modsecr_i/main.cc L66〜L72。tests.tsv を作るスクリプトは scripts/ に無い (出どころは未確認)'),
])

# =============== 6. ===============
w('## 6. 運用の数'); w()
# 6a
rows = []
for P in ('P0', 'P1'):
    for nm, DS in (('as-is (R2, w で settle)', LOSS), ('relocation 全文 ModSecurity (R3 all)', AM), ('relocation 全文 Coraza (R3 all)', AC)):
        ks = [r for r in DS.values() if sets(r, P)]
        ad = [r for r in ks if r['status'] == 'after_drop']; un = [r for r in ks if r['status'] == 'unloadable']
        rows.append((P, nm, len(ad), sum(1 for r in ad if 30 <= r['dropped_n'] < 60), sum(1 for r in ad if r['dropped_n'] >= 60), max([r['dropped_n'] for r in ad] or [0]), len(un), sum(1 for r in un if r['dropped_n'] >= 30), max([r['dropped_n'] for r in un] or [0])))
cap('表 6a: 読めるようになるまでに 30 回を超えた試行を要したファイル ', '各段で units が空でないファイル (status が after_drop / unloadable)', '列のとおり', 'as-is は w、relocation は t', 'P0・P1')
tab(['集合', '段', 'after_drop (読めた)', 'うち dropped_n が 30〜59', 'うち dropped_n ≥60', 'after_drop の dropped_n 最大', 'unloadable', 'うち dropped_n ≥30', 'unloadable の dropped_n 最大'], rows)
w('数え方: scripts/r2_loss.py L49〜L71 (settle は 1 回の試行で 1 文ずつ除く。上限 60 回 = L52。60 回で打ち切るとそのときの構成を返す = 未検査のまま返る)。したがって as-is では dropped_n ≥30 のファイルは 31 回目以降の試行で初めて読めた (または 60 回の上限で打ち切られた) ものに当たる。scripts/r3_run.py L53〜L77 の settle は、位置が特定できない場合に 1 回の試行で複数の文を除くので、R3 の dropped_n ≥30 は試行回数の上限 (試行回数 ≤ dropped_n + 1)。両方とも上限は 60 回で、plan の 30 回ではない (scripts/r2_loss.py L52、scripts/r3_run.py L56)。')
w()
# 6b
P0M = [(k, ir) for k, ir in IRD.items() if sets(ir, 'P0') and k in AM and AM[k]['status'] in OK_STATUS and 't' in AM[k]]
TR = truth('modsec'); tr0 = {k for k in TR if sets(IRD[k], 'P0')}
diff = [k for k, _ in P0M if k not in tr0]
rows = []
for k in diff:
    ir = IRD[k]; tm = TM.get(k); has = any(x['kind'] in TGT_KINDS for x in ir['recs'])
    ts = tgt_summary(tm if tm and tm.get('status') in OK_STATUS else None) if has else None
    rows.append(('はい' if has else 'いいえ', tm['status'] if tm else '(行なし)', 'あり' if ts else 'なし (評価できる場所なし)', AM[k]['status']))
cap('表 6b: 960 と 958 の差 ', 'P0。全文構成 (ModSecurity) が読めたファイル 960 と、チェック器の真値 truth("modsec") が出るファイル', f'{len(P0M)} と {len(tr0)}', 't + 対象除外 (真値は G_det・G_blk)', 'P0')
tab(['差のファイル', '対象除外のレコードを持つ', '対象除外の構成 (tgt) の status', '場所別の損失', '全文構成の status'], [(i + 1,) + r for i, r in enumerate(rows)])
w(f'数え方: scripts/r3_lib.py L48〜L58 の truth() は、全文構成が読めたファイルのうち、対象除外のレコードを持つものは tgt が読め場所別の損失が出ることを求め、そうでなければ評価から除く (L55・L56 の continue)。差 {len(P0M)} − {len(tr0)} = {len(diff)}。理由は上の表の列 (tgt が読めない・評価できる場所がない)。')
w()
# 6c
rows = []
for P in ('P0', 'P1'):
    for nm, A, B, need in (('全文構成 (all)', AM, AC, lambda ir: bool(ir['units'])), ('対象除外だけ (tgt)', TM, TC, lambda ir: any(x['kind'] in TGT_KINDS for x in ir['recs']))):
        ks = [k for k, ir in IRD.items() if sets(ir, P) and need(ir)]
        okm = {k for k in ks if k in A and A[k].get('status') in OK_STATUS}; okc = {k for k in ks if k in B and B[k].get('status') in OK_STATUS}
        crash = {k for k in okc if B[k].get('n_crash')}
        rows.append((P, nm, len(ks), len(okm), len(okc), len(okm & okc), len(okm - okc), len(okc - okm), len(ks) - len(okm | okc), len(crash), len((okm & okc) - crash)))
cap('表 6c: ModSecurity と Coraza で読めたファイル ', '「読めた」= status が asis か after_drop (除いた文があっても読めたものを含む)', '各段で構成の素になる unit を持つファイル', 't', 'P0・P1')
tab(['集合', '段', '対象ファイル', 'ModSecurity で読めた', 'Coraza で読めた', '両方で読めた', 'ModSecurity だけ', 'Coraza だけ', 'どちらも読めない', 'Coraza の読めたうち run-time failure あり', '両方で読め、run-time failure なし'], rows)
w('根拠: status の付け方は scripts/r3_run.py L168〜L171・L237〜L240。Coraza の run-time failure は n_crash に数え (L205・L247)、r3_lib.load() の tag() が status=crash に直して比較から外す (scripts/r3_lib.py L16〜L19)。この表の「読めた」はその書き換えの前の status。')
w()
open(RES + '/r4_engine.md', 'w').write('\n'.join(L) + '\n')
print('written', len(L), 'lines')
