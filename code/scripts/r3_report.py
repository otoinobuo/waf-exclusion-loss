#!/usr/bin/env python3.10
"""R3 S1 (results/r3_loss.md) と S3 (results/r3_coraza.md) の集計。実測が未了なら *_draft.md (冒頭に暫定と明記)。定義は docs/plan.md R3 S1・S3。"""
import sys
from r3_lib import *
R2L = {(x['repo'], x['path']): x for x in read_jsonl(D + '/loss.jsonl')}
def bannr(engine_list):
    b = []
    for e in engine_list:
        t, a, c = load(e)
        if not c: b.append(f'{e}: tgt {len(t)}/{N_TGT_EXPECT}、all {len(a)}/{N_ALL_EXPECT}')
    return b
def dist_row(nm, v, groups=None):
    if not v: return f'| {nm} | 0 | - | - | - | - | - | - | - | - |'
    q = qs(v); ci = ''
    if groups is not None and len(v) >= 3:
        m, lo, hi = boot_stat(groups, v, np.median); ci = f' [{pct(lo)}–{pct(hi)}]'
    return f'| {nm} | {len(v)} | {pct(q[0])} | {pct(q[2])}{ci} | {pct(q[3])} | {pct(q[4])} | {pct(q[5])} | {pct(np.mean([a>=.01 for a in v]))} | {pct(np.mean([a>=.05 for a in v]))} | {pct(np.mean([a>=.2 for a in v]))} |'
DH = ['| 区分 | n | 最小 | 中央値 [区間] | 75% | 90% | 最大 | ≥1% | ≥5% | ≥20% |', '|---|---|---|---|---|---|---|---|---|---|']
def ftype(s):
    k = set(s['kinds']); return 'T_KEY のみ' if k == {'KEY'} else 'T_COLL のみ' if k == {'COLL'} else 'T_KEY と T_COLL 両方'
def s1(engine):
    tg, al, complete = load(engine); L = []
    for S in ('P0', 'P1'):
        rows = [r for k, r in tg.items() if S in r['sets']]
        L += [f'## {S} ({engine}: 対象除外を持つ {len(rows)} ファイル)', '']
        st = collections.Counter(r['status'] for r in rows)
        L += ['### 読み込み・被覆・対象外', '', '| 区分 | ファイル数 | 割合 |', '|---|---|---|'] + [f'| {k} | {st[k]} | {pct(st[k]/max(len(rows),1))} |' for k in ('asis', 'after_drop', 'unloadable', 'no_target_units', 'run_fail', 'timeout', 'exception', 'crash')]
        sk = collections.Counter(); capped = 0; unc = collections.Counter(); zero = 0; nloc = 0
        for r in rows:
            for k, v in r.get('skipped', {}).items(): sk[k.split(':')[0] if k.startswith('out_of_scope') else k] += v
            capped += bool(r.get('capped'))
            for l in r.get('locs', []):
                nloc += 1; unc[l['c']] += bool(l.get('uncovered')); zero += bool(l.get('zero_by_def'))
        L += ['', f'- 対象外レコード (T_KEYRE・場所の定義外コレクション) 延べ: {dict(sk)}。100 場所の上限で打ち切ったファイル: {capped}。', f'- 場所 {nloc} (上限後)。うち被覆不足 (|D\'(L)|<20) {sum(unc.values())} {dict(unc)}、ARGS_NAMES の KEY (損失 0 と数える) {zero}。', '']
        sm = {k: tgt_summary(r) for k, r in tg.items() if S in r['sets']}; sm = {k: v for k, v in sm.items() if v}
        ev = list(sm); g = [k[0] for k in ev]
        L += [f'### 場所別損失 (主指標 = ファイルの場所最大 loss_rule。評価できた {len(ev)} ファイル)', ''] + DH
        L.append(dist_row('全体 (場所最大)', [sm[k]['max'] for k in ev], g)); L.append(dist_row('全体 (場所平均)', [sm[k]['mean'] for k in ev], g))
        for t in ('T_KEY のみ', 'T_COLL のみ', 'T_KEY と T_COLL 両方'):
            ks = [k for k in ev if ftype(sm[k]) == t]; L.append(dist_row(t + ' (場所最大)', [sm[k]['max'] for k in ks], [k[0] for k in ks]))
        L.append(dist_row('遮断損失 loss_block (場所最大)', [sm[k]['maxb'] for k in ev], g))
        L += ['', f'### {S}: 場所の種類別・型別 (場所ごとの loss_rule。ファイル横断のプール、区間はリポジトリ単位)', ''] + DH
        for c in ('GET', 'POST', 'NAMES', 'COOKIE', 'HEADER', 'BODY'):
            for kind in ('KEY', 'COLL'):
                xs = [(k[0], l['loss']) for k in ev for l in sm[k]['locs'] if l['c'] == c and l['kind'] == kind]
                if xs: L.append(dist_row(f'{c} × {kind}', [a for _, a in xs], [b for b, _ in xs]))
        # R2 との比 (対象除外だけのファイル)
        tonly = [k for k in ev if all(x['kind'] in TGT_KINDS for x in IRD[k]['recs']) and k in R2L and R2L[k].get('t')]
        L += ['', f'### {S}: R2 の「回帰テストそのまま」の損失 (t) との比 (全記録が対象除外のファイル {len(tonly)} 本。構成が同じなので比較できる)', '']
        if len(tonly) >= 3:
            a = [sm[k]['max'] for k in tonly]; b = [R2L[k]['t']['loss'] for k in tonly]
            r = boot_ratio([k[0] for k in tonly], a, b); d = np.array(a) - np.array(b); sd = d.sum(); o = np.sort(d)[::-1]; cs = np.cumsum(o) / sd
            L += [f'- 定義: 「倍」はファイル単位の倍率ではなく、合計の比 ΣR3/ΣR2 (R3 = 載せ替えの場所最大、R2 = 回帰テストそのままの損失 t、ファイルごとの割合を足し上げた値。ΣR3 = {sum(a):.2f}、ΣR2 = {sum(b):.2f}) = {r[0]:.1f} 倍 [{r[1]:.1f}–{r[2]:.1f}]。典型的なファイルの倍率ではない。',
                  f'- R2 が 0 のファイル {sum(1 for y in b if y==0)} / {len(b)} (うち載せ替えが正 {sum(1 for x,y in zip(a,b) if y==0 and x>0)})。載せ替えの方が大きいファイル {sum(x>y for x,y in zip(a,b))}、同じ {sum(x==y for x,y in zip(a,b))}、小さい {sum(x<y for x,y in zip(a,b))}。',
                  f'- 合計の差 Σ(R3−R2) の集中: 上位 5 本で {pct(cs[min(4,len(cs)-1)])}、上位 10 本で {pct(cs[min(9,len(cs)-1)])}、合計の 50% に達するのは上位 {int(np.argmax(cs>=.5))+1} 本、80% は上位 {int(np.argmax(cs>=.8))+1} 本 (全 {len(d)} 本)。',
                  f'- ファイル単位の差 (R3−R2、pt) の分位点: 最小 {100*d.min():.2f}、25% {100*np.percentile(d,25):.2f}、中央値 {100*np.median(d):.2f}、75% {100*np.percentile(d,75):.2f}、90% {100*np.percentile(d,90):.2f}、最大 {100*d.max():.2f}。(R2 の損失 中央値 {pct(np.median(b))}、載せ替え中央値 {pct(np.median(a))})']
        # T_COLL 対 T_KEY
        A = [k for k in ev if ftype(sm[k]) == 'T_COLL のみ']; B = [k for k in ev if ftype(sm[k]) == 'T_KEY のみ']
        L += ['', f'### {S}: T_COLL 対 T_KEY (中央値の差、リポジトリ単位のクラスタ bootstrap 95% 区間)', '']
        if len(A) >= 3 and len(B) >= 3:
            rng = np.random.default_rng(17); ga = collections.defaultdict(list); gb = collections.defaultdict(list)
            for k in A: ga[k[0]].append(sm[k]['max'])
            for k in B: gb[k[0]].append(sm[k]['max'])
            repos = sorted(set(ga) | set(gb)); df = []
            for _ in range(2000):
                rs = [repos[i] for i in rng.integers(0, len(repos), len(repos))]
                va = [v for r_ in rs for v in ga[r_]]; vb = [v for r_ in rs for v in gb[r_]]
                if va and vb: df.append(np.median(va) - np.median(vb))
            ma, mb = np.median([sm[k]['max'] for k in A]), np.median([sm[k]['max'] for k in B]); lo, hi = np.percentile(df, [2.5, 97.5])
            L.append(f'- T_COLL のみ (n={len(A)}) 中央値 {pct(ma)}、T_KEY のみ (n={len(B)}) 中央値 {pct(mb)}、差 {pct(ma-mb)} [{pct(lo)}–{pct(hi)}]。')
            nB = sum(1 for k in ev if ftype(sm[k]) == 'T_KEY と T_COLL 両方')
            L.append(f'- 事実 (1): 型の内訳は T_KEY のみ {len(B)} ({pct(len(B)/len(ev))})、T_COLL のみ {len(A)} ({pct(len(A)/len(ev))})、両方 {nB} ({pct(nB/len(ev))})。損失 ≥5% の割合は T_COLL のみ {pct(np.mean([sm[k]["max"]>=.05 for k in A]))}、T_KEY のみ {pct(np.mean([sm[k]["max"]>=.05 for k in B]))}。')
            def nid(k): return len({str(i) for x in IRD[k]['recs'] if x['kind'] in TGT_KINDS for i in x.get('ids', [])})
            L.append(f'- 事実 (2): 型ごとの、ファイルあたりの除外対象 規則 ID 数の中央値 (最小–最大): T_COLL のみ {int(np.median([nid(k) for k in A]))} ({min(nid(k) for k in A)}–{max(nid(k) for k in A)})、T_KEY のみ {int(np.median([nid(k) for k in B]))} ({min(nid(k) for k in B)}–{max(nid(k) for k in B)})。')
            L += ['', f'#### {S}: 事後の追加 (2026-10-05、plan に無い): 除外対象の規則 ID 数の層で比べる (T_COLL のみ対 T_KEY のみ。層の切りは規則 ID 数の分位点 (中央値 1–2、75% 点 18–93、最大 607) を見て決めた: 0–1、2–9、10–99、100 以上)', '', '| 規則 ID 数 | T_COLL のみ n | 中央値 | ≥5% | T_KEY のみ n | 中央値 | ≥5% |', '|---|---|---|---|---|---|---|']
            for lo_, hi_, lab in ((0, 1, '0–1'), (2, 9, '2–9'), (10, 99, '10–99'), (100, 10**9, '100 以上')):
                ca = [sm[k]['max'] for k in A if lo_ <= nid(k) <= hi_]; cb = [sm[k]['max'] for k in B if lo_ <= nid(k) <= hi_]
                f_ = lambda v: (f'{len(v)} | {pct(np.median(v))} | {pct(np.mean([z>=.05 for z in v]))}' if v else '0 | - | -')
                L.append(f'| {lab} | {f_(ca)} | {f_(cb)} |')
        else: L.append(f'- 比較できる件数が足りない (T_COLL のみ {len(A)}、T_KEY のみ {len(B)})。')
        fam = collections.Counter()
        for k in ev:
            for f, n in sm[k]['fam'].items(): fam[f] += n
        tot = sum(fam.values())
        L += ['', f'### {S}: 失われた件数の規則ファミリ内訳 (各ファイルの最大損失の場所の延べ件数)', '', '| ファミリ | 延べ件数 | 割合 |', '|---|---|---|'] + [f'| {f} | {n} | {pct(n/tot)} |' for f, n in fam.most_common(12)] + ['']
    return L

FOOT3 = ["## 版の注記", "", "- 版: ModSecurity v3.0.17 (libmodsecurity)、Coraza v3.0.4、CRS 4.18.0。", "- Coraza の実行時の失敗 (status=crash) があったファイルは、比較と L3 から外し、件数だけを残す。原因が検査器側かエンジン側かは確かめていない。"]
def s3():
    t1, a1, c1 = load('modsec'); t2, a2, c2 = load('coraza'); L = []
    for S in ('P0', 'P1'):
        s_m = {k: tgt_summary(r) for k, r in t1.items() if S in r['sets']}; s_c = {k: tgt_summary(r) for k, r in t2.items() if S in r['sets']}
        L += [f'## {S}', '', '### 読み込める割合 (ファイル数)', '', '| 構成 | エンジン | 読めた | 全体 | 割合 |', '|---|---|---|---|---|']
        L[-2:] = ['| 構成 | エンジン | 読めた | 記録あり (分母) | 読めた割合 (記録あり分母) | 記録なし (分母から除く) |', '|---|---|---|---|---|---|']
        for nm, d in (('対象除外だけ (tgt)', (t1, t2)), ('全文 (all)', (a1, a2))):
            for e, dd in zip(('ModSecurity', 'Coraza'), d):
                rr = [r for r in dd.values() if S in r['sets']]; nr = sum(1 for r in rr if r.get('status') == 'no_records'); rr = [r for r in rr if r.get('status') != 'no_records']
                ok = sum(1 for r in rr if r.get('status') in OK_STATUS or r.get('status0') in OK_STATUS)
                L.append(f'| {nm} | {e} | {ok} | {len(rr)} | {pct(ok/max(len(rr),1))} | {nr} |')
        L.append('')
        for nm, dd in (('tgt', t2), ('all', a2)):
            rr = [r for r in dd.values() if S in r['sets'] and r.get('status') != 'no_records']; cr = [r for r in rr if r.get('status') == 'crash']
            L.append(f'- Coraza {nm}: run-time failure (CRASH) を起こしたファイル {len(cr)} / {len(rr)} (記録ありのファイル)、実行が失敗した要求 延べ {sum(r["n_crash"] for r in cr)}。このファイルは比較・L3 から外す (読めた割合の分子には入れる: 読み込みは成功している)。内訳 (run-time failure のなかった元の区分): {dict(collections.Counter(r["status0"] for r in cr))}。')
        for nm, dd in (('tgt', t1), ('all', a1)):
            rr = [r for r in dd.values() if S in r['sets']]; st = collections.Counter(r.get('status') for r in rr)
            L.append(f'- ModSecurity {nm}: 時間切れ (timeout) {st["timeout"]}、例外 {st["exception"]}、実行失敗 {st["run_fail"]}、読み込めない {st["unloadable"]}、記録なし/対象除外なし {st["no_records"] + st["no_target_units"]}。')
        L.append('')
        for nm, getm, getc in (('場所最大 loss_rule (tgt)', lambda k: s_m[k]['max'], lambda k: s_c[k]['max']), ('全文構成 loss_rule (t)', lambda k: a1[k]['t']['loss'], lambda k: a2[k]['t']['loss'])):
            if nm.startswith('場所'): both = [k for k in s_m if s_m[k] and k in s_c and s_c[k]]
            else: both = [k for k in a1 if k in a2 and a1[k].get('t') and a2[k].get('t') and S in a1[k]['sets']]
            L += [f'### {S}: {nm} の両エンジン一致 (両方で読めた {len(both)} ファイル)', '']
            if len(both) < 3: L += ['- 件数が足りない。', '']; continue
            x = np.array([getm(k) for k in both]); y = np.array([getc(k) for k in both]); d = y - x
            L += [f'- 差 (Coraza − ModSecurity): 平均 {100*d.mean():.2f}pt、絶対差の中央値 {100*np.median(abs(d)):.2f}pt、最大 {100*abs(d).max():.1f}pt。差が 1pt 以上のファイル {int((abs(d)>=.01).sum())}。',
                  f'- ≥5% 判定の一致率 {pct(np.mean((x>=.05)==(y>=.05)))} (ModSecurity ≥5% {int((x>=.05).sum())}、Coraza ≥5% {int((y>=.05).sum())})。Spearman 順位相関 {spearman(x, y):.3f}。 (実行が失敗しなかったファイルだけの値)']
            L.append('')
    return L
if __name__ == '__main__':
    bm = bannr(['modsec']); bc = bannr(['modsec', 'coraza'])
    h1 = ['# R3 S1 載せ替え損失 (自動生成: scripts/r3_report.py。測り方は docs/plan.md R3 S1 に固定)\n', 'ペイロード = CRS v4.18.0 公式回帰テスト REQUEST-9* の値 (固定シード 17 で最大 600)。場所 L = 野生の対象除外の対象 (種類×鍵)。損失 loss_rule(f, L) = 場所 L の基準集合 D\'(L) のうち、そのファイルの「対象除外だけ」の構成で期待規則が発火しなくなる割合。ファイルの損失 = 場所についての最大 (主指標)。限界: ペイロードは公式回帰テストの値だけ、条件つき除外は条件成立の上限。\n']
    if bm: h1 = ['**暫定・実測途中 (' + '; '.join(bm) + '。確定版ではない)**\n'] + h1
    open(RES + ('/r3_loss_draft.md' if bm else '/r3_loss.md'), 'w').write('\n'.join(h1 + s1('modsec')) + '\n')
    h3 = ['# R3 S3 Coraza との比較 (自動生成: scripts/r3_report.py。定義は docs/plan.md R3 S3)\n', '同じ載せ替え要求・同じ構成を Coraza (v3、CRS v4.18.0、検出 PL4) で実行。Coraza は実行間で揺れうる (載せ替え損失は 1 回測定)。\n']
    if bc: h3 = ['**暫定・実測途中 (' + '; '.join(bc) + '。確定版ではない)**\n'] + h3
    body3 = s3() + FOOT3
    if not bc:
        import r3_lib; body3 += ['## Coraza の真値での L3', ''] + evaluate(truth('coraza'))
    open(RES + ('/r3_coraza_draft.md' if bc else '/r3_coraza.md'), 'w').write('\n'.join(h3 + body3) + '\n')
    print('bm', bm, 'bc', bc)
