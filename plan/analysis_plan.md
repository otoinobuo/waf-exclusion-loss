# plan: R1 収集と母集団づくり ([redacted: task ID])

## 1. 収集 (scripts/collect.py)
GitHub code search (gh api search/code)。レート制限 10 回/分に合わせ 1 呼び出し 6.5 秒待つ。1 クエリ 1,000 件上限を避けるため、
`size:LO..HI`（バイト）で範囲を二分し、各範囲のヒット数が 1,000 以下になるまで分割して全ページ取得する（区切り方）。
1 バイトまで割っても 1,000 超の範囲は saturated として記録（取りこぼしの上限見積もりに使う）。
code search の既定はフォークを含まない（default branch の非フォークのみ）。
クエリ（qid）: rm_id=SecRuleRemoveById / rm_tag=SecRuleRemoveByTag / rm_msg=SecRuleRemoveByMsg / upd_id=SecRuleUpdateTargetById /
upd_tag=...ByTag / upd_msg=...ByMsg / ctl_id,ctl_tag,ctl_tid,ctl_ttag=ctl:ruleRemove{ById,ByTag,TargetById,TargetByTag} /
crs_before=filename:REQUEST-900-EXCLUSION-RULES-BEFORE-CRS / crs_after=filename:RESPONSE-999-EXCLUSION-RULES-AFTER-CRS /
ing_snip,ing_snip2=modsecurity-snippet（ingress-nginx）。
生データ: data/hits/*.jsonl（repo,path,blob sha）、data/query_log.jsonl（範囲ごとの total_count）。data/ は git 管理外。

## 2. 内容取得
ヒットした (repo,path,blob sha) のうち blob sha が一意なものを git/blobs API で取得（core API 5000/時）。同一 blob は 1 回だけ取る。
リポジトリのメタ（fork, archived, owner）は repos API。clone は不要だったため行わない（必要になれば --depth 1）。

## 3. 除去規則（適用前に固定。この順に適用し各段の件数を results/r1_population.md に出す）
- S0 ヒット行の総数（クエリ別・合算。合算は固有件数ではない）
- S1 (repo,path) への統合（クエリ間の重複を除く）= 固有ファイル位置
- S2 フォーク・アーカイブ除外（repos API の fork=true。code search 既定で大半は除かれるが明示的に確認）
- S3 内容に除外ディレクティブが実在しない（コメント行のみ、ヒットが語の一部、ingress は annotation 値が空）ファイルを除く。
  除外ディレクティブ = 行頭（空白後）が非コメントの SecRuleRemoveBy*/SecRuleUpdateTarget*/SecRuleUpdateAction*、
  または非コメント行内の ctl:ruleRemove*、または modsecurity-snippet の値。
- S3b 文書ファイル（拡張子 .md .markdown .rst .txt .adoc .html .htm）は実運用設定ではなく解説なので除く（S3 の後、別段として件数を出す）。
- S4 CRS・ModSecurity・Coraza 本体と既知配布物の除外: (a) パスに coreruleset/, owasp-modsecurity-crs/, crs/rules/, ModSecurity/, coraza 系ベンダ
  ディレクトリを含む、(b) リポジトリが owasp-modsecurity/*, coreruleset/*, corazawaf/*, SpiderLabs/*, nginx-modsecurity 系公式の所有。
  (c) CRS 同梱の未改変サンプル: ファイル名が *.conf.example で、内容の正規化ハッシュが CRS 公式リリースのものと一致するもの
  公式サンプルの集合 = coreruleset の GitHub リリース v3.3.9, v3.3.10, v4.24.0〜v4.30.0（12 版）の tarball にある全 .conf/.example/.data ファイルの正規化ハッシュ。
  ファイル名を問わず、正規化ハッシュがこの集合に一致するファイルを「未改変の同梱物」として除く（改名コピーも除かれる）。
- S5 正規化後ハッシュ同一の重複除去: 正規化 = CRLF→LF、コメント行と空行除去、空白圧縮、行頭末尾 trim、（行集合ではなく）行列順を保持。
  同一ハッシュは 1 件に代表させる（最古でなく辞書順最小の repo/path を代表）。
- S6 リポジトリ単位の集約数（固有リポジトリ数）。クラスタ bootstrap の単位となる。
推定の件数は上記の算術のみ（S1→S6 の引き算・ハッシュの個数）。ヒット数の合計を固有件数としない。

## 4. 件数表の形
results/r1_population.md: クエリ別ヒット数表（範囲分割数・saturated 有無）、除去段ごとの件数（ファイル数／リポジトリ数）、最終固有件数。
リポジトリ名は md に書かない。


# R2 ([redacted: task ID]): 型の数え上げ・実行で測る損失・チェック器 (測る前に固定: 2026-10-03)

## 0. 母集団
- P0 = R1 最終母集団 (1,393 ファイル / 775 リポジトリ)。主集計はこれ。R1 の規則は変えない。
- R1 宿題 (scripts/r1_check.py, results/r1_check.md) で S4a の取りすぎ・公式ハッシュの取りこぼしの見積もりを出す。見積もりの結果、感度分析用に P1 を作る。
  P1 = (P0 から「除外ディレクティブ行がすべて公式 12 版の行集合にあるファイル」を除く) + (S4a で除かれたもののうち、公式行集合に対する行被覆率 cov<0.5 かつ非公式の除外行を持つもの。P0 と正規化ハッシュが同じものは足さない、同ハッシュ内は辞書順最小を代表)。
  P1 は **事後の変更 (R1 点検の結果を受けた感度集合)**。主結果は P0 と P1 の両方を併記し、違いが大きい数値にだけ注記する。
- ファイルの読み方: UTF-8 (不正バイトは置換)。ingress の modsecurity-snippet は、行頭 `\n` の文字列表記を改行に戻して同じ文の抽出を通す。

## 1. 中間表現 (IR) — scripts/ir.py
ファイル → 除外レコードの列。レコード = {kind, sel, targets, scope, phase, src_line}。
- 文の抽出: 行継続 (末尾 `\`) を結合し、コメント行を除き、行頭が `Sec*` の文を取る。`SecRule` は `chain` で後続を連結。引用符は shlex 風に解く。
  Apache の `<Location*>`/`<If*>` の囲みは、囲み内の文を scope=loc とし、囲み行は読み込み時に除く (検査器 v3 が解せないため)。
- kind: remove_id / remove_tag / remove_msg (SecRuleRemoveById/ByTag/ByMsg)、ut_id / ut_tag / ut_msg (SecRuleUpdateTarget*、`!` 付きの対象のみ除外とみなす。`!` なしは追加なので数えない)、ua (SecRuleUpdateActionBy*)、
  ctl_remove_id / ctl_remove_tag / ctl_target_id / ctl_target_tag (ctl:ruleRemove*)、engine (ctl:ruleEngine=Off|DetectionOnly、`SecRuleEngine Off|DetectionOnly`、ctl:requestBodyAccess=Off、`SecRequestBodyAccess Off`)。
- sel: ID (数、`a-b` の範囲、空白区切り複数) / タグ・msg の正規表現(部分一致) を、CRS v4.18.0 の規則集合 (id, tag, msg) に当てて展開した規則 id 集合 (n_rules)。0 件なら unmatched。
- targets (ut_*, ctl_target_*): 変数コレクション (ARGS, ARGS_NAMES, REQUEST_COOKIES, REQUEST_HEADERS, REQUEST_BODY, XML, FILES, 他) と鍵 (なし/文字列/正規表現 `/.../`)。
  鍵が正規表現で `.*` `.+` `^.*$` 等の全一致と判定できるものは「鍵なし」と同じ (コレクション全体)。
- scope: none (条件なし。静的ディレクティブと、条件のない SecAction 内の ctl) / uri (連結した SecRule の変数に REQUEST_URI|REQUEST_FILENAME|REQUEST_LINE|REQUEST_BASENAME|PATH_INFO を含む、または囲みが Location) / other (それ以外の条件。メソッド・IP・ヘッダ・ホスト等)。
- phase: static (SecRuleRemove*/UpdateTarget*/UpdateAction*。CRS 読み込みの**後**に置く) / runtime (ctl。条件付き SecRule/SecAction。CRS 読み込みの**前**に置く)。

## 2. 型の定義 (レコード単位で付け、ファイル単位は「持つか」)
- R_ID: id 指定の削除で、展開が 1〜9 規則。
- R_WIDE: id (範囲含む) 指定の削除で展開が 10 規則以上。
- R_TAG_NARROW / R_TAG_WIDE: タグ・msg 指定の削除で展開が 1〜9 / 10 以上。さらに R_TAG_HUGE = 展開 30 以上 (タグ単位の広い削除の代表)。
- R_UNMATCHED: 削除指定の展開が 0 規則 (他版・自作規則の id 等)。
- R_BLOCKEVAL: 削除の展開または指定 id に 949110 / 949111 / 959100 を含む (遮断判定そのものの除去)。
- T_COLL: 対象除外でコレクション全体 (鍵なし・全一致正規表現)。コレクション別に ARGS / ARGS_NAMES / REQUEST_COOKIES / REQUEST_HEADERS / BODY(REQUEST_BODY・XML・FILES) / OTHER を細分して数える。
- T_KEYRE: 鍵が全一致でない正規表現。T_KEY: 鍵が文字列。
- T_AUTH: T_KEY / T_KEYRE / T_COLL のうち、鍵 (正規表現含む) の文字列が `pass(word|wd)?|pwd|secret|token|auth|credential|otp|api[_-]?key` に大文字小文字無視で一致するもの。
- ENGINE: kind=engine。ACTION_DOWN: kind=ua で、新しい action に pass または nolog を含む。
- G_BROAD: scope=none かつ (R_WIDE または R_TAG_WIDE または T_COLL または R_BLOCKEVAL または ENGINE) のレコード (「URL 条件なしの全体適用の広い除外」)。
- 規則ファミリ別: 展開した規則 id の上位 3 桁 (911, 913, 920, …, 944, 949) のうち、そのファミリの規則を 1 つでも削る/対象除外するファイルの割合。
- 出現率 = その型を 1 つ以上持つファイル数 / 解析できたファイル数 (分母: 除外レコードが 1 つ以上抽出できたファイル。0 件のファイルは「解析不能」として別に数える)。区間 = リポジトリ単位のクラスタ bootstrap (リポジトリを復元抽出、B=2000、シード固定 17、95% パーセンタイル)。リポジトリ単位の出現率 (リポジトリ内に 1 つ以上) も併記。

## 3. 実行による損失の測り方
- 検査器: ModSecurity v3 (brew libmodsecurity 3.0.17) + CRS v4.18.0 ([redacted: related study name] の R2 と同一の取得物とドライバ、コピーして使う)。公式ハッシュ集合は 4.24〜4.30 だが、検査器・回帰テストは 4.18.0 を使う (手元で動作確認済み。差は限界に記す)。Coraza は第 1 版では測らない。
- 基準構成: 検出 PL4 (blocking/detection とも 4)、DetectionOnly、閾値は CRS 既定。入力 = CRS v4.18.0 公式回帰テスト REQUEST-9* の全要求 (3,967 要求)。各要求で発火した規則 id の集合を記録。
- 正例 P = expect_ids が空でないテスト。基準で期待規則がすべて発火するものを D とする (損失の分母)。
- ファイル構成: 基準構成の CRS 読み込みの前に runtime のレコードの原文、後に static のレコードの原文を置き、他の内容 (自作規則・Include・ログ設定など) は読み込まない。
  変種 w (as written) = 原文のまま。変種 t (triggered) = 条件付き SecRule 内の ctl を、条件なしの `SecAction phase:1,pass,nolog,ctl:...` に置き換えたもの (除外が成立する場所での損失の上限。**主指標は t**。static のみのファイルでは w = t)。
- 損失 loss_rule(f) = |{ x ∈ D : x の期待規則のどれかが f の構成で発火しない }| / |D|。ブロック損失 loss_block(f) = 949110 が基準で発火する正例のうち、f で 949110 が発火しなくなる割合。
  どちらも「CRS 公式回帰テストの攻撃入力が、設定した除外で通るようになる割合」であり、鍵指定の狭い対象除外 (特定の引数名など) は回帰テストの入力にその引数名が出ない限り損失 0 になる (下限)。この限界は results に明記する。
- 読み込めないファイル: 読み込みエラーのメッセージを理由別 (規則 id が見つからない / id 重複 / 未知のディレクティブ・引数 / 構文 / その他) に数える。
  手順 = 全文を読ませ、失敗したらエラー行の文を除いて再試行 (最大 30 回)。結果区分: 原文のまま読めた / k 文を除いて読めた (k と理由を記録) / 読めなかった (文がすべて除かれた、または上限超過)。
  損失は「原文のまま読めた + 一部除いて読めた」で測り、2 群を分けても出す。
- 損失の分布: 型ごとに、その型を持つファイルの loss_rule (t) の分位点 (0, 中央値, 75, 90, 最大)・損失≥1% / ≥5% / ≥20% の割合。型ごとの中央値は、リポジトリ単位のクラスタ bootstrap 区間を付ける。型の対 (T_COLL 対 T_KEY、R_WIDE 対 R_ID) の中央値差も bootstrap で出す。型は重なる (1 ファイルが複数) ので、「その型だけ」を持つファイルの分布も併記する。

## 4. 静的チェック器 v1 の判定基準 (測る前に固定)
- 入力は IR のみ (ファイル単位に WAF を走らせない)。正解 = 実行で測った loss_rule (t) ≥ 5% (「損失大」)。感度として 1%、20% も出す。
- L1 (型フラグ): 次のいずれかを持てば「危険」: R_WIDE, R_TAG_WIDE, R_BLOCKEVAL, ENGINE, T_COLL。
- L2 (予測損失): R(f) = 削除レコードの展開規則 id の和集合 + T_COLL の対象規則 id。予測損失 = D のうち期待規則が R(f) に入るものの割合 (D と各テストの期待規則は CRS 基準の表であり、ファイルごとの実行は使わない)。予測損失 ≥ 5% なら「危険」。
- 精度 = 危険と判定したうち損失大の割合、再現率 = 損失大のうち危険と判定した割合。リポジトリ単位のクラスタ bootstrap 区間付き。読み込めなかったファイルは評価から除き件数を併記。
- 判定基準 (L1, L2 の型・しきい値) は結果を見て変えない。変えた場合は「事後の変更」として別行に出す。

## 5. 出力
results/r2_types.md (型・出現率・区間・ファミリ別・解析不能)、results/r2_loss.md (読み込み区分・損失分布・型の対比較)、results/r2_linter.md (L1/L2 の精度・再現率)。リポジトリ名・URL・ファイル内容は data/ のみ。


# R3 ([redacted: task ID]): 対象除外 T_KEY・T_COLL の真の損失・チェック器 L3・Coraza・FP 削減 (測る前に固定: 2026-10-04)
到達点 = [redacted: internal status label] (証拠がそろい成功基準に到達)。R2 は T_KEY・T_COLL の損失を「回帰テストの入力に該当引数名が出ない限り 0 (下限)」としか言えなかった。R3 はその下限を外す。

## S1 載せ替え損失 (scripts/r3_pool.py, r3_run.py tgt)
- 攻撃入力 = CRS v4.18.0 公式回帰テスト REQUEST-9* のうち、ModSecurity 基準 (検出 PL4、DetectionOnly) で期待規則がすべて発火し (D)、期待規則 (949110・949111・959100・980130 を除く) がすべて同じ 1 つの変数 (ARGS:n / ARGS_GET:n / ARGS_NAMES:n / REQUEST_HEADERS:h / REQUEST_COOKIES:c / REQUEST_BODY、MATCHED_VARS:X は X) で発火するテスト。その変数の値 (ARGS_NAMES は名前) を「ペイロード」とする。ペイロードの置き場が URI・FILENAME・QUERY_STRING・TX・FILES・変数なし (プロトコル規則) のテストは載せ替えられないので除き、件数を出す。ペイロードは固定シード 17 で最大 600 に抽出 (重複 (ペイロード・期待規則) は 1 つに)。
- 場所 L (載せ替え先) = 野生の除外レコードの対象 (T_KEY: 鍵が文字列、T_COLL: コレクション全体) のうち、ARGS・ARGS_GET (クエリ)、ARGS_POST (本文フォーム)、ARGS_NAMES (COLL のみ。ペイロードを名前にする。KEY は名前そのものが鍵なのでペイロードを載せられず、損失 0 と数える)、REQUEST_COOKIES、REQUEST_HEADERS、REQUEST_BODY (COLL のみ)。T_KEYRE、XML・FILES・TX・REQUEST_FILENAME 等は対象外で件数を出す。鍵なしの COLL は、場所の名前に固定語 (引数 x、Cookie c、ヘッダ X-Test) を使う。
- 載せ替え要求: ARGS/ARGS_GET = `GET /?<鍵>=<ペイロードを % エンコード>`、ARGS_POST = POST の urlencoded 本文、ARGS_NAMES = `GET /?<ペイロードを % エンコード>=1`、COOKIE = `Cookie: <鍵>=<値>`、HEADER = `<鍵>: <値>` (CR/LF/NUL を含むペイロードは除く)、BODY = POST 本文 (Content-Type: text/plain)。他の要求ヘッダは CRS テストの標準 (User-Agent, Host, Accept)。
- 場所ごとの基準集合 D'(L) = 除外なしの載せ替え要求で期待規則がすべて発火するペイロード。|D'(L)| < 20 の場所は「評価不能 (被覆不足)」として損失を出さず件数を数える。
- ファイルの構成 = そのファイルの「対象除外だけ」の文 (SecRuleUpdateTarget*、ctl:ruleRemoveTarget* 。条件つき SecRule の ctl は R2 の変種 t と同じく条件なしの SecAction に置き換え、他の ctl や条件文は除く)。読み込みは R2 と同じ (エラー文を除いて再試行、最大 60 回)。1 ファイル 100 場所を超えたらハッシュ順の先頭 100 場所で測り (件数を出す)、野生での型の件数はそのまま使う。
- 損失 loss_rule(f, L) = D'(L) のうち期待規則のどれかが f の構成で発火しなくなる割合。遮断損失 loss_block(f, L) = 基準で遮断される (SecRuleEngine On で介入が起きる) D'(L) のうち、f の構成で遮断されなくなる割合。ファイルの損失 = 場所についての最大 (攻撃者は最も効く場所に置く。主指標)。平均も併記。
- 出す表 (results/r3_loss.md): 型別 (T_KEY、T_COLL、場所の種類別) の損失の分布 (分位点・≥1/5/20%・クラスタ bootstrap 中央値区間)。R2 の「回帰テストそのまま」の損失との差 (載せ替えで何倍か)。T_COLL 対 T_KEY の中央値差。ルールファミリ別の失われた件数。被覆不足・対象外・読み込めなかった件数。P0 と P1 の両方。
- 限界 (結果にも書く): ペイロードは公式回帰テストの値だけ (野生の実攻撃ではない)。載せ替えで場所の文脈 (値の形式・長さ) が変わるため、基準で発火しなくなるペイロードは D'(L) から外れる。条件つき除外は条件が成立する場所での上限。

## S2 チェック器 L3 (scripts/r3_linter_l3.py)
- 目的: R2 の L1/L2 が見落とした 2 点を直す。(a) T_KEY/T_COLL は場所による (載せ替え損失を予測する)。(b) ENGINE の DetectionOnly は発火 (検知) を残し遮断だけ失う。Off と区別する。
- 真値 2 つ。検知損失 G_det(f) = max(R2 の全文構成の loss_rule (t)、S1 の場所最大 loss_rule)。遮断損失 G_blk(f) = max(全文構成の遮断損失 (SecRuleEngine On、基準で遮断される D のうち遮断されなくなる割合)、S1 の場所最大 loss_block)。全文構成の測定は r3_run.py all (ModSecurity。R2 と同じ変種 t)。いずれも ≥ 5% を「損失大」とする (1%、20% を感度)。
- L3 (入力は IR と CRS 回帰テストの表だけ。ファイル単位に WAF を走らせない): 
  - ENGINE Off / bodyoff → 検知・遮断とも危険。ENGINE DetectionOnly → 遮断だけ危険 (検知は危険としない)。
  - 削除 (R_*・ctl_remove_*): 予測損失 = D のうち期待規則が削除される規則集合に入る割合 (L2 と同じ)。
  - T_KEY・T_COLL: 場所の種類 c ごとに、予測損失 = (その場所に載せ替えられる D のうち期待規則が除外対象の規則集合に入る割合)。場所に載せ替えられる D は、r3_pool の表 (ペイロードの発火変数の種類から作る。実行は使わない) で決め、場所の種類 c の基準 (r3_run.py base の c の標準場所での D') を使う。鍵なし COLL は c 全体、KEY は同じ c。
  - ファイルの予測 = 削除部分の予測損失と T の場所別予測の最大。≥ 5% で危険。
- 比較: R2 の L1、L2 を同じ真値で評価し、L3 の精度・再現率を並べる。DetectionOnly の区別だけの効果 (L3 から切り替えを外した版) も出す。判定基準は結果を見て変えない。変えたら「事後の変更」の別行。
- 評価は読み込めたファイルのみ。精度・再現率はリポジトリ単位のクラスタ bootstrap 区間付き。

## S3 Coraza (scripts/r3_run.py --engine coraza)
- 同じ載せ替え要求・同じ構成を Coraza (corazaWAF/coraza v3) で実行 (CRS v4.18.0、検出 PL4)。S1・S2 の真値を Coraza でも測り、ModSecurity との一致 (ファイル単位の損失の差、≥5% 判定の一致率、順位相関)・読み込める割合の差・Coraza での L3 の精度を results/r3_coraza.md に出す。
- Coraza は実行間で揺れうる ([redacted: related study name] の R3 で 1/1,001 を観測)。載せ替え損失は 1 回で測り、揺れを注記する。

## S4 FP 削減とのトレードオフ (scripts/r3_fp_tradeoff.py)
- [redacted: related study number] ([redacted: related study name]) の FP 予測器 ([redacted: name in unpublished related work]: CRS 引数経路の長さ曲線 × 良性 URL 引数プール) を再利用する。野生の ARGS 対象除外 (ctl_target_*、ut_*、COLL・KEY) を、予測器の設定の `excl` (除外する引数名) にあたる形に直す: 規則 id の集合 I と鍵 k のとき、I の規則について名前 k (大文字小文字無視) の引数の寄与を 0 にする。COLL の ARGS は I の規則の全引数。
- FP 削減 = 良性要求 ([redacted: related study number] の val、PL4 基準) の「いずれかの検知規則が発火する確率」の、除外前から除外後への減少 (percentage points)。規則ごとの発火確率は独立とみなす ([redacted: related study number] の予測器と同じ)。引数名がプールに出ない鍵は削減 0 (下限。被覆を併記)。
- 出す表 (results/r3_fp_tradeoff.md): ファイル単位の (FP 削減, S1 の損失) の散布の要約、型別・場所別の FP 削減の分布、「損失 1pt あたりの FP 削減」の中央値、損失 ≥5% で FP 削減が小さい (割に合わない) ファイルの割合、FP 削減が大きく損失が小さい (T_KEY の狙いどおり) ファイルの割合。
- 限界: FP の母集団は [redacted: related study number] の良性プール (一般の Web URL) であって、除外を書いた各サイトの実トラフィックではない。野生の鍵名が一般プールに出る頻度で見ているので、削減は下限寄りと読む。

## 出力
results/r3_loss.md、results/r3_linter_l3.md、results/r3_coraza.md、results/r3_fp_tradeoff.md。リポジトリ名・URL・ファイル内容は data/ のみ。到達点は [redacted: internal status label] (成功基準 = 型ごとの真の損失とチェック器の精度が、条件を振っても言える形で出る)。


# R6 ([redacted: task ID]): PL1・PL2 での測り直し (測る前に固定: 2026-11-30)
到達点 = PL1 と PL2 のそれぞれで、v1 の主張が成り立つか（§6 の判定）が、この節の commit より後に流した測定だけで出る。v1（Zenodo 10.5281/zenodo.24654476）は PL4 だけで測った。批判「実運用（PL1〜2 など）との距離が大きい」への答え（[redacted: internal decision record]）。v1 の数字と文は変えない。結果をどの版に入れて公開するかは、結果を見て本人に伺う。

## 0. 目的と問い
- Q1: PL1・PL2 でも、中央値のファイルはほとんど検知を失わないか（v1: 上限 t で 0.2%、書かれたとおり w で 0%）。
- Q2: 広い削除かエンジンの切替を持つファイル（群 G。v1 の 817 件中 190 件）とそれ以外の差は、PL1・PL2 でも成り立つか（v1: 5% 以上を失う割合が t で 91.6% 対 4.5%、w で 32.6% 対 0.6%）。
- Q3: 同じファイルで、PL を下げると損失はどう動くか（PL4 との対）。
- Q4（補助）: 遮断の量（loss_949・loss_int）でも Q2 の差は同じか（v1.1 の比較の PL1・PL2 版。[redacted: internal decision record]）。
- 測るのは ModSecurity だけ。Coraza は測らない（v1 の主張は ModSecurity の値。Coraza v3.0.4 の失敗は R5 で既知の修正済みの不具合と分かり、現行版での比較は別のラウンドの扱い。[redacted: internal decision record]）。

## 1. 基準（PL ごと。p = 1, 2, 4）
- 検査器は libmodsecurity 3.0.17 と CRS 4.18.0（data/engine/rules。v1 と同じ取得物）。入力は v1 と同じ回帰テストの表（data/r2/tests.tsv・tests_meta.jsonl。3,967 要求、正例 P = 3,269）。
- 構成: data/engine/base_pl{p}.conf = base_pl4.conf の id:900000 の行の setvar だけを tx.blocking_paranoia_level=p・tx.detection_paranoia_level=p に替えたもの。検知と遮断の PL は同じにする。ほかの行（SecRuleEngine DetectionOnly、本文の検査 On、読み込む規則の並び。閾値は CRS 既定）は変えない。介入を見る構成 base_on_pl{p}.conf は、SecRuleEngine の行だけを On に替えたもの（r3_base.sh と同じ置き換え）。
- D_p = P のうち、検知の基準（DetectionOnly）で期待規則がすべて発火する試験（v1 の D と同じ決まり）。as-is の段は modsecr の出力（R2 の形）、全文構成の段は modsecr_i -v の出力（R3 の形）で決め、両方が同じ集合になることを確かめる。
- DB949_p = P のうち、検知の基準で 949110 が発火する試験（as-is の loss_949 の分母。v1 の DB 3,249 と同じ決まり）。
- DBint_p = D_p のうち、介入の基準（SecRuleEngine On）で介入が起きる試験（全文構成の loss_int の分母。r3_run.py の engine_base と同じ決まり）。
- 記述として出す（判定には使わない）: |D_p|・|DB949_p|・|DBint_p|、D_p の系統（試験の規則 ID の上位 3 桁）の構成、D_p にあって D_4 にない試験の数。

## 2. 集合
- v1 のファイルの同一性（repo・path・sha）で固定する。計画どおりの集合 = loss.jsonl で status が asis か after_drop で、t・w の両方を測れたファイル（P0 で 817、P1 で 872）。全文構成の集合 = r3/all.modsec.jsonl で status が asis か after_drop で、t を測れたファイル（P0 で 960、P1 で 931）。型は v1 の ir.jsonl をそのまま使う（作り直さない）。
- 測るのは、as-is がこの 2 つの P の和の 925 件、全文構成が 1,070 件（v1 は ir.jsonl の 1,533 行すべて）。v1 で読めなかったファイルと除外レコードのないファイルは集合の外なので測らない。読み込みは PL に依らない（PL は実行時の TX 変数で、読み込む規則と除外の文は同じ）。
- 読めないファイルの扱いは v1 と同じ。as-is は r2_loss.py の settle、全文構成は r3_run.py の settle を使う（読み込みエラーの文を除いて読み直す。上限は v1 のコードと同じ 60 回）。
- PL p で status が v1 と変わったファイル（読めない・実行の失敗）は、数と区分を出して、その PL の集合から外す。PL どうしの対の分析は、比べる両方の PL で測れたファイルだけで行う。

## 3. 量（PL ごと）
- as-is（R2 の形、modsecr）: loss(t)・loss(w)（分母 D_p）、loss_949(t)・loss_949(w)（分母 DB949_p）。t は条件つきの ctl を条件なしで当てた上限、w は原文のまま（v1 と同じ）。
- 全文構成（R3 の all の形、modsecr_i）: loss(t)（分母 D_p）、loss_int（分母 DBint_p）。
- 出力の各行に、v1 の欄（status・dropped・lost・loss・loss_block・fam）に加えて、失った試験の idx の並び、PL、ビルドの sha256（ライブラリとドライバ）、git の SHA、開始と終了の時刻（ISO 8601、JST）を入れる。

## 4. 載せ替え（対象除外の段）は外す
- 理由 1: 主張の数（as-is の t・w と全文構成）に使っていない。R6 の問いには要らない。
- 理由 2: ペイロードの表（r3_pool）と場所ごとの基準 D'(L) は PL4 の D から作ってある。PL を下げると期待規則が発火しない場所が増え、被覆不足（|D'(L)| < 20）の数が PL で変わる。PL の差と被覆の差が混ざるので、表を PL ごとに作り直す決まりを先に決める必要がある。
- 理由 3: 時間。1 ファイルで最大 100 場所 × 最大 600 ペイロードの要求を検知と介入の 2 回流す。R3 の tgt（ModSecurity、3 並列）は 10-04 07:17 に始まり、10:40 の commit（4bbca2e）の記録で 388 件中 88 件だった。PL ごとに locbase の測り直しも要る。
- 入れるときは、表の作り方と判定を決めた小節をこの節に足して commit してから測る。

## 5. 測る前に固定する分析
共通: 集計は v1 と同じく numpy。区間はリポジトリ単位のクラスタ bootstrap（B=2000、シード 17、95% パーセンタイル）。分位点は numpy の percentile の既定。損失の割合と 1%・5%・20% の線は、その PL の分母（D_p など）に対するもの。型と群は IR から決まり、PL に依らない（v1 と同じ定義）。
- 群 G = R_WIDE・R_TAG_WIDE・R_TAG_HUGE・ENGINE:off・ENGINE:bodyoff のどれかを持つファイル（r4_dist §3.1 と同じ。DetectionOnly は入れない）。「それ以外」= G でないファイル。
- R_ID だけ = 主要型（R_ID・R_WIDE・R_TAG_NARROW・R_TAG_WIDE・R_BLOCKEVAL・T_COLL・T_KEYRE・T_KEY・ENGINE）のうち R_ID だけを持つファイル（results/r2_loss.md と同じ）。広い削除 = R_WIDE・R_TAG_WIDE・R_TAG_HUGE のどれかを持つファイル。
- A1 分布: PL・集合（計画どおり・全文構成）・P（P0・P1）・量ごとに、分位点（0・中央値・75・90・最大）と、=0・≥1%・≥5%・≥20% の割合。中央値と ≥5% に区間。区間表（0、(0,1%)、[1,5%)、[5,20%)、[20,50%)、[50,80%)、[80,100%]）も出す。
- A2 主張の比較: G の ≥5% の割合 a、それ以外の ≥5% の割合 b、差 a − b（区間は、同じ bootstrap の標本で a と b を求めた差のパーセンタイル）。量は as-is の t・w、loss_949 の t・w、全文構成の t・loss_int。≥5% のファイルのうち G の割合は記述だけ出す（[redacted: internal decision record] で "concentrated" をやめたため）。
- A3 型の行: R_ID だけのファイルの ≥5%（t・w。件数/分母）。広い削除を持つファイルの ≥5%。広い削除を持ち ENGINE・R_BLOCKEVAL を持たないファイルの ≥5%（v1 では事後の数。R6 では先に固定する）。
- A4 PL4 との対: 両方の PL で測れたファイルで Δ = loss_p − loss_4（ポイント）。Δ の分位点（10・25・50・75・90）、Δ < 0・= 0・> 0 の数（|Δ| ≤ 1e-9 を 0）、5% の線の移り（PL4 で ≥5% から PL p で <5%、その逆）、loss_p と loss_4 の Spearman。a・b の PL4 からの差（同じ bootstrap の標本で両方の PL を求めた区間）。PL4 の値は §8 段 4 の測り直しを使う。段 4 を流さなかったときは v1 の値を使う（段 1 の較正で一致を確かめた場合に限る）。
- A5 遮断の量の補助行（v1.1 と同じ形）: loss_949 で R_BLOCKEVAL を持つファイルを除いた a・b、loss_int で ENGINE:detectiononly を持つファイルを除いた a・b（どちらも、定義どおりに遮断を失う書き方を除く）。
- A6 定義どおりの確認（発見としては書かない）: 静的な Off の損失 100%。静的な DetectionOnly の検知損失の中央値 0% と loss_int の中央値 100%。要求本文の検査を切るファイルの損失と、D_p のうち期待規則がすべて phase 1 の試験の割合との比較（v1 の 88.3% の説明と同じ形）。
- A7 同じ試験での比較（補助）: D_p ∩ D_4 の試験だけで、各ファイルの PL p と PL4 の損失を求め（どちらも R6 の測定。§3 の idx の並びから）、A4 と同じ要約を出す。PL を下げたときの動きのうち、試験の顔ぶれが変わった分と、同じ試験での違いを分ける。段 4 がなければ出さない。
- A8 ファイルから計算した損失（補助）: ENGINE を持たないファイルで、消した規則の和集合の割合（D_p で求める）と loss(t) の Spearman（r4_dist §4.1 と同じ定義）。

## 6. 判定の線（測る前に固定）
- 主の判定は、計画どおりの集合・P0・as-is の t。PL1 と PL2 を別々に判定する。w も同じ線で判定して t と並べる（v1 と同じく、w は上限 t に添える値として書く）。
- 向き: a − b の 95% 区間の下限が 0 より大きい。
- 大きさ: a − b が、同じ集合・同じ量・同じ P の PL4 での a − b（出どころは A4 と同じ）の半分以上（v1 の値では、t は 87.1 ポイントなので 43.6 以上、w は 32.0 ポイントなので 16.0 以上）。
- 判定: 向きと大きさの両方 → 「PL p でも主張の向きは成り立つ」。向きだけ → 「向きは同じだが差は小さくなる」。向きが立たない → 「PL p では主張の向きが崩れる」。
- 主張の 1 文目: 中央値の loss(t) と loss(w) がどちらも 1% 以下なら、「中央値のファイルはほとんど失わない」が PL p でも言える。
- 型の線（[redacted: internal decision record] と同じ線）: R_ID だけのファイルの ≥5%（t）が 5% を超えたら、PL p では R_ID の文を弱める。広い削除を持つファイルの ≥5%（t）が 50% を下回ったら、PL p では広い削除の文を弱める。
- 感度: 全文構成の集合の t、P1、系統をそろえた損失、loss_949・loss_int に同じ線（向きと大きさ。PL4 の値は同じ行のもの）を当て、主の判定と並べた表にする。主の判定と違う行があれば「感度で揺れる」と書き、どの行かを書く。感度の行は主の判定を変えない。
- 系統をそろえた損失: v1 の 7 系統（D ≥ 50 の 920・932・933・934・941・942・944）の loss_f の単純平均 loss_eq7（results/r4_measure2.md §1 と同じ定義。分母はその PL の D_p の系統の件数）。PL p で D_p が 20 件未満になる系統はその PL で外し、注記する。PL p で D_p ≥ 50 の系統の顔ぶれが 7 系統と違えば、その系統での平均も並べる。≥5% と a・b は loss_eq7 で求める。

## 7. 事後の扱い
- この節にない表・行・線は、出力と本文で「事後（日付）」と印を付ける。印は 2 つ: 「R6 計画で固定」（この節。本文に commit の時刻を書く）と「事後」。
- 判定の線は結果を見て変えない。変えるときは「計画の変更（日付・理由）」の小節をこの節に足して commit し、変える前の線の結果も並べる。
- 報告のスクリプト（scripts/r6_report.py）はこの節の分析だけを実装し、段 2 の出力を取り込む前に commit する（段 1 の PL4 の出力で試してよい）。計画にない表には、スクリプトが「事後」と印を付ける。

## 8. 環境・手順・時間
- 実行場所は [redacted: machine name]（[redacted: machine description]）。[redacted: internal rule reference]。[redacted: machine name] は使わない（[redacted: personal or business software and internal note]）。[redacted: machine name] は集計と 15 分未満の試走だけ（`EXP_HOST=[redacted: machine name]:<理由> nice -n 15`）。[redacted: machine name] の Colima＋Docker は使わない（[redacted: machine name] の CPU を使う点は同じで、[redacted: machine name] に比べて利点がない）。
- libmodsecurity: [redacted: machine name] にある [redacted: absolute path] を読むだけで使い、組み直さない。11-19 に [redacted: related study name] の [redacted: related study script] で組んだもの。取得物は v3.0.17 のリリースの tarball（sha256 f283b33d…671a50 を照合済み）、ヘッダの版は 3.0.17、libmodsecurity.so.3.0.17 の sha256 の先頭は 2f61e477d9a50155。依存は PCRE 8.39（jammy の .deb、JIT あり）・YAJL 2.1.0・libxml2 2.9.13 で、curl・Lua・MaxMind・LMDB・ssdeep はなし。v1 の全文構成（[redacted: machine name] の WSL、aarch64）と同じ組み方。configure の表示は "v3.0.16-70-g19257539" だが、取得物とヘッダは 3.0.17。組み直しが要るときは同じスクリプトで組む（sudo と apt は使わない）。
- ビルドの違い: v1 の as-is（R2）は [redacted: machine name] の brew の modsecurity 3.0.17（PCRE2・Lua 5.5・MaxMind・curl）で測った。R6 の as-is は PCRE が違うビルドになるので、段 1 で v1 と照らす。
- ドライバ: release/code/drivers/modsecr/main.cc と drivers/modsecr_i/main.cc を、[redacted: machine name] の g++ 15.2（-std=c++17 -O2）で ms3 に対してビルドする（リンクの指定は [redacted: related study name] の [redacted: related study script] の build と同じ）。出力は data/engine/linux/{modsecr,modsecr_i}。sha256 と ldd を results/r6_env.md に書く。ビルドは、この計画の commit と[redacted: internal role]の確認の後。
- 実行のコード（この計画の commit の後に書いて commit する）: r2_loss.py と r3_run.py の測り方は変えず、PL・出力先・バイナリの場所・測るファイルの一覧を引数で選べる形にする（PL4 なら v1 と同じ動き）。§3 の欄を足す。一時ファイルの名前に PL を入れる。r3_run.py は読み込み時に pool.jsonl を開くので、送るか、all の段では開かないようにする。
- 段（この順）:
  - 段 0: ドライバのビルドと、PL1・PL2・PL4 の基準（検知・介入）。
  - 段 1: 較正（PL4）。(a) R6 の PL4 の基準を v1 の基準と照らす（as-is は data/r2/base_pl4.tsv、全文構成は data/r3/base_det.modsec.tsv・base.modsec.tsv）。D（2,261）・DB949（3,249）・DBint の顔ぶれが一致すること。発火集合が違う試験の数も出す。(b) 計画どおりの集合（P0）から 60 件を選ぶ（G から 20、それ以外で 0 < loss(t) < 5% から 20、それ以外の残りから 20。各層で sha1(repo + "/" + path + "r6cal") の小さい順）。v1 で R2 の t と R3 の t が違った 6 件（r4_dist §7.5）も足す（as-is の値が v1 の R2 と R3 のどちらと同じかで、違いがビルドから来るか手順から来るかが分かる）。この 66 件（重なれば減る）の PL4 の as-is と全文構成を測り、v1 の行と照らす（status・dropped_n・lost・loss・loss_block。全文構成は lost_block・n_D・n_DB も）。照合は [redacted: machine name] で行う。すべて一致すれば段 2 へ。as-is だけが違うときは止めて[redacted: internal role]に戻す（[redacted: machine name] に PCRE2 のビルドを足すか、as-is だけ [redacted: machine name] の brew で流すかを決めてもらう）。全文構成が違うときも止める。
  - 段 2: PL1（as-is → 全文構成）。段 3: PL2。段 4: PL4 の測り直し（A4・A7 の相手。v1 と値が違うファイルの数も出す）。
- 並列と nice: 8 並列（exp_run の [redacted: machine name] の既定）。nice 15（exp_run の既定。スクリプトの中も nice -n 15）。段を始めるときに load1 が 8 を超えていたら 4 並列にする。11-30 03:05 の [redacted: machine name] は load 0.05・MemAvailable 42GB で、[redacted: other jobs on the host]。R6 のプロセスは oom_score_adj を 800 にし（子に継がれる）、メモリが足りなくなったら R6 が先に止まるようにする。MemAvailable が 8GB を切ったら次のファイルを始めずに待ち、3GB を切ったら止める。他のジョブには触らない。
- 時間の見積もり: v1 の記録では、R2 の as-is（[redacted: machine name] の [redacted: machine description]、3 並列、1,533 行）は最初の出力（10-03 16:42）から loss.jsonl の最後の書き込み（17:31）まで約 50 分、約 2.5 ワーカー時。R3 の全文構成（[redacted: machine name]、3 並列。Coraza の 3 並列と同時）は出力とログに時刻がなく、tgt（ModSecurity、367 件）と合わせて 10-04 07:17〜16:32 の 9 時間 15 分以内としか言えない。1 ファイルの仕事は、as-is が 3,967 要求の実行 1〜2 回、全文構成が D と DBint の実行 1 回ずつで、ほぼ同じと見る。R6 は 1 つの PL で as-is 925 件と全文構成 1,070 件、多めに見て合わせて 4〜5 ワーカー時（1 ワーカーの速さは [redacted: machine name] と同じと置き、速くなる分は数えない）。8 並列で約 35 分、並列の割り引き 1.5 倍で 1 つの PL が 1 時間弱。段 2〜4 で 2.5〜3 時間、段 0・1 を足して 3〜3.5 時間。4 並列なら 6〜7 時間。PL1・PL2 は動く規則が少ないので短くなりうる（数えない）。段 1 の実測で見積もりを直し、[redacted: internal note file] に書く。
- 止め方: data/r6/STOP を置くと、走っているファイルを終えてから止まる。再開は STOP を消して同じコマンド（済みの行は飛ばす。最後の行が途中で切れていたら捨てて測り直す）。急ぐときは `exp_run.py kill --host [redacted: machine name] --tag <タグ>`（そのタグのプロセスグループだけ）。タグは [redacted: related study name] の [redacted: related study tag] などと重ならないよう [redacted: run tag] にする。実行の失敗（run_fail・timeout・exception）が 1 つの PL で 10 件を超えたら止めて[redacted: internal role]に戻す（v1 の as-is では P0 で 1 件）。
- コードとデータの送り方: コードは commit したものだけを git archive で [redacted: machine name] の [redacted: absolute path] に送り、SHA を .exp_sha に書く（exp_run.py sync は HEAD が [redacted: machine name] の bare と同じかを確かめるので、[redacted: machine name] に触れないならこの手順。sync を使うなら先に [redacted: machine name] へ push する）。data は exp_run.py put で送る（ir.jsonl・r2/tests.tsv・r2/tests_meta.jsonl・engine/rules・engine/base_pl4.conf と、[redacted: machine name] で v1 の出力から作った測るファイルの一覧）。v1 の出力は送らない。結果は exp_run.py fetch で [redacted: machine name] に取り、集計は [redacted: machine name] で行う。

## 9. 測る前に固定したことの示し方（R3 の反省、[redacted: internal decision record]）
- この節の commit → 実行のコードと報告のスクリプトの commit → 段 0 の順に進める。各出力の行とログに時刻を入れ、最初の出力の時刻がこの節の commit より後であることを results/r6_env.md の冒頭に書く。
- この節の commit の後に計画を直すときは、元の文を消さずに「変更（日付・理由）」の小節を足して commit し、それから該当する分析を流す。

## 10. 出力
data/r6/pl{1,2,4}/（基準の tsv、asis.jsonl、all.jsonl。data/ は git の外）、results/r6_env.md（環境・ビルド・較正・所要時間）、results/r6_pl.md（A1〜A8 と §6 の判定）。リポジトリ名・URL・ファイルの内容は出さない（v1 と同じ）。
