# Which WAF Exclusions Lose Detection? Measuring Public ModSecurity and CRS Exclusion Files Against the CRS Regression Suite

Nobuo Otoi
ba-cybersecurity.com, Tokyo, Japan

Technical report, version 1.1, November 2026
DOI: 10.5281/zenodo.24659279

## Abstract

Operators silence false positives in ModSecurity with the OWASP Core Rule Set (CRS) by writing exclusions; we found no measurement of how much detection published exclusions remove. We tried to run configurations from 1,009 public files (1,002 with exclusion records) against the CRS regression suite. Across 817 files from 519 public repositories, measured with ModSecurity v3.0.17 and CRS 4.18.0 at paranoia level 4 on the 2,261 CRS regression tests that the baseline detects as expected (two thirds of them Java and remote-command-execution tests), the median file loses 0.2% of detection when every conditional exclusion is applied to every request (an upper bound for the exclusions we extracted, in all but one file) and 0% as written. Of the files that remove ten or more rules at once, by ID list or range, tag or message, or switch the rule engine or request-body inspection off (23.3% of files), 91.6% lose 5% or more under the upper bound (32.6% as written), against 4.5% of the other files (0.6% as written; post hoc); with the seven largest rule families weighted equally, 94% and 11% (33% and 1% as written). A re-measurement at paranoia levels 1 and 2, under a plan fixed before it ran, shows the same pattern. Removals lose about what the file predicts; how engine switches act differs between ModSecurity v3.0.17 and Coraza v3.0.4, a 2023 release, and shows only in execution. The measure is detection lost on a regression suite, not the ease of attacking a live site.

## 1. Introduction

A WAF running the CRS raises false positives, and the documented remedy is to keep the rules and write an exclusion [crsdoc]. A rule removal deletes rules by id, id range, tag or message; a target exclusion stops a rule from inspecting one request variable, such as a named argument or a whole collection; an engine switch turns the rule engine off or into detection-only mode, or turns request-body inspection off. Each is written by hand and can be made conditional on the request through a runtime `ctl` action.

Every exclusion trades detection for fewer false alarms. The CRS documentation explains how to write exclusions [crsdoc] but not how often each kind is written or what it removes, and we know of no study that measures this for published exclusions (Section 2). The closest work, AutoEx, generates exclusions from audit logs [reyes2026]; we measure exclusions that operators wrote.

**What we measure.** We run the official regression tests (REQUEST-9* files, 3,967 requests) against a baseline and keep the set D of inputs on which every expected rule fires (|D| = 2,261; Section 5). loss(f) is the fraction of D on which at least one expected rule no longer fires under configuration f; two blocking quantities are defined in Section 5.

**The strongest objection and our answer.** A regression suite is not the wild, and a conditional exclusion removes detection only where its condition holds. We therefore define the quantity as above and never translate it into attack success, and we report two variants: an upper bound, which applies every runtime `ctl` action to every request, and the exclusions as written, whose conditions may never hold on the suite's requests.

**Claim.** Across 817 files from 519 public repositories, measured with ModSecurity v3.0.17 and CRS 4.18.0 at paranoia level 4 on the 2,261 CRS regression tests that the baseline detects as expected (two thirds of them Java and remote-command-execution tests), the median file loses 0.2% of detection when every conditional exclusion is applied to every request (an upper bound for the exclusions we extracted, which held for 816 of the 817 files; Section 5) and 0% as written. Of the files that remove ten or more rules at once, by ID list or range, tag or message, or switch the rule engine or request-body inspection off (23.3% of files), 91.6% lose 5% or more under the upper bound (32.6% as written), against 4.5% of the other files (0.6% as written; post hoc). With the seven rule families of at least 50 tests in D weighted equally instead of by their tests, the rates are 94% and 11% (33% and 1% as written; Section 6.1). At paranoia levels 1 and 2 the same pattern holds (93.7% and 4.5%, 91.6% and 4.9%; Section 6.6).

The files are those found in public repositories; we did not observe whether they were deployed. The relation is an association: a wide removal alone occurs in 5 or 6 files per shape, so an effect of the shape is not shown. That switching the rule engine off removes detection follows from its definition; turning request-body inspection off loses a median 88.3% under ModSecurity v3.0.17, in line with its documented skipping of phase-2 rules, against 56.9% under Coraza v3.0.4, a 2023 release, for runtime switches (Sections 6.4 and 8); and under the upper bound every runtime switch applies to every request. The rates hold in the 960 files of the relocation measurement (95.5% and 4.0%) and in P1 (91.4% and 4.6%). For removals the file largely tells the loss: the loss computed from it equals the executed loss in 288 of 346 removal-only files (Section 4; rank correlation 0.84 with the removed share, partly by construction, Section 6.3). Execution also shows what target exclusions lose once the suite's values sit in the excluded location (Section 6.5).

Analyses carry one of four marks (Section 5): fixed before the as-is measurement; in the plan for the second measurement, committed after part of that measurement had run; fixed before the paranoia-level re-measurement (plan committed before it ran); or post hoc. The claim's medians are of the first kind; its split by the two shapes, and the shares within it, are post hoc, but at levels 1 and 2 of the third kind.

**Contributions.** A collection of 1,393 files from 775 repositories (1,002 with an exclusion record), with the queries, dates and removal rules needed to repeat it (a repeat will not return exactly the same files, and the file list is not released); a parser that sorts exclusions into shapes; executed loss for 817 files by shape; a relocation measurement for target exclusions; and a static checker, a second engine and a false-positive comparison.

## 2. Background and related work

**How exclusions work.** ModSecurity and Coraza share the SecLang syntax. Configure-time directives such as `SecRuleRemoveById`, `SecRuleRemoveByTag` and `SecRuleUpdateTargetById` delete rules or strip a variable from a rule's targets, and runtime `ctl` actions such as `ctl:ruleRemoveById` and `ctl:ruleRemoveTargetById` do the same for one transaction. The CRS documentation describes these as the intended tuning mechanism and places runtime exclusions before the CRS rules and configure-time ones after them [crsdoc]. Our parser also reads the directives and `ctl` actions that set the rule engine to off or detection-only or turn request-body access off (Section 4).

**Misconfiguration studies.** Yin et al. characterised real misconfigurations in commercial and open-source systems by type, cause and impact [yin2011], and Wool found frequent guideline violations in the rule sets of deployed corporate firewalls, with complexity correlated with the number of risk items [wool2004, wool2010]. These studies judge a configuration against a checklist rather than run traffic through it.

**Mining public configurations.** Rahman et al. identified security smells in infrastructure-as-code scripts [rahman2019], replicated the study for Ansible and Chef [rahman2021] and characterised misconfigurations in Kubernetes manifests from open-source repositories [rahman2023]; Riggio and Pautasso did so for GitHub workflow files [riggio2025]. Xu and Marinov proposed mining container images for configuration data [xu2018], and ConfEx automates the extraction of text configuration files in the cloud [tuncer2018]. We follow this line, and our checker resembles these linters, but we execute the exclusions instead of counting patterns.

**False positives and tuning in CRS-based WAFs.** Work on CRS-based WAFs has mostly addressed false positives or detection quality: ModSec-Learn uses CRS rules as features of a learned model to improve the trade-off between detection and false positives [scano2025], and Reyes Narváez et al. compare false positives across CRS paranoia levels [reyes2025]. WAF tests often use fixed or generated inputs that pass a WAF [appelt2018]; we use the official regression tests as a fixed oracle and vary only the exclusion file. The closest work, AutoEx, generates exclusions from audit logs and reports that detection on the authors' own payloads is preserved [reyes2026]; we measure exclusions that operators published.

**Search for prior work.** In November 2026 we searched (web search and Crossref) with several phrasings of "rule exclusion", "detection loss", "ModSecurity" and "CRS" and found no study that measures the detection removed by exclusions operators published. We do not assert that none exists.

## 3. Population

**Collection.** On 2026-10-03 we ran 14 queries against the code-search endpoint of the GitHub REST API (Appendix A): removal directives, runtime `ctl` actions, two file names of the CRS exclusion templates and the annotation that carries ModSecurity snippets in ingress configurations. The endpoint searches default branches of non-fork repositories, caps each query at 1,000 results and returns totals that vary by a few percent between calls, so we split each query by file size until every range returned at most 1,000; none stayed saturated. The queries returned 14,079 hit rows from 2,380 repositories (a sum over queries).

**Removal steps.** Appendix A (Figure 1) tabulates the steps. We merged hits by (repository, path) and dropped files without an actual exclusion directive, documentation files, files under core-rule-set or vendor directory names, files owned by the CRS, ModSecurity or Coraza projects, files whose normalized hash equals a file in one of twelve official CRS releases (3.3.9, 3.3.10 and all ten from 4.24.0 to 4.30.0; 457 hashes), and exact duplicates after normalization (line endings, comments, blank lines and whitespace). The final population P0 has 1,393 files in 775 repositories; repositories are the unit of all bootstrap intervals.

**Files without extractable exclusions.** 391 of the 1,393 files (28%) yielded no exclusion record (207 snippets without an exclusion, 175 exclusion-like strings inside code or data, 9 in a format our extractor does not read). The other 1,002 yielded 16,827 records (median 2 per file, maximum 941).

**Sensitivity population P1.** P1 was defined after checks of the removal steps (Appendix A) and written into the analysis plan fixed before the measurements. It drops the 140 files (65 repositories) whose exclusion lines all occur in the official line set (the exclusion lines of the twelve releases) and adds 140 files (111 repositories) from the 632 removed by the path rule: those sharing less than half their lines with the official line set, with an exclusion line of their own, not owned by those projects and not duplicating a P0 file. P1 has 1,393 files in 837 repositories, the same size as P0 by coincidence. In P1, R_TAG_WIDE falls from 12.6% to 6.9% of files and R_TAG_HUGE from 11.3% to 6.0% (Section 4), so at least 59 of the 126 P0 files with R_TAG_WIDE are among the 140 dropped. P0 is primary; Appendix G gives Table 1 and Figure 2 for P1.

**Denominators.** Type prevalence uses the 1,002 files (586 repositories) with at least one exclusion record. Loss is measured on 1,009 files: the extra seven contain only `ctl:requestBodyProcessor` actions, which select a body parser and are not exclusions; they stay in the distribution (we call every collected file an exclusion file), and none reaches 5%. Of the 1,009, 741 load as written, 77 after statements the engine rejects are removed, and 191 not at all. One of the 77 hit the retry limit and could not be run as written (Section 5), so the distribution covers 817 files (741 + 76) from 519 repositories.

## 4. Exclusion shapes

**Intermediate representation.** A parser reads each file and writes one record per exclusion: a kind (removal by id, tag or message; runtime removal; target removal; engine switch), the ids, tags or messages it names, the collection and key of a target exclusion, and a scope: everywhere (none), under a URI condition (uri), under another condition (other) or inside an enclosure such as `<Location>` (loc). Ids, tags and messages are expanded against CRS 4.18.0 (tags and messages as partial-match regular expressions) to give n_rules, the number of rules a record touches; an id absent from 4.18.0 counts zero. Shapes follow the fixed rules of the analysis plan.

**Shapes.** The shape definitions are those of the analysis plan fixed before the measurements. A file has a shape if any of its records has it, so shapes overlap.

- R_ID: removal by id (or id range) expanding to 1 to 9 rules; R_WIDE: 10 or more. R_TAG_NARROW, R_TAG_WIDE, R_TAG_HUGE: removal by tag or message expanding to 1 to 9, at least 10, and at least 30 rules. R_UNMATCHED: a removal that expands to no rule of CRS 4.18.0.
- R_BLOCKEVAL: a removal of one of the three rules that evaluate the anomaly score and make the blocking decision (949110, 949111, 959100).
- T_COLL: a target exclusion on a whole collection; T_KEY: on a literal key; T_KEYRE: on a regular-expression key; T_AUTH: on a key whose name belongs to a fixed list of credential-field words.
- ENGINE: a switch of the rule engine (off or detection-only) or of request-body inspection (off), static or runtime.
- ACTION_DOWN: an update of a rule's actions that adds `pass` or `nolog` (6 files, 0.6%); its loss is not tabulated.
- G_BROAD: a broad exclusion with no condition at all (scope none).

**Main shapes and "only".** The analysis plan fixed before the measurements asks for files with "that shape only" but does not list the shapes. We use nine main shapes: R_ID, R_WIDE, R_TAG_NARROW, R_TAG_WIDE, R_BLOCKEVAL, T_COLL, T_KEYRE, T_KEY and ENGINE; "X only" means a file has X and no other main shape. R_BLOCKEVAL has no "only" set, since a removal of a blocking rule is also an R_ID, R_WIDE or R_TAG record. The list was written into the report script during the as-is measurement, when partial loss output (102 files) already existed, so it is post hoc, and the "only" sets of the two planned contrasts rest on it (Section 5).

**Prevalence.** Among the 1,002 files with at least one record, the commonest shape is R_ID, in 437 files (43.6%, 95% interval 39.7–47.6) and in 53.1% of the 586 repositories. R_UNMATCHED is present in 37.6% of files (377; Appendix B), T_KEY in 26.6%, G_BROAD in 21.0%, ENGINE in 18.5% (switching off 9.0%, detection-only 7.6%, request-body inspection off 3.9%), T_COLL in 18.2%, R_BLOCKEVAL in 18.1% (181 files, interval 15.5–20.8), R_TAG_WIDE in 12.6%, T_AUTH in 12.5%, R_TAG_HUGE in 11.3%, R_WIDE in 4.9%, T_KEYRE in 3.6%, R_TAG_NARROW in 2.4% and ACTION_DOWN in 0.6%.

**Does the expansion match the engine?** For the 346 files that have only removal records and load as written, the share of D our expansion predicts to be removed equals the measured loss in 288 (83.2%), including 23 of the 31 with tag or message removals; in the other 58 the measured loss is higher in 56 (by 1 or 2 inputs in 35, by 65 to 81 in 21) and lower in 2. The output keeps only counts of lost inputs, so the sets of removed rules cannot be compared, and we have not shown that our tag and message matching equals the engines'.

## 5. Measuring detection loss

**Engine, baseline and inputs.** The engine is ModSecurity v3 (libmodsecurity 3.0.17) with CRS v4.18.0 at paranoia level 4 for detection and blocking, reused with its drivers from an earlier setup of ours. Each paranoia level adds rules to those below it [crsdoc], so at level 4 tests of every level can fire; many deployments run lower levels, at which we repeated part of the measurement (below). Of the 3,967 regression-test requests (REQUEST-9* files), 3,269 have an expected rule and 698 do not. The baseline runs in DetectionOnly mode, which records firing rules without interrupting. The relocation measurement runs each file's full configuration (variant t, below) and its target exclusions alone with relocated values, also under SecRuleEngine On to record interruptions.

**The set D.** Of the 3,269 positive inputs, 1,008 (30.8%) fall outside D because their single expected rule, in 1,005 cases a phase-2 rule, does not fire at baseline (99.4% still raise 949110). The drop is uneven: 607 of the 731 SQL-injection inputs (family 942, 83%) and 74 of the 154 cross-site-scripting inputs (941, 48%) fall out, and the stored output does not show whether the conversion of the tests into requests (Appendix A), the engine or an assumption of a test is the cause. In D, family 944 (Java) has 1,085 inputs (48.0%) and family 932 (remote command execution) 393 (17.4%), while SQL injection has 124 (5.5%). The families that files touch most often weigh little: at least 39.9% and 30.5% of the 1,002 files remove or target-exclude a rule of family 942 or 941, which hold 5.5% and 3.5% of D. Every loss here weights D by its tests; Section 6.1 weights families equally. By the highest paranoia level of the expected rules, D has 1,348 inputs at level 1, 476 at level 2, 413 at level 3, 22 at level 4 and 2 untagged.

**Loss.** Another rule may still detect an input whose expected rule no longer fires, so loss(f) counts lost expected detections, not undetected inputs. Two blocking quantities are kept apart: the anomaly-rule loss, loss_949, is the fraction of the 3,249 inputs on which rule 949110 fires at baseline that no longer fire it (as-is stage, DetectionOnly baseline); the interruption loss, loss_int, is the fraction of the inputs of D (of D'(L) for a location, below) that the baseline interrupts under SecRuleEngine On and the configuration no longer interrupts (relocation measurement). Table 1 and Section 6.1 use loss_949, Table 2 both, Section 6.5 loss_int.

**Configurations, upper bound and as written.** For each file the harness builds a configuration from the baseline plus the records the parser extracted, not the file: custom rules without a runtime `ctl` action, `Include` directives, thresholds and other directives are not loaded. Variant w (as written) loads each rule that fires `ctl` actions as written, with conditions evaluated on requests that all come from 127.0.0.1:50000 and go to 127.0.0.1:80. Variant t (upper bound) replaces it by an unconditional rule that keeps only its `ctl` actions, so every extracted `ctl` exclusion applies to every request; it bounds the extracted exclusions where their condition holds, not everything a file does. The bound holds for 816 of the 817 files: one file (the same in P1) loses 87.9 points more as written, crossing 5%, and its parsed records, which carry no actions besides `ctl`, do not show why. Files with only static directives have w = t. We use t as the primary measure and report w beside it. Appendix C lists six departures from the file as written, such as dropping `<Location>` enclosures (84 files), with their direction and counts.

**Loadability.** Each configuration is asis (loads as written), after_drop (loads after statements the engine rejects are removed) or unloadable. In the as-is measurement, 741 of 1,009 files load as written (73.4%), 77 after removal (7.6%) and 191 not at all (18.9%); the after_drop files lose more (5% or more in 36.8% of the 76 measured, against 23.5% of the 741). The as-is code removes one statement per attempt and allowed 60 attempts where the analysis plan fixed before the measurements says 30, a deviation (the plan for the second measurement says 60). In the ModSecurity stages and in Coraza's target-exclusion configurations no file loaded only after more than 30 attempts; one Coraza full configuration loaded after 107 statements were removed, by code that can remove several per attempt and records no attempts. One as-is file reached the limit and was measured without a check that it loaded; it could not be run as written and is outside the 817. The relocation measurement uses another loadability rule and loads 960 files (95.1%), not comparable with the as-is 81.1% (Appendix E); loss under t agrees between the stages for 811 of the 817 files measured in both.

**Statistics.** Intervals are 95% percentile intervals from a bootstrap that resamples repositories (2,000 resamples, seed 17), because files from one repository are not independent. For small sets and point masses a median's interval collapses, so Table 1 gives counts and shares at 5%, and differences of medians come with leave-one-repository-out ranges. There is no adjustment for multiple comparisons; the results are descriptive.

**Relocation of values for target exclusions.** A target exclusion with a named key removes detection only if the suite's requests contain that key, which they rarely do, so its as-is loss has a lower bound of zero. We therefore move the suite's values into the excluded location: for each location of a file (a collection and key) we place up to 600 of the suite's input values (seed 17); D'(L) is the set that triggers its expected rule there, and a location with fewer than 20 is not evaluated. loss(f, L) is the fraction of D'(L) that loses an expected rule when only the file's target exclusions apply; loss_int(f, L) is defined as above. A file's relocation loss is the maximum over at most 100 locations (a lower bound for the 36 files with more; the plan for the second measurement also asks for the mean, Section 6.5). Argument-name locations with a key count as zero by construction; regular-expression keys and collections outside the six location kinds (arguments by GET and POST, argument names, cookies, headers, request body) are not evaluated.

**Paranoia levels 1 and 2.** For the same files we repeated the as-is and full-configuration measurements, changing only the baseline's detection and blocking paranoia level; D and the other denominators follow from each level's baseline. A separate build of libmodsecurity 3.0.17 with PCRE 8.39 (PCRE1) ran them; at level 4 it reproduced the baselines and, in a full rerun after levels 1 and 2, every file's values (Appendix K). Its plan fixed the lines: the claim's pattern holds at a level if the median file loses at most 1% and the difference between the claim's two groups at 5% has a 95% interval above zero and is at least half its level-4 size.

**Marks on the analyses.** *Fixed before the as-is measurement*: the analysis plan fixed before the measurements, committed on 2026-10-03 at 16:38 before the first as-is output (16:42), fixes P0 and the definition of P1, the shapes and thresholds, variants t and w, D, loss and the definition of loss_949, the loadability procedure, the quantiles of loss(t) by shape with the shares at 1%, 5% and 20%, the contrasts R_WIDE against R_ID and T_COLL against T_KEY (computed between the "only" sets of Section 4), and the checkers L1 and L2 with their 5% threshold. The list of main shapes, loss_949 by shape with its 50% line, and the contrasts of R_TAG_WIDE and ENGINE against R_ID are not in it; they entered the report script at 16:51, in a commit that already held partial loss output for 102 files (the full results followed at 17:32), and are marked post hoc. *In the plan for the second measurement, committed after part of that measurement had run*: the relocation measurement and loss_int, the checker L3, the comparison with the second engine and the false-positive comparison. That plan is dated 2026-10-04 but was first committed on 2026-10-05 at 00:28; the plan in the repository at 2026-10-04 10:40, when our progress notes already called it fixed, lacks it. Before the first commit, the baselines, the location baselines on both engines, the false-positive estimates and the ModSecurity run of full configurations (last written 2026-10-04 at 16:32) had finished. The outputs carry no times, so readers should discount this mark. Of that plan we omit the checker figures with Coraza as truth (Section 8) and, for length, the false-positive reduction by type, by location and per point of loss and the relocation losses by rule family. *Fixed before the paranoia-level re-measurement (plan committed before it ran)*: Section 6.6 and Appendix K. Its plan was committed on 2026-11-30 at 03:20:30, before the first output (03:33:41); its report script, due before the first run, was committed at 03:49:59, during the runs (a deviation) but, by our records, before any level-1 or level-2 output was read. Both times can be checked in the history of our working repository. *Post hoc*: everything else, as marked in the text.

## 6. Loss by shape

### 6.1 The distribution of loss

For the 817 measurable files of P0, loss under the upper bound has a median of 0.2%, a 75th percentile of 4.4%, a 90th of 88.3% and a maximum of 100.0%; 35.6% of files lose exactly nothing, 24.7% at least 5%, 19.3% at least 20% and 16.5% at least 50%. The quantiles and the 1%, 5% and 20% shares were fixed before the as-is measurement; the 50% share and Figure 2 are post hoc.

**Figure 2 (data table; post hoc).** Files by loss interval, P0: files and share. "No engine records" removes files with an ENGINE record. Brackets: 95% interval of the share at 5% or more.

| Loss | Upper bound, 817 files | Same, no engine records, 640 | As written, 817 | Full configuration, upper bound, 960 | Same, no engine records, 775 |
|---|---|---|---|---|---|
| exactly 0 | 291 (35.6%) | 250 (39.1%) | 554 (67.8%) | 325 (33.9%) | 286 (36.9%) |
| (0, 1%) | 239 (29.3%) | 227 (35.5%) | 162 (19.8%) | 270 (28.1%) | 258 (33.3%) |
| [1%, 5%) | 85 (10.4%) | 75 (11.7%) | 35 (4.3%) | 85 (8.9%) | 77 (9.9%) |
| [5%, 20%) | 44 (5.4%) | 43 (6.7%) | 21 (2.6%) | 44 (4.6%) | 43 (5.5%) |
| [20%, 50%) | 23 (2.8%) | 23 (3.6%) | 3 (0.4%) | 23 (2.4%) | 23 (3.0%) |
| [50%, 80%) | 9 (1.1%) | 9 (1.4%) | 1 (0.1%) | 9 (0.9%) | 9 (1.2%) |
| [80%, 100%] | 126 (15.4%) | 13 (2.0%) | 41 (5.0%) | 204 (21.2%) | 79 (10.2%) |
| 5% or more | 202 (24.7%) [21.4–28.4] | 88 (13.8%) [10.7–17.0] | 66 (8.1%) [6.0–10.5] | 280 (29.2%) [25.8–32.6] | 154 (19.9%) [16.5–23.3] |

*Caption.* The last two columns are the relocation measurement's full configurations.

Of the 126 files in the top interval, 113 have an engine record (Section 6.4); without engine records, 75 files (11.7%) lose 5% to 80% and 13 (2.0%) more, so we do not describe a gap between a low and a high group. Another 189 files can lose little by construction (only literal-key target exclusions, unresolved names or body-parser actions); none reaches 5%, and 32.2% of the remaining 628 do. As written, the median is 0.0%, the maximum 100.0% and 67.8% lose nothing; the gap between 24.7% and 8.1% is the room that conditions leave on the suite's requests, together with the departures listed in Appendix C. loss_949 under the upper bound has a median of 0.0%, is at least 50% in 25.6% of files (post hoc) and zero in 48.0%. P1 gives a median of 0.3% and 26.7% at 5% or more (8.3% as written; Appendix G).

**In P0 the as-is set leaves out high-loss files (post hoc).** Of the 143 files outside it, 74 lose 5% or more as full configurations, so the 960 give 29.2% at 5% or more against 24.7%; in P1 the gap vanishes, as most of the 143 are among the 140 files that P1 drops (Appendix E).

**Weighting by rule family (post hoc).** Averaging each file's loss over rule families instead of weighting D by its tests, so that families 944 and 932 no longer dominate, the claim's rates are 94.2% and 10.7% with the seven families of at least 50 tests (33.2% and 1.1% as written) and 94.7% and 19.9% with all 14. The contrast remains under every weighting, but its lower side depends on the weighting (Figure 3, Appendix L).

**Anomaly-rule loss (post hoc).** The 3,249 inputs behind loss_949 keep most of the SQL-injection and cross-site-scripting tests that D drops (27.2% of them, against 9.0% of D). On this quantity, 86.3% [79.5–92.2] of the 190 files with a wide removal or a switch lose 5% or more under the upper bound, against 10.4% of the other 627, or 0.5% without the files that remove the anomaly-scoring rules (Appendix I).

### 6.2 Loss by writing shape

**Table 1.** Executed loss by shape, P0. n is files (repositories in brackets); "all" is files with the shape, "only" files with that main shape alone (Section 4); below ten files the share at 5% or more is a count. Median and "≥ 5%" are for the upper bound on the as-is set and, in the "all" rows, follow the analysis plan fixed before the measurements; the "only" rows rest on the post hoc list of main shapes, and the other columns are post hoc. Appendix G has P1.

| Shape | Set | n (repos) | Median | ≥ 5% | loss_949 ≥ 50% | As written ≥ 5% | Full config. n | Full config. ≥ 5% |
|---|---|---|---|---|---|---|---|---|
| R_ID | all | 422 (297) | 0.8% | 24.9% | 33.2% | 6.2% | 433 | 26.1% |
| R_ID | only | 163 (131) | 0.3% | 1.8% | 0.6% | 1.2% | 168 | 1.8% |
| R_WIDE | all | 46 (43) | 42.6% | 89.1% | 67.4% | 15.2% | 49 | 91.8% |
| R_WIDE | only | 6 (5) | 7.6% | 5/6 | 0/6 | 2/6 | 6 | 5/6 |
| R_TAG_WIDE | all | 57 (44) | 42.6% | 87.7% | 50.9% | 28.1% | 125 | 94.4% |
| R_TAG_WIDE | only | 5 (5) | 68.6% | 4/5 | 2/5 | 3/5 | 5 | 4/5 |
| R_TAG_HUGE | all | 45 (33) | 72.4% | 84.4% | 44.4% | 28.9% | 112 | 93.8% |
| R_BLOCKEVAL | all | 112 (100) | 2.2% | 40.2% | 93.8% | 8.0% | 180 | 63.9% |
| T_COLL | all | 148 (69) | 0.4% | 35.8% | 22.3% | 2.0% | 181 | 29.8% |
| T_COLL | only | 22 (15) | 0.0% | 13.6% | 0.0% | 0.0% | 54 | 5.6% |
| T_KEY | all | 228 (125) | 0.2% | 28.1% | 18.9% | 1.8% | 258 | 26.0% |
| T_KEY | only | 53 (36) | 0.0% | 0/53 | 0/53 | 0/53 | 80 | 0/80 |
| ENGINE | all | 177 (144) | 88.3% | 64.4% | 66.1% | 26.0% | 185 | 68.1% |
| ENGINE | only | 72 (56) | 0.0% | 48.6% | 48.6% | 40.3% | 74 | 50.0% |

*Notes.* Shapes overlap, so "all" rows cannot be summed; the "only" sets of R_WIDE and R_TAG_WIDE (6 and 5 files) are indications. Appendix D has the other shapes. The full-configuration columns are the 960-file set of Section 6.1, which adds the files that do not load as written (143 in P0, 59 in P1).

The commonest shape on its own is cheap: of the 163 files whose only main shape is a small id-based removal, 3 (1.8%) reach 5% (2 as written; maximum 26.0%), against 24.9% of the 422 files with that shape and possibly others, which suggests that their loss comes from what sits beside it.

Files with removals that expand to ten or more rules mostly lose 5% or more: 89.1% for R_WIDE (n = 46), 87.7% for R_TAG_WIDE (n = 57) and 84.4% for R_TAG_HUGE (n = 45); as written 15.2%, 28.1% and 28.9%; in the 960-file set 91.8%, 94.4% and 93.8%; in P1 86.5–88.7%. Few files have such a shape alone (6 and 5): R_WIDE only has a median of 7.6% (maximum 12.6%) and R_TAG_WIDE only 68.6% (maximum 86.9%), and in P1 R_WIDE only has 8 files, 5 of them at 5% or more. Table 1 thus shows an association, not an effect of the shape. Post hoc, 79 of the 91 files with any of the three shapes lose 5% or more; without engine records and removals of the anomaly-scoring rules, 46 of 52 do (15 as written), and the same 52 give 46 in the full-configuration set.

The 53 files whose only main shape is a literal-key target exclusion lose at most 3.6% on the suite as it stands; this is the lower bound of Section 5, not evidence that they are harmless.

### 6.3 Contrasts between shapes and the removed share

Within the "only" sets, R_WIDE exceeds R_ID by 7.3 points in median loss under the upper bound (bootstrap interval 0.6–12.3; 6 files from 5 repositories against 163 from 131; leaving one repository out, 6.1 to 8.6), but by 0.4 points as written (leaving one repository out, 0.0 to 0.9; at or below zero in 2 of 134); in P1 the two figures are 6.1 and −0.0 (at or below zero in all 139). This contrast and T_COLL minus T_KEY (0.0 points, interval 0.0–0.0; 22 files from 15 repositories against 53 from 36) are the two in the analysis plan fixed before the measurements; as written, the planned wide-against-small contrast nearly vanishes. Two contrasts not in that plan are post hoc: R_TAG_WIDE minus R_ID is 68.4 points (3.3–86.7; 5 files; leave-one-out 38.7–77.5) and 7.9 as written (7.5 in P1); ENGINE minus R_ID is −0.3 points (at or below zero in 178 of 184 leave-outs) and 0.0 as written.

**The removed share (post hoc).** For each file we took the share of D whose expected rule is among the rules its removal records name; this is checker L2's prediction without its collection-wide part (Section 7) and equals the measured loss for 288 of the 346 removal-only files (Section 4), so the correlations below partly follow from construction. The rank correlation with loss under the upper bound is 0.84 in the 640 files without engine records (0.74 for the number of rules; 0.65 in all 817) and 0.52 as written. Of the 202 files that lose 5% or more, 117 have a removed share below 5%: 95 of them have an engine record, 20 target exclusions and 2 neither. The shape names thus mark how much a file removes; these data do not separate shape from size.

### 6.4 Engine switches (post hoc)

An engine switch (off or request-body inspection off) is in 112 of the 817 files (13.7%), in 108 of the 202 (53.5%) that lose 5% or more under the upper bound and in 46 of the 66 (69.7%) as written. The ENGINE shape (median 88.3%, n = 177) mixes several cases, so we split it after seeing it: Table 2 gives files whose engine records are all of one kind (n counts the 818 files with an upper bound, including the one measured without a load check; Section 5).

**Table 2 (post hoc).** Files with engine records of one kind only, P0. Loss and loss_949 are as-is, upper bound; loss_int is for the relocation stage's full configuration (a different file set).

| Records | n | Loss, median | loss_949, median | loss_949 ≥ 50% | n, full config. | loss_int, median |
|---|---|---|---|---|---|---|
| detection-only, static | 55 | 0.0% | 0.0% | 5.5% | 55 | 100.0% |
| off, runtime | 43 | 88.3% | 100.0% | 95.3% | 45 | 100.0% |
| off, static | 27 | 100.0% | 100.0% | 100.0% | 27 | 100.0% |
| request-body inspection off, runtime | 23 | 88.3% | 100.0% | 100.0% | 25 | 100.0% |
| detection-only, runtime | 10 | 54.6% | 53.2% | 50.0% | 10 | 100.0% |
| request-body inspection off, static | 4 | 88.3% | 100.0% | 100.0% | 4 | 100.0% |

*Caption.* Loss includes the files' other records, so the runtime detection-only row does not isolate the mode, and its values split between near zero and 100%. The 16 files with other combinations are omitted.

Two rows check the harness. A static `SecRuleEngine Off` loses everything (median 100%, n = 27), and a static detection-only mode loses no detection (median 0.0%, at most 4.6%, n = 55), because the baseline runs in that mode; for those 55 files loss_949 has a median of 0.0%, since rule 949110 still fires, and loss_int a median of 100%, since the file's own directive stops interruptions.

Under ModSecurity v3.0.17, files whose engine records are only request-body-inspection-off lose a median of 88.3% of D, whether the switch is runtime (23 files, upper bound) or static (4). The value, 1,997 of 2,261 inputs, recurs: 42 files lose exactly it (all with an engine record; as written 32 lose nothing, 2 less than 5% and 8 more), with the same count of lost inputs in every rule family, and the per-family counts of the 264 remaining inputs equal those of the inputs whose expected rules are all in phase 1 (request headers). The output keeps no per-request firings, so this matches counts, not inputs. ModSecurity v3 is documented to skip all phase-2 rules when request-body access is off [crsblog2021, modsec2465], and the measured value agrees. A runtime `ctl:ruleEngine=Off` acts by another mechanism; its 88.3% agrees with only the phase-1 tests surviving. Coraza v3.0.4 differs: on the 33 full configurations with runtime body-inspection-off records that it ran without failures, the median loss is 56.9% against 88.3% under ModSecurity (Section 8).

### 6.5 Target exclusions after relocation (post hoc stratification)

The relocation measurement (in the plan for the second measurement; Section 5) asks what a key-scoped or collection-wide exclusion removes once the suite's values sit in the excluded location. Of the 347 P0 files with target exclusions, 336 load and 283 can be evaluated (the other 53 exclude only regular-expression keys or other collections). Over the 283, the relocation loss (maximum over locations) has a median of 0.6% and a 75th and 90th percentile of 99.5%, and reaches 1%, 5% and 20% in 48.1%, 41.0% and 37.1% of files; the mean over locations has a median of 0.2%, a 75th percentile of 41.5% and reaches 5% in 38.9%. Files with only literal-key exclusions (n = 152) have a median of 0.0% and reach 5% in 27.0%; only collection-wide (n = 27), 0.0% and 11.1% (difference in medians 0.0, interval −0.4 to 0.0); both (n = 104), 99.5% and 69.2%. In P1, 33.7% of 282 files reach 5% and files with both kinds have a median of 28.3%.

The contrast in that plan, collection-wide against key-scoped, ties at the median, but the shares at 5% differ and the two kinds differ in how many rules they name. Post hoc, splitting the files by that number (Appendix J), the loss is zero at the median below ten rules and near total at one hundred or more; with few files per stratum (16, 3, 4 and 4 collection-wide) and key scope confounded with the number of rules, we draw no conclusion about whether naming a key bounds loss.

Relocation raises the apparent cost: of the 56 files whose records are all target exclusions, 45 lose nothing as-is and 13 of these lose something after relocation; relocation loss is larger for 20, equal for 32 and smaller for 4.

### 6.6 Paranoia levels 1 and 2

All of this subsection is fixed before the paranoia-level re-measurement. By the lines of Section 5 the claim's pattern holds at levels 1 and 2 under both variants (Table 4), as do all the planned sensitivity rows (Appendix K). On the anomaly-rule loss, however, the other files reach 5% more often at level 1: 17.9%, against 10.4% at level 4. Changes between levels come mostly from the change of D: on the tests both levels share, 803 of the 817 files lose the same at levels 1 and 4, and all 817 at levels 2 and 4; 14 lose more at level 1, and we did not examine why.

**Table 4.** Paranoia levels 1, 2 and 4; as-is set, P0, 817 files; shares of each level's D (1,350, 1,826 and 2,261 tests). "Wide or switch" and "other": the claim's 190 and 627 files; differences in points with 95% intervals; "wide removal": R_WIDE, R_TAG_WIDE or R_TAG_HUGE. Level 4 (rerun) matches the first measurement in every file.

| Level | Variant | Median | ≥ 5% | Wide or switch ≥ 5% | Other ≥ 5% | Difference [interval] | R_ID only ≥ 5% | Wide removal ≥ 5% |
|---|---|---|---|---|---|---|---|---|
| 1 | upper bound | 0.4% | 25.2% | 93.7% | 4.5% | 89.2 [83.5–93.9] | 4/163 | 83/91 |
| 1 | as written | 0.0% | 8.6% | 34.7% | 0.6% | 34.1 [26.9–41.5] | 2/163 | 26/91 |
| 2 | upper bound | 0.3% | 25.1% | 91.6% | 4.9% | 86.6 [80.6–91.9] | 5/163 | 79/91 |
| 2 | as written | 0.0% | 8.1% | 32.6% | 0.6% | 32.0 [24.9–39.5] | 2/163 | 22/91 |
| 4 | upper bound | 0.2% | 24.7% | 91.6% | 4.5% | 87.1 [81.0–92.3] | 3/163 | 79/91 |
| 4 | as written | 0.0% | 8.1% | 32.6% | 0.6% | 32.0 [24.9–39.5] | 2/163 | 22/91 |

## 7. A static checker as an application

Because the shapes associated with loss can be read from the file, a program that reads only the file can flag them before deployment. We built three checkers and compared them with the executed outcome; this is an application of Section 6, not a finding.

**Circular and in-sample.** The checkers predict loss from the same set D and expected rules that define the executed loss, so they recompute the measurement without the engine; their precision and recall are partly true by construction and say nothing about attacks outside the suite. L1, L2 and the 5% threshold were fixed before the as-is measurement. L3 was written after the as-is results to repair two gaps (where a target exclusion applies; detection-only against off) and is in the plan for the second measurement, which supplies its truth (Section 5); its wiring was tested with the as-is results as a provisional truth, and its thresholds were not changed afterwards. Its figures on the primary population are a fit to the sample it was shaped on.

**Definitions.** L1 flags a file with any of R_WIDE, R_TAG_WIDE, R_BLOCKEVAL, ENGINE or T_COLL. L2 flags a file whose predicted loss, the share of D whose expected rule is among the rules it removes or excludes from a whole collection, is at least 5%. L3 adds engine handling (off and body-inspection-off endanger detection and interruption, detection-only interruption only) and a prediction per location of a target exclusion. The truths are G_det, the larger of the full-configuration loss(t) and the largest relocation loss, and G_int, the same for loss_int; G_det mixes denominators (|D|, and |D'(L)| of at most 600), so 5% does not count the same in both.

**Results.** Appendix F gives all figures. The ModSecurity truth covers 958 files of P0: the 960 of Section 5 less two whose target-exclusion-only configuration did not load (Appendix E).

L3 flags 358 files, 350 of them right (97.8% precision), and misses 3 (99.2% recall); L1 over-flags (62.8% precision) and L2 under-flags (50.4% recall). Treating detection-only as off raises false flags from 8 to 62 at equal recall. Without any engine handling recall is 72.0% (a post hoc ablation), which is not independent evidence for the engine rules, added after files with engine switches were seen to lose most. For interruption, L3 reaches 91.7% precision and 86.9% recall (57 misses); we did not analyse why recall is lower.

## 8. A second engine

We ran the same full configurations on Coraza v3.0.4, a 2023 release (CRS 4.18.0, paranoia level 4). A first run, with runtime `ctl` action names in a case that Coraza rejects, was discarded.

**Loadability.** Of the 1,009 full configurations, 964 load in Coraza and 960 in ModSecurity: 949 in both, 11 in ModSecurity only and 15 in Coraza only.

**Run-time failures.** Coraza v3.0.4 failed at run time on 87 of the 347 target-exclusion configurations of P0 and on 54 of the 949 full configurations that load in both engines. This is a known defect of that version [spoa2023], not of our harness: it fails when one value matches two exclusions of the same rule and variable, and, bisecting versions, the failures stop with PR #897 [coraza897], first released in v3.1.0 (2024-02-09). Post hoc, we reran only the failing files on v3.8.1 (2026-10-02): the 54 full configurations ran to the end, and a shorter check of the failing target-exclusion configurations found no failure. Deployments on v3.0.x should upgrade.

**Agreement.** The comparison is one of v3.0.4 on the 895 full configurations it ran to the end; our first tabulation wrongly included the 54 failures. Table 3 gives the agreement of the 5% outcome; counting each failure as a disagreement, it is at least 88.1% (836 of 949). v3.0.4 also silently ignores two kinds of exclusion: `SecRuleUpdateTargetByTag` (supported from v3.2.0) and the exclusion of a whole collection (from v3.4.0). We leave out the comparison of relocated values, given the failures there and these ignored exclusions.

**Table 3.** Agreement between ModSecurity v3.0.17 and Coraza v3.0.4, full configurations under variant t, P0.

| Set | Files | Agreement at 5% | Rank correlation |
|---|---|---|---|
| Without run-time failures | 895 | 93.4% | 0.946 |

**Engine switches (post hoc).** Among the 895 files, the 81 with the rule engine switched off (static or runtime) and no body-inspection switch lose 5% or more in 98.8% under both engines (medians 89.5% and 92.7%). The 33 with runtime body-inspection-off records all reach 5% too, but with medians of 88.3% under ModSecurity and 56.9% under Coraza, and for the 25 with only such records the median interruption loss is 100.0% and 24.9%; for ModSecurity this agrees with the documented skipping of phase-2 rules (Section 6.4). The 18 files that ModSecurity flags at 5% and Coraza does not have no engine record; post hoc, 14 of them contain an exclusion that v3.0.4 ignores.

## 9. Detection loss versus false-positive reduction

To see what an argument exclusion buys, we set its relocation loss (Section 6.5; maximum over argument locations) against its false-positive reduction, estimated with a per-rule false-positive model fitted, in separate unpublished work of ours, on URL queries from a public crawl, not on the traffic of the sites that wrote the exclusions. FP is the probability that a benign request triggers a detection rule, from per-rule firing curves by argument length with rules treated as independent (paranoia level 4); the baseline is 19.329%, and the reduction is the difference in percentage points. Only query-string arguments can be estimated, conditional exclusions count as if the condition held, and a key absent from the pool counts as zero.

Of the 347 files with target exclusions, 255 have such an argument exclusion. The reduction has a median of 0.000 points and a 90th percentile of 0.804; it is above zero for 52.2% of the files and at least 0.1 points for 18.4%. A key named in an exclusion occurs in the pool in 2,226 of 9,719 cases (22.9%), and in 100 of the 255 files no excluded rule is among the rules of the model; in both cases the reduction is zero by construction, so the figures are lower bounds.

Post hoc, on the pool, 62 of the 97 files whose key occurs in it and that lose 5% or more reduce benign alarms by less than 0.1 points; as a lower bound, this describes the pool only (Appendix H).

## 10. What the results allow an operator to take away

This section is limited to ModSecurity v3.0.17, CRS 4.18.0, paranoia level 4 (levels 1 and 2 where stated), the 2,261 regression tests of D (two thirds of them Java and remote-command-execution tests) and files from public repositories; shapes are defined per record, and a file may carry many records of a shape.

- A removal by id that expands to fewer than ten rules, with no other main shape, cost little: median 0.3%, 3 of 163 files at 5% or more (2 as written). It is not a safe zone: one such file loses 26.0%, and the same shape in the 422 files that may carry others reaches 5% in 24.9%.
- Of the files that remove ten or more rules at once, by ID list or range, tag or message, or switch the rule engine or request-body inspection off (23.3% of files), 91.6% lose 5% or more under the upper bound (32.6% as written), against 4.5% of the other files (0.6% as written; post hoc), or 11% with the seven largest families weighted equally. On the anomaly-rule loss the rates are 86.3% and 10.4% (post hoc; Section 6.1). At levels 1 and 2, again on the regression tests, the rates are 93.7% and 4.5% and 91.6% and 4.9% (Section 6.6). This is an association.
- A static `SecRuleEngine Off` loses everything, and a static detection-only mode loses interruption but not detection, as the definitions imply (Section 6.4). With request-body inspection off, ModSecurity v3.0.17 loses a median 88.3%, which agrees with its documented skipping of phase-2 rules; Coraza v3.0.4, a 2023 release, loses a median 56.9% with runtime switches.
- For a conditional exclusion, loss depends on where the condition holds and on the departures of Appendix C: the median file loses 0.2% under the upper bound and 0% as written, and 24.7% and 8.1% of files reach 5%.
- For target exclusions with a key, relocation loss rose with the number of rules named (post hoc): zero at the median below ten rules, near total at one hundred or more, with 16, 3, 4 and 4 collection-wide files in the strata.
- On the benign pool, argument target exclusions removed few false positives (median 0.000 points), a lower bound since 77.1% of keyed exclusions name a key absent from the pool.

None of these is a list of rules or tags that may be excluded safely.

## 11. Threats to validity and what we cannot say

**Answers that need new measurements** (not made; each names what would answer).
- *Engine switches.* The 88.3% under a body-inspection switch agrees with documented ModSecurity v3 behaviour, but no per-request firings were kept, and a runtime `ruleEngine=Off` reaches the same value by another mechanism; the baseline plus only that switch, on both engines with per-request firings kept, would confirm both.
- *Shape against size.* Wide removals are rarely alone, so shape and amount removed are not separated; configurations varying one shape at a fixed removed share would do so.
- *Paranoia level.* Only the as-is and full-configuration measurements were repeated at levels 1 and 2 (Section 6.6); measuring relocation and the second engine there would show whether Sections 6.5 and 8 carry over.
- *Collection.* A recollection, with copies of all CRS releases (including 4.18.0), plugins and bundled files removed, would test the population; files published after our collection date would give the held-out test of the checker that Section 7 lacks.
- *The set D.* Running the 1,008 excluded positive inputs one by one through the conversion and both engines would show what removes them.
- *Second engine.* We compared the engines only on Coraza v3.0.4, released in September 2023 before CRS 4.0 (February 2024); on the current v3.8.1 we checked only whether the failures recur (Section 8), and since v3.0.4 ignores two kinds of exclusion, a comparison there could change the differences.

**Limits that the existing values show.**
- *Construct.* The measure is detection lost on the regression suite, not exploitability of a live site. Anomaly-rule and interruption loss differ (Section 5); anomaly-rule loss is lower than detection loss at the median but higher in the tail (at least 50% in 25.6% of files, against 16.5% for detection loss; post hoc).
- *The set D.* 1,008 of the 3,269 positive inputs (30.8%) fall outside D, among them 83% of the SQL-injection and 48% of the cross-site-scripting inputs, and two thirds of D are Java and remote-command-execution tests, so every loss is a loss on this mix (Sections 5 and 6.1). The inputs behind loss_949 keep most of these tests, and the claim's contrast points the same way on that quantity (Section 6.1); this is not a result about any attack family. Candidate causes for the drop lie in the conversion of the tests (character conversion, the split of raw requests into headers and body, ignored fields, stages sent as independent requests; Appendix A), in the engine and in the baseline settings; the stored output does not separate them, nor does it keep per-request firings, so rule-level and input-level losses cannot be computed.
- *Harness conditions.* Requests come from 127.0.0.1 and go to 127.0.0.1 or localhost, so exclusions conditioned on address or host are evaluated at those values (32 of the 263 files with nonzero as-written loss have a condition other than the URI); enclosures such as `<Location>` are dropped (Appendix C); the as-is stage allowed 60 load attempts instead of the planned 30 (Section 5).
- *Population.* The path rule may have removed genuine operator files (365 of 632), the hash rule may have left copies of other releases (Appendix A), and 28% of files have no exclusion record. In P0 the as-is set leaves out high-loss files, most of them among the candidate copies that P1 drops (Section 6.1).
- *Statistics.* Shapes overlap, the "only" sets for wide shapes have 5 or 6 files, rankings by shape rest on the upper bound, and relocation covers at most 100 locations per file (36 files were cut).
- *Checker and false positives.* Precision and recall are partly by construction and in-sample (Section 7). The false-positive model and its pool come from separate unpublished work and assume independent rules.

**What we cannot say.** We cannot say which rules or tags may be excluded safely, or whether scoping an exclusion to a named argument is safer than excluding a whole collection: the medians match, the shares at 5% differ and the strata are post hoc. We cannot say that narrowing the condition of an exclusion reduces loss; we did not vary conditions. We cannot say how much any of this affects real attacks, real false-positive rates or request bodies.

## 12. Data, ethics and disclosure

We publish aggregate values only. Repository names, organisation names and URLs are withheld, and we do not redistribute the configuration files we collected or quote them. We did not contact the owners of the repositories. All measurements ran locally on two engines against the CRS regression suite; no live site was tested, and we draw no conclusion about any individual repository.

## Data and code availability

The release contains the analysis plan, including its section for the paranoia-level re-measurement, with a table of the commit times of its sections and a list of the passages withheld from it (Section 5); the measurement and analysis scripts, including the script that converts the regression tests into requests (Appendix A), the scripts of the post hoc Coraza rerun with the source of its current-release driver (Section 8) and those of the paranoia-level re-measurement (Section 6.6); the aggregate tables selected for publication; and the static checker. It contains no file-level table. The first relocation runs used scripts committed later. The later changes record a failing file and continue (after which the 21 ModSecurity target-exclusion files then missing were measured again) or concern Coraza (the case of `ctl` names, per-request failures); the release maps each output to its commit, with the grounds on which our records treat the earlier ModSecurity outputs as unchanged. Section 9 depends on the model and data of separate unpublished work and cannot be reproduced from the release alone. DOI: https://doi.org/10.5281/zenodo.24659279 (previous version 1: https://doi.org/10.5281/zenodo.24654476; all versions: https://doi.org/10.5281/zenodo.24654475). Code, tables and plan: https://github.com/otoinobuo/waf-exclusion-loss.

## Appendix A. Collection details

**Figure 1 (data table).** Population funnel.

| Step | Files | Repositories |
|---|---|---|
| Hit rows, summed over 14 queries (duplicates included) | 14,079 | 2,380 |
| Merged by (repository, path) | 6,418 | 2,380 |
| Forks, archived or unreachable repositories removed | 6,418 (0 removed) | 2,380 |
| Exclusion directive actually present | 3,571 | 1,507 |
| Documentation files removed | 2,881 | 1,233 |
| Core-rule-set or vendor path removed | 2,249 | 1,047 |
| Owned by the CRS, ModSecurity or Coraza projects removed | 2,143 | 1,011 |
| Identical to an official release removed | 2,121 | 1,009 |
| Duplicates after normalization removed (P0) | 1,393 | 775 |
| Of P0: at least one exclusion record extracted | 1,002 | 586 |

*Caption.* Counts after each removal step. The last row is the denominator for the prevalence of shapes in Section 4; loss is measured on a slightly different base (Section 3).

**Checks on the removal steps.** Of the 632 files removed by the path rule, 365 (57.8%) contain an exclusion line absent from all twelve releases (297 contain only such lines), so the rule may have removed genuine operator files. Conversely, 140 of the 1,393 files (10.1%) have exclusion lines that all occur in the official line set, and 112 (8.0%) share at least 90% of their lines with it: candidate copies that the whole-file hash missed. Unmodified copies of other releases, including 4.18.0, or of official plugins and bundled configurations may remain; the 140 neither count nor bound them.

All searches were completed on 2026-10-03 (the log keeps no per-call times). Each call used the `search/code` endpoint of the GitHub REST API with the query string followed by a size range in bytes (`size:<lo>..<hi>`), 100 results per page and 6.5 s between calls; on rate limiting (HTTP 403 or 429) we waited 65 s and retried up to 8 times, and HTTP 422 counted as zero results. The first range was 0 to 1,000,000 bytes, and a range with more than 1,000 results was halved at its midpoint. File contents were fetched through the blob API.

**Requests from the regression tests.** The 3,967 requests were made from the YAML files of the CRS 4.18.0 regression tests (REQUEST-9*) by a conversion script from related earlier work of ours (last changed 2026-10-03), which we plan to release (Data and code availability). It makes one request per test stage: an encoded request is decoded and, like a raw request, split at the first CRLF blank line into request line, headers and body; otherwise the request is built from the method, URI, version, headers and data fields (defaults GET, / and HTTP/1.1), and a Content-Length header is added when a body has neither it nor Transfer-Encoding. Strings become bytes as Latin-1 with unmappable characters replaced, only the expected and unexpected rule ids of each stage are kept (not the expected response), and each stage is sent as an independent request.

**Table A1.** The 14 queries (strings as given to the endpoint) and the number of size ranges from which hits were taken.

| Query | Ranges | Query | Ranges |
|---|---|---|---|
| `SecRuleRemoveById` | 8 | `"ctl:ruleRemoveById"` | 7 |
| `SecRuleRemoveByTag` | 1 | `"ctl:ruleRemoveByTag"` | 1 |
| `SecRuleRemoveByMsg` | 1 | `"ctl:ruleRemoveTargetById"` | 5 |
| `SecRuleUpdateTargetById` | 4 | `"ctl:ruleRemoveTargetByTag"` | 1 |
| `SecRuleUpdateTargetByTag` | 1 | `filename:REQUEST-900-EXCLUSION-RULES-BEFORE-CRS` | 1 |
| `SecRuleUpdateTargetByMsg` | 1 | `filename:RESPONSE-999-EXCLUSION-RULES-AFTER-CRS` | 1 |
| `"modsecurity-snippet"` | 6 | `"nginx.ingress.kubernetes.io/modsecurity-snippet"` | 1 |

Queries that needed more than one range, with the ranges (lo–hi bytes) from which hits were taken: `SecRuleRemoveById` 0–3,906; 3,907–7,812; 7,813–15,625; 15,626–31,250; 31,251–62,500; 62,501–125,000; 125,001–250,000; 250,001–500,000. `SecRuleUpdateTargetById` 0–62,500; 62,501–125,000; 125,001–250,000; 250,001–500,000. `"ctl:ruleRemoveById"` 0–7,812; 7,813–15,625; 15,626–31,250; 31,251–62,500; 62,501–125,000; 125,001–250,000; 250,001–500,000. `"ctl:ruleRemoveTargetById"` 0–31,250; 31,251–62,500; 62,501–125,000; 125,001–250,000; 250,001–500,000. `"modsecurity-snippet"` 0–15,625; 15,626–31,250; 31,251–62,500; 62,501–125,000; 125,001–250,000; 250,001–500,000.

## Appendix B. Records by file, R_UNMATCHED and the share of names that resolve (post hoc)

Record counts hide how shapes spread over files. Runtime target exclusions are 7,216 records by id and 4,105 by tag, against 2,021 runtime and 1,740 static removals by id, yet they sit in only 198 and 163 files (19.8% and 16.3%; 19.1% and 15.7% of the 586 repositories), while static removals by id are in 374 files (37.3%; 47.4% of repositories) and runtime removals by id in 351 (35.0%; 39.1%); the ten largest files hold 29.8% of all records. By scope, 69.3% of records apply under a URI condition, 16.3% everywhere, 9.4% under another condition and 5.0% inside an enclosure; as files with at least one such record, 43.7%, 51.2%, 20.6% and 8.4%; as repositories, 45.9%, 59.2%, 23.9% and 10.2%.

R_UNMATCHED means that a removal names an id, tag or message that expands to no rule of CRS 4.18.0: 377 of the 1,002 files (37.6%). Counting the selectors of removals and target exclusions together, 18.9% of id selectors (2,213 of 11,730) and 15.4% of tag selectors (705 of 4,565) resolve to no rule. Such names can belong to other rule sets, other CRS versions or custom rules. **Table B1** gives the share of files at 5% or more under the upper bound by the share of a file's selectors that resolve; the 817 files of the as-is set.

| Selectors that resolve | Files | Loss ≥ 5% | Median loss |
|---|---|---|---|
| all (100%) | 390 | 90 (23.1%) | 0.31% |
| 50% to under 100% | 167 | 64 (38.3%) | 1.28% |
| over 0% to under 50% | 24 | 5 (20.8%) | 0.20% |
| none (0%) | 181 | 33 (18.2%) | 0.00% |
| no selector records (for example engine switches only) | 55 | 10 (18.2%) | 0.00% |

## Appendix C. Departures of the harness from the file as written

1. Only the records the parser extracted are loaded. Custom rules, includes, thresholds and other directives are not, and a rule loaded under variant w keeps its other actions. The effect can go either way and was not measured.
2. Runtime records go before the CRS rules and static records after, as the CRS documentation places them [crsdoc], whatever the file's order. For 11 files whose names mark the opposite placement, the exclusions are in effect in our configuration; this can raise loss relative to a deployment where the misplacement defeats them (upper bound 5% or more in 1 of the 11, as written in 0).
3. Enclosure lines (`<Location>`, `<LocationMatch>`, `<If>`, `<Files>`, `<FilesMatch>`, `<Directory>`, `<DirectoryMatch>`) are dropped and the records inside apply to every request: 84 files, of which 78 were measured and 17 lose 5% or more as written. This can raise loss relative to a deployment the enclosure confined. Records from ingress annotations go through the same extraction as other records, so any scope the ingress gives them is not modelled either.
4. Variant t drops the conditions of all 4,148 runtime rules (604 files) and the other actions of the 408 that have any (51 files; mostly variable settings and blocking actions); under variant w, conditions that read variables set by rules that are not loaded are evaluated without them. Dropping conditions is the point of the bound; dropping other actions can change the result either way.
5. Every request comes from 127.0.0.1:50000 to 127.0.0.1:80. In the as-is stage the Host and URI are those of each regression test; in the relocation stage the Host is localhost. Of the 263 files with a nonzero as-written loss, 32 (12.2%) have a condition on something other than the URI (header, method, address, host, or a variable set elsewhere); 4 name a loopback-like address and 4 test the Host header. As-written loss can move towards the upper bound or towards zero because of these values.
6. Statements the engine rejects are removed (77 files in the as-is stage). This can only lower loss.

## Appendix D. Remaining shapes of Table 1

**Table D1.** As Table 1, P0. T_AUTH and G_BROAD were not recomputed for the as written and full-configuration columns.

| Shape | Set | n (repos) | Median | ≥ 5% | loss_949 ≥ 50% | As written ≥ 5% | Full config. n | Full config. ≥ 5% |
|---|---|---|---|---|---|---|---|---|
| R_TAG_NARROW | all | 21 (9) | 9.5% | 71.4% | 33.3% | 14.3% | 21 | 71.4% |
| R_TAG_NARROW | only | 6 (2) | 1.5% | 0/6 | 0/6 | 0/6 | 6 | 0/6 |
| R_UNMATCHED | all | 328 (227) | 0.2% | 27.7% | 29.6% | 10.4% | 336 | 28.9% |
| T_KEYRE | all | 35 (33) | 0.0% | 11.4% | 8.6% | 11.4% | 36 | 11.1% |
| T_KEYRE | only | 8 (8) | 0.0% | 0/8 | 0/8 | 0/8 | 8 | 0/8 |
| T_AUTH | all | 120 | 0.6% | 35.8% | 27.5% | – | – | – |
| G_BROAD | all | 205 | 0.8% | 32.7% | 42.4% | – | – | – |

## Appendix E. Loadability in the two stages

The as-is measurement judged a file on its original statements (variant w), where a duplicated rule id in a conditional rule made the file unloadable (123 of 142 files, below); the relocation measurement uses variant t, which gives each replaced rule a unique id. Of the 191 files unloadable as-is, 142 load in the relocation measurement and 49 do not, and none loads as-is and fails there. The 142 files lost mostly duplicate ids (251 statements in 123 files) and statements that could not be placed (63 in 8 files); this attribution rests on counts by reason and is post hoc. Of the 960 files that load in ModSecurity in the relocation measurement, 949 also load in Coraza and 11 do not, and Coraza alone loads 15 more. The checker evaluation of Section 7 uses 958 of the 960, because two files' target-exclusion-only configuration did not load.

**In P0 the as-is set leaves out high-loss files (post hoc).** The 817 files exclude 142 that did not load as written (mostly duplicated rule ids in conditional rules) and one that could not be run as written. All load as full configurations in the relocation measurement, whose 960 files give 29.2% at 5% or more and 21.2% at 80% or more, against 24.7% and 15.4%: 74 of the 143 files outside the as-is set lose 5% or more, all in the top interval. In P1 the gap vanishes (26.7% of 872 against 26.6% of 931; 10 of the 59 files outside lose 5% or more), so at least 84 of the 143, and 64 of the 74, are among the 140 candidate copies that P1 drops. In P0 the as-is set thus understates high-loss files, most of all wide tag removals (R_TAG_WIDE: 57 files against 125). We did not check whether the duplicated ids also break these files in deployment or come from our placing all records in one configuration (Appendix C).

## Appendix F. Checker results in full

**Table F1.** Precision and recall of the checkers at the 5% threshold (95% intervals from the repository-clustered bootstrap). "Flagged" is the number of files a checker marks dangerous. L3 and its truths are in the plan for the second measurement (Section 5); the P1-only sets and the row "L3 without engine handling" are post hoc. "L3, detection-only as off" is the variant of L3 that does not distinguish detection-only from off.

| Truth (positives), set | Checker | Flagged | TP / FP / FN | Precision | Recall |
|---|---|---|---|---|---|
| Detection (353), ModSecurity, P0, 958 files | L1 | 527 | 331 / 196 / 22 | 62.8% [56.9–68.4] | 93.8% [90.4–96.7] |
| | L2 | 184 | 178 / 6 / 175 | 96.7% [91.5–100.0] | 50.4% [44.2–56.8] |
| | L3 | 358 | 350 / 8 / 3 | 97.8% [94.9–99.7] | 99.2% [98.0–100.0] |
| | L3, detection-only as off | 412 | 350 / 62 / 3 | 85.0% [79.3–90.0] | 99.2% [98.0–100.0] |
| | L3 without engine handling | 261 | 254 / 7 / 99 | 97.3% [93.5–99.6] | 72.0% [65.5–77.5] |
| Interruption (435), ModSecurity, P0, 958 files | L1 | 527 | 420 / 107 / 15 | 79.7% [75.0–84.2] | 96.6% [94.0–98.6] |
| | L2 | 184 | 158 / 26 / 277 | 85.9% [78.7–92.0] | 36.3% [30.6–42.1] |
| | L3 | 412 | 378 / 34 / 57 | 91.7% [88.1–94.9] | 86.9% [82.1–91.0] |
| | L3 without engine handling | 261 | 227 / 34 / 208 | 87.0% [81.3–91.7] | 52.2% [44.5–59.3] |
| Detection (50), ModSecurity, P1-only, 109 files | L1 | 61 | 44 / 17 / 6 | 72.1% [59.3–84.1] | 88.0% [77.8–96.0] |
| | L2 | 22 | 22 / 0 / 28 | 100.0% [100.0–100.0] | 44.0% [30.6–58.8] |
| | L3 | 50 | 50 / 0 / 0 | 100.0% [100.0–100.0] | 100.0% [100.0–100.0] |
| | L3, detection-only as off | 53 | 50 / 3 / 0 | 94.3% [86.7–100.0] | 100.0% [100.0–100.0] |
| | L3 without engine handling | 33 | 33 / 0 / 17 | 100.0% [100.0–100.0] | 66.0% [51.1–80.0] |
| Interruption (56), ModSecurity, P1-only, 109 files | L1 | 61 | 50 / 11 / 6 | 82.0% [70.7–91.8] | 89.3% [80.9–96.6] |
| | L2 | 22 | 18 / 4 / 38 | 81.8% [64.7–96.0] | 32.1% [21.1–44.7] |
| | L3 | 53 | 46 / 7 / 10 | 86.8% [76.4–95.5] | 82.1% [70.8–92.2] |
| | L3 without engine handling | 33 | 26 / 7 / 30 | 78.8% [62.5–92.5] | 46.4% [31.6–62.1] |

**Sensitivity thresholds for L3 (P0, ModSecurity, 958 files).** Detection at 1% (439 positives): precision 98.3% [95.7–99.8], recall 92.0% [89.3–94.5]; at 20% (310 positives): 97.8% [95.8–99.4] and 99.4% [98.4–100.0]. Interruption at 1% (449 positives): 86.2% [81.9–90.3] and 88.9% [85.0–92.5]; at 20% (427 positives): 97.6% [95.9–99.1] and 85.2% [80.3–89.5]. In P1 (928 files) L3 reaches 97.4% precision and 99.0% recall for detection and 88.8% and 82.9% for interruption at 5%.

**Files outside the primary population (post hoc).** Of the 140 files in P1 but not P0, 26 have no exclusion records, 4 do not load and 1 lacks a measurement, leaving 109. L3 flags exactly the 50 detection positives (100.0% and 100.0%) and reaches 86.8% and 82.1% for interruption (56 positives); without engine handling detection recall is 66.0%, and 32 of the 109 files have an engine record. They are not held-out files: they were measured in the as-is stage, before L3 was written, and the records do not show that L3 was shaped on the primary population alone.

## Appendix G. The sensitivity population P1

In P1 the claim's rates are 91.4% and 4.6% under the upper bound (30.2% and 0.8% as written), and 94.1% and 12.2% with the seven largest families weighted equally (94.6% and 21.5% with all 14 families). The planned contrast R_WIDE minus R_ID is 6.1 points (4.7 to 6.1 leaving one repository out) and −0.0 as written.

**Table G1.** As Table 1, P1 (as-is set 872 files; full-configuration set 931 files).

| Shape | Set | n (repos) | Median | ≥ 5% | loss_949 ≥ 50% | As written ≥ 5% | Full config. n | Full config. ≥ 5% |
|---|---|---|---|---|---|---|---|---|
| R_ID | all | 442 (336) | 0.8% | 28.1% | 36.7% | 7.0% | 454 | 29.1% |
| R_ID | only | 165 (135) | 0.3% | 1.8% | 1.2% | 1.2% | 171 | 1.8% |
| R_WIDE | all | 52 (49) | 42.7% | 86.5% | 61.5% | 15.4% | 54 | 88.9% |
| R_WIDE | only | 8 (7) | 6.3% | 5/8 | 0/8 | 2/8 | 8 | 5/8 |
| R_TAG_WIDE | all | 62 (50) | 55.9% | 88.7% | 48.4% | 30.6% | 66 | 89.4% |
| R_TAG_WIDE | only | 6 (6) | 38.9% | 5/6 | 2/6 | 4/6 | 6 | 5/6 |
| R_TAG_HUGE | all | 54 (42) | 73.6% | 87.0% | 48.1% | 27.8% | 58 | 87.9% |
| R_BLOCKEVAL | all | 131 (115) | 3.6% | 43.5% | 94.7% | 7.6% | 137 | 47.4% |
| T_COLL | all | 129 (73) | 0.8% | 39.5% | 24.0% | 3.1% | 139 | 36.7% |
| T_COLL | only | 25 (17) | 0.0% | 12.0% | 0.0% | 0.0% | 35 | 8.6% |
| T_KEY | all | 225 (143) | 0.2% | 28.9% | 19.1% | 2.7% | 254 | 26.4% |
| T_KEY | only | 64 (45) | 0.0% | 0/64 | 0/64 | 0/64 | 91 | 0/91 |
| ENGINE | all | 206 (171) | 88.3% | 67.5% | 68.9% | 22.3% | 213 | 70.9% |
| ENGINE | only | 75 (59) | 0.0% | 49.3% | 49.3% | 38.7% | 77 | 50.6% |

**Table G2.** As Figure 2, P1, all files: files by loss interval and share.

| Loss | Upper bound, 872 files | As written, 872 | Full configuration, upper bound, 931 |
|---|---|---|---|
| exactly 0 | 308 (35.3%) | 577 (66.2%) | 341 (36.6%) |
| (0, 1%) | 232 (26.6%) | 186 (21.3%) | 242 (26.0%) |
| [1%, 5%) | 99 (11.4%) | 37 (4.2%) | 100 (10.7%) |
| [5%, 20%) | 50 (5.7%) | 25 (2.9%) | 50 (5.4%) |
| [20%, 50%) | 19 (2.2%) | 3 (0.3%) | 19 (2.0%) |
| [50%, 80%) | 9 (1.0%) | 1 (0.1%) | 9 (1.0%) |
| [80%, 100%] | 155 (17.8%) | 43 (4.9%) | 170 (18.3%) |
| 5% or more | 233 (26.7%) [23.4–30.3] | 72 (8.3%) [6.3–10.3] | 248 (26.6%) [23.2–30.0] |

## Appendix H. False-positive reduction by coverage of the pool (post hoc)

**Table H1.** Relocation loss (maximum over argument locations, Section 6.5) and false-positive reduction, P0, files with both measures (Section 9). The row "key occurs in the pool" can include files whose excluded rules are not in the model.

| Files | n | Loss ≥ 5% | of these, reduction < 0.1 points | Loss < 5%, reduction ≥ 0.1 points |
|---|---|---|---|---|
| All | 246 | 113 | 68 | 2 |
| Key occurs in the pool | 196 | 97 | 62 | 0 |
| Key not in the pool | 37 | 10 | 6 | 0 |
| No key (collection-wide) | 13 | 6 | 0 | 2 |

Table H1 splits the 246 files with both measures by whether the key occurs in the pool (post hoc). Rank correlation between reduction and loss is 0.82 over the 246 files (0.89 for the 196), but 0.25 as a weighted mean within strata of the number of rules removed (0.38 for the 196). On the pool, 62 of the 97 files whose key occurs in it and that lose 5% or more reduce benign alarms by less than 0.1 points, and the two files that reduce them by 0.1 points or more at a loss below 5% name no key; as a lower bound, this describes the pool only.

## Appendix I. The claim's contrast on the anomaly-rule loss (post hoc)

The anomaly-rule loss, loss_949, is measured on the 3,249 inputs on which rule 949110 fires at baseline (Section 5). Unlike D, these keep most of the positive inputs whose expected rule does not fire at baseline (Table I1). Table I2 repeats the claim's split on this quantity, and on the interruption loss of the full configurations. It reinforces the claim; it is not a result about any attack family.

**Table I1.** Composition of D and of the inputs behind loss_949 (the same for P0 and P1).

| Inputs | D | Behind loss_949 |
|---|---|---|
| All | 2,261 | 3,249 |
| Family 942 (SQL injection) | 124 (5.5%) | 731 (22.5%) |
| Family 941 (cross-site scripting) | 80 (3.5%) | 154 (4.7%) |
| Families 942 and 941 | 204 (9.0%) | 885 (27.2%) |

**Table I2.** Files that lose 5% or more, by group. "Wide or switch" is the files with a removal expanding to ten or more rules or an engine or body-inspection switch; "without R_BLOCKEVAL" leaves out the files that remove the anomaly-scoring rules, which stop rule 949110 by definition.

| Quantity, variant, set | Wide or switch | Same, without R_BLOCKEVAL | Other | Other, without R_BLOCKEVAL |
|---|---|---|---|---|
| loss_949, upper bound, as-is set, P0 | 164 of 190 (86.3% [79.5–92.2]) | 121 of 145 (83.4%) | 65 of 627 (10.4% [7.7–13.4]) | 3 of 560 (0.5%) |
| loss_949, as written, as-is set, P0 | 55 of 190 (28.9%) | 42 of 145 (29.0%) | 39 of 627 (6.2%) | 2 of 560 (0.4%) |
| loss_949, upper bound, as-is set, P1 | 191 of 222 (86.0%) | 136 of 165 (82.4%) | 74 of 650 (11.4%) | 5 of 576 (0.9%) |
| loss_int, upper bound, full configurations, P0 | 242 of 264 (91.7%) | 130 of 151 (86.1%) | 116 of 696 (16.7%) | 54 of 629 (8.6%) |

*Caption.* In the last row, 53 of the 54 "other" files without R_BLOCKEVAL have a detection-only switch, which keeps detection and loses interruption by definition; on loss_949 these files lose almost nothing.

In Table 1, the anomaly-rule loss is at least 50% in 93.8% of the 112 files with R_BLOCKEVAL, while detection loss reaches 5% in 40.2%; this follows from the definition, as 105 of them remove 949110 itself and the other seven 959100, and checks the harness.

## Appendix J. Relocation loss by the number of rules named (post hoc)

**Table J1.** Relocation loss by the number of rules named, files with literal-key-only or collection-only target exclusions, P0 (n; median; share reaching 5%). The strata were cut at 1, 9 and 99 after inspecting the quantiles.

| Rules named | Collection-wide only | Literal key only |
|---|---|---|
| 0-1 | 16; 0.0%; 0.0% | 74; 0.0%; 0.0% |
| 2-9 | 3; 0.0%; 0.0% | 31; 0.0%; 0.0% |
| 10-99 | 4; 0.0%; 0.0% | 12; 5.3%; 58.3% |
| 100 or more | 4; 89.2%; 75.0% | 35; 99.5%; 97.1% |

*Caption.* Below ten rules the loss is zero at the median and at 5%; at one hundred or more the medians are 89.2% and 99.5%. In P1 the strata barely change. The recurring 99.5% (and 84.2% for interruption at GET locations, 46.8% for detection at POST locations) are ceilings: an exclusion that removes every rule at a location loses its fixed baseline inputs (549 of 552 at a GET argument).

## Appendix K. Paranoia levels 1 and 2 (fixed before the paranoia-level re-measurement)

Everything here is in the plan for the paranoia-level re-measurement (Section 5); no analysis was added after the results. At each level the baseline differs from that of level 4 only in the setting that gives the detection and the blocking paranoia level, both set to that level; detection-only mode, request-body inspection, the rule files and the CRS default thresholds are unchanged, and so are the rules that define D and the other denominators. Files keep their identity, records and shapes from the first measurement and were not parsed again. The 925 as-is files are the as-is sets of P0 and P1 together (817 and 872) and the 1,070 full configurations the full-configuration sets (960 and 931); all were measured at every level with the same loadability as at level 4 and without run-time failures, so comparisons between levels use the same files.

**Build and calibration.** The runs used one build of libmodsecurity 3.0.17 (from the release tarball, checked by its hash) with PCRE 8.39 on x86_64 Linux, and drivers compiled from the released sources. Before levels 1 and 2 it was checked at level 4. Its baselines gave the same D (2,261 tests), the same 3,249 inputs behind loss_949 and the same 2,247 interrupted inputs as the first measurement, and no test fired a different set of rules. Then 65 files, 20 from each of three strata of P0 and the six whose upper bound differed between the as-is and full-configuration stages of the first measurement (Section 5), gave the same values in both stages. For those six files each stage again gave its own earlier value, so their difference comes from the stages' procedures, not from the builds. After levels 1 and 2, level 4 was rerun in full, and no value of the 925 and 1,070 files differs from the first measurement.

**Table K1.** Baseline sets by paranoia level (3,967 requests; 3,269 positive inputs).

| Level | D | Inputs behind loss_949 | Interrupted inputs of D | Families 944 and 932 | Family 942 | Family 941 |
|---|---|---|---|---|---|---|
| 1 | 1,350 | 1,619 | 1,331 | 806 (59.7%) | 67 (5.0%) | 69 (5.1%) |
| 2 | 1,826 | 2,828 | 1,798 | 1,097 (60.1%) | 120 (6.6%) | 80 (4.4%) |
| 4 | 2,261 | 3,249 | 2,247 | 1,478 (65.4%) | 124 (5.5%) | 80 (3.5%) |

*Caption.* Family counts are of D (944 Java, 932 remote command execution, 942 SQL injection, 941 cross-site scripting). At levels 1 and 2 every test of D is also in D at level 4.

**Table K2.** The claim's split at each level: share of files at 5% or more among those with a wide removal or a switch against the other files, and the difference in points. As-is set and P0 unless stated. At levels 1 and 2 every row meets both lines of Section 5.

| Quantity, variant, set | Level 1 | Level 2 | Level 4 |
|---|---|---|---|
| Loss, upper bound | 93.7% vs 4.5% (89.2) | 91.6% vs 4.9% (86.6) | 91.6% vs 4.5% (87.1) |
| Loss, as written | 34.7% vs 0.6% (34.1) | 32.6% vs 0.6% (32.0) | 32.6% vs 0.6% (32.0) |
| Loss, upper bound, full configurations | 97.0% vs 4.0% (92.9) | 95.5% vs 4.5% (91.0) | 95.5% vs 4.0% (91.4) |
| Loss, upper bound, P1 | 93.2% vs 4.9% (88.3) | 91.4% vs 5.4% (86.1) | 91.4% vs 4.6% (86.8) |
| Loss, upper bound, full configurations, P1 | 95.7% vs 4.6% (91.1) | 94.0% vs 5.0% (89.0) | 94.0% vs 4.3% (89.7) |
| Loss, as written, P1 | 32.0% vs 0.8% (31.2) | 30.2% vs 0.8% (29.4) | 30.2% vs 0.8% (29.4) |
| Loss, seven families weighted equally, upper bound | 93.2% vs 8.5% (84.7) | 94.2% vs 10.2% (84.0) | 94.2% vs 10.7% (83.5) |
| Same, as written | 33.2% vs 1.9% (31.2) | 33.2% vs 1.1% (32.0) | 33.2% vs 1.1% (32.0) |
| loss_949, upper bound | 92.6% vs 17.9% (74.8) | 89.5% vs 12.0% (77.5) | 86.3% vs 10.4% (75.9) |
| loss_949, as written | 34.7% vs 6.5% (28.2) | 28.4% vs 6.2% (22.2) | 28.9% vs 6.2% (22.7) |
| loss_int, full configurations | 97.0% vs 19.3% (77.7) | 95.8% vs 18.5% (77.3) | 91.7% vs 16.7% (75.0) |

*Caption.* Differences are computed before rounding. The first two rows are those of Table 4 and decide; the others are the planned sensitivity rows. Group sizes: 190 and 627 files in the as-is set, 264 and 696 in the full configurations, 222 and 650 in the as-is set of P1, 232 and 699 in its full configurations.

**Without the files that lose blocking by definition.** On loss_949 without the files that remove the anomaly-scoring rules (145 with a wide removal or a switch, 560 others), the rates are 91.0% and 8.9% at level 1, 87.6% and 2.3% at level 2 and 83.4% and 0.5% at level 4; on loss_int without the files with a detection-only switch (244 and 640 full configurations), 96.7% and 12.2%, 95.5% and 11.4%, and 91.0% and 9.4%. The rise of the other files on loss_949 at level 1 is thus not confined to removals of the anomaly-scoring rules; for the same 627 files their share at 5% is 7.5 points higher than at level 4 (95% interval 5.2 to 10.2).

**Against level 4.** Paired by file (as-is set, P0, upper bound), the loss at level 1 minus that at level 4 is below zero for 121 files, zero for 337 and above zero for 359 (10th and 90th percentiles −0.2 and +3.0 points; rank correlation 0.977); 4 files fall below 5% and 8 rise to it. At level 2 the counts are 119, 337 and 361 (−0.3 and +0.6 points; 0.995), and 0 and 3. As written, the loss at levels 1 and 2 is above that at level 4 for 197 and 201 files and below it for 35 and 31. On the tests that both levels share, which are all of D at level 1 or 2, 803 of the 817 files lose the same share at levels 1 and 4 and 14 lose more at level 1, none less (946 and 14 of the 960 full configurations), and as written all 817 lose the same; at level 2 all 817 lose the same (one file of P1 loses more). We did not examine the 14 files.

**Shapes and checks by definition.** Files whose only main shape is R_ID reach 5% in 4, 5 and 3 of 163 at levels 1, 2 and 4 under the upper bound (2 at each level as written); files with a wide removal in 83, 79 and 79 of 91 (26, 22 and 22 as written); and the 52 of these without an engine record or a removal of the anomaly-scoring rules in 46 at every level. The rank correlation between the removed share and the loss, in the 640 files without engine records, is 0.859 at level 1 and 0.840 at level 2 (0.841 at level 4). As the definitions imply, a static `SecRuleEngine Off` loses 100% at every level (31 files), and a static detection-only mode loses no detection at the median and all interruption (55 files). The 28 files that turn request-body inspection off, without switching the engine off, lose a median 91.3% at level 1 and 87.8% at level 2: the share of each level's D whose expected rules are not all in phase 1 (88.3% at level 4).

**Runs.** Each output row records its level, start and end times, the commit of the code and the hashes of the library and drivers. Levels 1, 2 and 4 ran one after another on eight workers on 2026-11-30 from 03:36:04 to 04:35:26, without failures, memory waits or stops, and the report script was run once, after the last run had ended.

## Appendix L. Loss weighted by rule family (post hoc)

**Figure 3 (data table; post hoc).** Loss with D weighted by test or by rule family, P0, 817 files: "wide or switch" is the 190 files with a removal of ten or more rules or an engine or body-inspection switch, "other" the 627 others.

| Weighting | Variant | Median | ≥ 5% | Wide or switch: ≥ 5% | Other: ≥ 5% |
|---|---|---|---|---|---|
| by test | upper bound | 0.22% | 24.7% | 91.6% | 4.5% |
| families equal, 7 with ≥ 50 tests | upper bound | 0.45% | 30.1% | 94.2% | 10.7% |
| families equal, all 14 | upper bound | 0.67% | 37.3% | 94.7% | 19.9% |
| by test | as written | 0.00% | 8.1% | 32.6% | 0.6% |
| families equal, 7 | as written | 0.00% | 8.6% | 33.2% | 1.1% |
| families equal, 14 | as written | 0.00% | 15.7% | 35.8% | 9.6% |

*Caption.* A family is the first three digits of a test's rule id. With all 14 families each weighs 7.1%, so in the four families of 2 to 6 tests a single removed rule can lose 7.1%; the text therefore uses the seven families. The contrast remains under every weighting, but its lower side depends on the weighting.

## References

- [appelt2018] D. Appelt, C. D. Nguyen, A. Panichella, L. C. Briand. A Machine-Learning-Driven Evolutionary Approach for Testing Web Application Firewalls. IEEE Transactions on Reliability 67(3), 2018, pp. 733-757. doi:10.1109/tr.2018.2805763
- [coraza897] Coraza project. chore: improve GetField logic. Pull request #897, merged 2023-11-02. https://github.com/corazawaf/coraza/pull/897 (accessed 2026-11-29)
- [crsblog2021] C. Folini. Disabling Request Body Access in ModSecurity 3 Leads to Complete Bypass. OWASP Core Rule Set project blog, 2021-03-02. https://coreruleset.org/20210302/disabling-request-body-access-in-modsecurity-3-leads-to-complete-bypass/ (accessed 2026-11-29)
- [crsdoc] OWASP Core Rule Set project. False Positives and Tuning (CRS Documentation, section "Rule Exclusions"). https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/ (accessed 2026-11-29)
- [modsec2465] ModSecurity issue tracker. SecRequestBodyAccess off skips the phase:2 rules. Issue #2465, opened 2020-12-02. https://github.com/owasp-modsecurity/ModSecurity/issues/2465 (accessed 2026-11-29)
- [rahman2019] A. Rahman, C. Parnin, L. Williams. The Seven Sins: Security Smells in Infrastructure as Code Scripts. Proc. 41st ICSE, 2019, pp. 164-175. doi:10.1109/icse.2019.00033
- [rahman2021] A. Rahman, M. R. Rahman, C. Parnin, L. Williams. Security Smells in Ansible and Chef Scripts: A Replication Study. ACM TOSEM 30(1), 2021, pp. 1-31. doi:10.1145/3408897
- [rahman2023] A. Rahman, S. I. Shamim, D. B. Bose, R. Pandita. Security Misconfigurations in Open Source Kubernetes Manifests: An Empirical Study. ACM TOSEM 32(4), 2023, pp. 1-36. doi:10.1145/3579639
- [reyes2025] A. Reyes Narváez, M. Curipallo Martínez, E. Reyes Narváez, F. Lara, E. P. Reyes Narváez, H. Barba Molina. Evaluation Framework for False Positives in Open-Source WAFs Based on OWASP CRS Paranoia Levels: A Systematic Approach for Comparative Measurement. XXXIII Conference on Electrical and Electronic Engineering (Eng. Proc. 115), 2025, article 1. doi:10.3390/engproc2025115001
- [reyes2026] A. Reyes Narváez, M. Curipallo Martínez, H. Barba Molina. AutoEx: A Log-Driven Framework for Automated Exception Rule Generation in OWASP CRS-Based Web Application Firewalls. Electronics 15(9), 2026, article 1877. doi:10.3390/electronics15091877
- [riggio2025] E. Riggio, C. Pautasso. Pipelines Under Pressure: An Empirical Study of Security Misconfigurations of GitHub Workflows. PROFES 2025, LNCS, pp. 220-236. doi:10.1007/978-3-032-12089-2_14
- [scano2025] C. Scano, G. Floris, B. Montaruli, L. Demetrio, A. Valenza, L. Compagna, D. Ariu, L. Piras, D. Balzarotti, B. Biggio. ModSec-Learn: Boosting ModSecurity with Machine Learning. Distributed Computing and Artificial Intelligence, Special Sessions I, 21st Int. Conf. (LNNS), 2025, pp. 23-33. doi:10.1007/978-3-031-76459-2_3
- [spoa2023] coraza-spoa issue tracker. Runtime error checking header user-agent. Issue #95, opened 2023-11-11, closed 2023-11-13. https://github.com/corazawaf/coraza-spoa/issues/95 (accessed 2026-11-29)
- [tuncer2018] O. Tuncer, N. Bila, S. Duri, C. Isci, A. K. Coskun. ConfEx: Towards Automating Software Configuration Analytics in the Cloud. 2018 48th Annual IEEE/IFIP DSN Workshops, pp. 30-33. doi:10.1109/dsn-w.2018.00019
- [wool2004] A. Wool. A quantitative study of firewall configuration errors. IEEE Computer 37(6), 2004, pp. 62-67. doi:10.1109/mc.2004.2
- [wool2010] A. Wool. Trends in Firewall Configuration Errors: Measuring the Holes in Swiss Cheese. IEEE Internet Computing 14(4), 2010, pp. 58-65. doi:10.1109/mic.2010.29
- [xu2018] T. Xu, D. Marinov. Mining container image repositories for software configuration and beyond. Proc. 40th ICSE: New Ideas and Emerging Results, 2018, pp. 49-52. doi:10.1145/3183399.3183403
- [yin2011] Z. Yin, X. Ma, J. Zheng, Y. Zhou, L. N. Bairavasundaram, S. Pasupathy. An empirical study on configuration errors in commercial and open source systems. Proc. 23rd ACM SOSP, 2011, pp. 159-172. doi:10.1145/2043556.2043572
