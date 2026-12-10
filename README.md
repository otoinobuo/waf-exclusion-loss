# Which WAF Exclusions Lose Detection? Report, tables, analysis plan and code

Author: Nobuo Otoi (ba-cybersecurity.com, Tokyo, Japan)

This repository (https://github.com/otoinobuo/waf-exclusion-loss) holds the technical report (version 1.1, November 2026), the data tables behind it, the analysis plan that was fixed before the measurements, and the scripts that produced the numbers.

## What the report says

> Across 817 files from 519 public repositories, measured with ModSecurity v3.0.17 and CRS 4.18.0 at paranoia level 4 on the 2,261 CRS regression tests that the baseline detects as expected (two thirds of them Java and remote-command-execution tests), the median file loses 0.2% of detection when every conditional exclusion is applied to every request (an upper bound for the exclusions we extracted, in all but one file) and 0% as written. Of the files that remove ten or more rules at once, by ID list or range, tag or message, or switch the rule engine or request-body inspection off (23.3% of files), 91.6% lose 5% or more under the upper bound (32.6% as written), against 4.5% of the other files (0.6% as written; post hoc); with the seven largest rule families weighted equally, 94% and 11% (33% and 1% as written). Removals lose about what the file predicts; how engine switches act differs between ModSecurity v3.0.17 and Coraza v3.0.4 and shows only in execution. The measure is detection lost on a regression suite, not the ease of attacking a live site.

The relation is an association, not an effect of the writing shape (report, Section 1 and Section 6.2).

## Contents

| Path | What it is |
|---|---|
| `report/report_en.md`, `report/report_en.pdf` | The report (English; 18 pages as PDF). |
| `report/summary_ja.md` | Short summary in Japanese (Markdown only). |
| `tables/*.csv` | Every table and figure data table of the report, one CSV each, named by the number in the report (`table_1.csv`, `figure_2.csv`, `table_4.csv`, `table_k1.csv`, ...). Built from the Markdown tables; no number is added. `table_j1.csv` and `table_a1.csv` are reshaped to long form; in `table_f1.csv` the empty first-column cells of the report are filled down. |
| `plan/analysis_plan.md` | The analysis plan fixed before the measurements (stages R1 to R3 and R6), copied unchanged except for the replacements listed in `plan/REDACTIONS.md`. |
| `plan/commit_times.md` | When each section of the plan was first committed (taken from the working repository's history, which the public repository does not carry), how that compares with the first output of each stage, and which mark of the report (Section 5) belongs to which part of the plan. |
| `plan/REDACTIONS.md` | The places redacted in the plan: line, kind, reason (the redacted words are not repeated). |
| `code/scripts/` | Collection, population, parsing, measurement, static checkers, summaries, the Coraza rerun and the paranoia-level re-measurement (see the table below). |
| `code/drivers/` | Sources of the small programs that feed requests to an engine: `modsecr` (as-is measurement), `modsecr_i` and `corazar_i` (relocation and full-configuration measurements, with the interruption flag; Coraza v3.0.4) and `corazar_i_latest` (the same driver built against Coraza v3.8.1, used for the rerun). No binaries. |
| `code/config/base_pl4.conf` | The baseline configuration template (CRS 4.18.0, paranoia level 4, DetectionOnly). |
| `MANIFEST.md` | For each file: origin, source commit, number of lines changed for release, sha256. |
| `LICENSE`, `LICENSE-docs` | MIT for the code; CC BY 4.0 for the report, tables and plan. |

## Versions

- ModSecurity v3.0.17 (libmodsecurity); CRS 4.18.0; Coraza v3.0.4 (Go module pinned in `code/drivers/corazar_i/go.mod`) and, for the rerun only, Coraza v3.8.1 (`code/drivers/corazar_i_latest/go.mod`).
- Collection through the GitHub REST API (`search/code`, blob and repository endpoints) with the `gh` command line tool.
- Python 3.10 with numpy 2.2.6 and PyYAML 6.0; a C++17 compiler for the ModSecurity drivers; Go for the Coraza drivers (the module files say 1.19 and 1.25.0).
- Report PDF: pandoc 3.14 with XeLaTeX (TeX Live 2026).

## Coraza

The second engine in the report is Coraza v3.0.4, a 2023 release. Its run-time failures on some configurations are a known defect of that version, fixed in v3.1.0 (2024-02-09); they are not a defect of the measurement harness. The comparison between the engines therefore rests on an old version, which also ignores some kinds of exclusion (see Section 8 of the report). We reran only the files that failed on v3.0.4 with the current release v3.8.1 (2026-10-02), and no failure occurred. If you run Coraza v3.0.x, upgrade. The comparison itself was not repeated on v3.8.1.

The drivers record a failure of a single request and go on (the marker `CRASH` in their output); the scripts leave such requests out of the denominator and count them.

## Section 9 cannot be reproduced from this repository

The false-positive comparison of Section 9 uses a per-rule false-positive model fitted in separate, unpublished work of the author, and the data of that work. Neither is part of this repository, so Section 9 and Table H1 cannot be reproduced from it; the model's script that applies it is not included either.

## Stage names used in the code

The scripts keep the names of the stages in which the work was done.

| Name | Meaning in the report |
|---|---|
| R1 | Collection and the primary population (Section 3, Appendix A). |
| R2 | As-is measurement: exclusion records, shapes, loss per file, checkers L1 and L2 (Sections 4, 5, 6, 7). |
| R3 | Second measurement: relocation of values for target exclusions, full configurations, checker L3, second engine, false-positive comparison (Sections 5 to 9). |
| R4 | Additional summaries computed from the stored outputs, no new measurement (`r4_*.py`). |
| R5 | Post hoc rerun of the files that failed on Coraza v3.0.4, with the current release (Section 8). |
| R6 | Re-measurement at paranoia levels 1 and 2, with a repeat at level 4, ModSecurity only (Section 6.6, Appendix K). |
| P0 | Primary population: 1,393 files in 775 repositories (Section 3). |
| P1 | Sensitivity population (Section 3, Appendix G). |
| t, w | Upper-bound variant and as-written variant (Section 5). |

## Scripts

| Role | Files |
|---|---|
| Collection | `collect.py`, `fetch.py` |
| Population | `analyze.py` (removal steps), `pop_r2.py`, `r1_check.py` |
| Parsing and shapes | `ir.py`; summaries `r2_types.py` |
| Conversion of the regression tests into requests | `r2_tests.py` (the conversion script; Appendix A) |
| As-is measurement | `r2_common.py`, `r2_loss.py`, `r2_loss_report.py` |
| Second measurement | `r3_common.py`, `r3_run.py`, `r3_pool.py`, `r3_base.sh`, `r3_all.sh`, `r3_build_drivers.sh` |
| Static checkers | `r2_linter.py` (L1, L2), `r3_lib.py`, `r3_linter_l3.py` (L3) |
| Agreement of the two engines (Table 3) | `r3_coraza_recheck.py` |
| Summaries | `r3_report.py`, `r4_dist.py`, `r4_engine.py`, `r4_measure.py`, `r4_measure2.py` |
| Coraza rerun | `r5_build_drivers.sh`, `r5_rerun.py`, `r5_summary.py` |
| Paranoia levels 1 and 2 | `r6_build_drivers.sh`, `r6_lists.py`, `r6_stage01.sh`, `r6_main.sh`, `r6_run.py`, `r6_calcheck.py`, `r6_report.py` |

The scripts expect the layout `scripts/`, `data/`, `results/` and `drivers/` next to each other (as in `code/`, with `data/` and `results/` created by the steps below). The comments and report strings in the scripts are partly in Japanese.

## Reproduction

A repeat will not give the same files: the search index changes from day to day and the endpoint returns totals that vary by a few percent between calls (report, Section 3). The collected files are not redistributed and are not part of this repository; each repeat must collect its own.

1. Collection. `python3 scripts/collect.py` runs the 14 queries of Appendix A (strings in `tables/table_a1.csv`) with size bisection; `python3 scripts/fetch.py` fetches the blobs and repository metadata. Both call the `gh` tool, which must be authenticated; no token is stored in the code (`gh` reads its own credential store or the `GH_TOKEN` environment variable). Put the twelve official CRS release tarballs into `data/crs/` (3.3.9, 3.3.10 and 4.24.0 to 4.30.0, Section 3) and CRS 4.18.0 unpacked as `data/crs/coreruleset-4.18.0/`. Then `python3 scripts/analyze.py` and `python3 scripts/r1_check.py`.
2. Requests. `python3 scripts/r2_tests.py` converts the CRS 4.18.0 regression tests into `data/r2/tests.tsv` and `tests_meta.jsonl` (3,967 requests).
3. Engines. Build the drivers (`scripts/r3_build_drivers.sh` builds `modsecr_i` and `corazar_i`; `modsecr` is built from `drivers/modsecr/main.cc` the same way against libmodsecurity). Put `config/base_pl4.conf` and a copy of the CRS rules directory into `data/engine/`. The as-is baseline `data/r2/base_pl4.tsv` is the output of `modsecr` for `base_pl4.conf` on `data/r2/tests.tsv`; the original command was not recorded, so this is inferred from how `r2_loss.py` calls the driver.
4. As-is measurement. `python3 scripts/pop_r2.py`; `python3 scripts/ir.py`; `nice -n 15 python3 scripts/r2_loss.py 3`; then `cd scripts && python3 r2_types.py && python3 r2_loss_report.py && python3 r2_linter.py`.
5. Second measurement. `scripts/r3_base.sh`, `scripts/r3_pool.py`, `scripts/r3_all.sh`, then `cd scripts && python3 r3_report.py && python3 r3_linter_l3.py`; `python3 r3_coraza_recheck.py` tabulates the agreement of the two engines on the configurations that Coraza ran to the end (Table 3).
6. Additional summaries. `python3 scripts/r4_dist.py`, `r4_engine.py`, `r4_measure.py`, `r4_measure2.py` (see the limits below).
7. Coraza rerun. `scripts/r5_build_drivers.sh latest` builds the v3.8.1 driver (Docker needed); `python3 scripts/r5_rerun.py tgt|all --bin <driver> --label <name>` reruns the files whose v3.0.4 run failed (the list of keys is described in the script header) and `python3 scripts/r5_summary.py` tabulates the result.
8. Paranoia levels (stage R6; ModSecurity only). `scripts/r6_build_drivers.sh` builds the two ModSecurity drivers on a Linux x86_64 host (libmodsecurity 3.0.17 under the directory given by `TOOLS`); `scripts/r6_lists.py` writes the lists of files to measure from the outputs of the first measurement (keys only, no names); `scripts/r6_stage01.sh` runs the baselines of the levels and the calibration at level 4; `scripts/r6_calcheck.py` compares the calibration with the first measurement; `scripts/r6_main.sh` runs levels 1, 2 and 4 (as-is, then full configurations); `scripts/r6_report.py` tabulates the analyses of the plan (Section 6.6 and Appendix K of the report). The execution times of the stages are in `plan/commit_times.md`.

## Not included, and why

- The collected configuration files, the list of files and repositories, and the file-level outputs (`data/`): they are other people's files, and the report states that only aggregate values are published. There is no file-level table.
- The regression-test inputs: they are the CRS project's files; obtain them from the official CRS 4.18.0 release.
- Engine binaries and the CRS rules.
- Section 9 of the report (false-positive comparison): see above; its script and output are not included, so `r4_measure.py` section 3 cannot run from this repository.
- Minimal reproductions of the Coraza failure and tools that trace where it occurs, and diagnostic and debugging scripts.
- Internal notes of the author and the results files of the stages (`results/`). The plan is included, with redactions (`plan/REDACTIONS.md`); it names scripts and result files that are not all part of this repository.
- `r4_measure2.py` sections 2 to 4 read the version history of the original working repository and of the conversion script; they cannot be repeated from a copy without that history.

## Changes made for release

Only comments and strings were edited, to remove machine names, absolute paths, names of related work, internal identifiers and review labels; four shell scripts use paths relative to themselves; `r2_tests.py` defines the data directory itself instead of importing it from a helper of the related work; a few slice expressions were written in an equivalent form. In `r5_rerun.py` the option that enabled a diagnostic driver and in `r5_summary.py` the parts that read the minimal reproductions were removed, and in `r3_report.py` a hand-written history note and a failure-by-loss tabulation were removed. The number of changed lines per file is in `MANIFEST.md`.

## Version 1.1

Version 1.1 adds two things: (1) the claim's contrast measured on the blocking quantities, the anomaly-rule loss and the interruption loss (Section 6.1, Appendix I); (2) a re-measurement at paranoia levels 1 and 2 (Section 6.6, Appendix K), in which the claim held at both levels. Some tables moved to appendices (Appendices J and L).

## Citation

Otoi, N. (2026). Which WAF Exclusions Lose Detection? Measuring Public ModSecurity and CRS Exclusion Files Against the CRS Regression Suite. Technical report, version 1.1. Zenodo. https://doi.org/10.5281/zenodo.24659279

This is version 1.1. The DOI of all versions is https://doi.org/10.5281/zenodo.24654475 ; version 1 has the DOI https://doi.org/10.5281/zenodo.24654476 .

Also on SSRN: https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7769859

Summary and citation: https://ba-cybersecurity.com/research/waf-exclusion-loss/

## Licence

- Code (`code/`): MIT (`LICENSE`).
- Report, tables and analysis plan (`report/`, `tables/`, `plan/`): CC BY 4.0 (`LICENSE-docs`).
