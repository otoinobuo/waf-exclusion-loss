# Commit times of the analysis plan and first outputs of each stage

Sources: `git log` of the working repository (times are +0900) and, for the output files, the creation and last-modification times of the files in the file system. The stored outputs carry no per-row times, so a file time is the creation or last-write time of the whole file, not the time of its first record. Times are 2026.

## 1. Sections of the plan and when they were first committed

The plan file has had four commits and none since 9d9dedd. Line numbers refer to `analysis_plan.md`.

| Stage and sections | Lines | First committed | Later changes |
|---|---|---|---|
| R1: collection and population (sections 1 to 4) | 1 to 38 | 3c9ce0f, 2026-10-03 14:18:55 ("plan and collector") | 75c75a3, 2026-10-03 16:34:19: added section 3 step S3b (documentation files) and replaced the definition of the official sample set in S4(c) by the twelve releases and the file-name-independent hash match. |
| R2: types, executed loss, checker v1 (sections 0 to 5) | 41 to 97 | 2065033, 2026-10-03 16:38:44 | none |
| R3: relocation, checker L3, second engine, false-positive comparison (S1 to S4, output) | 100 to 135 | 9d9dedd, 2026-10-05 00:28:19 | none |

The heading of the R3 section says "fixed before measuring: 2026-10-04"; the section was first committed on 2026-10-05. A state note in the repository (commit 4bbca2e, 2026-10-04 10:40:12) already called the R3 section fixed, but the plan file at that commit has no R3 section.

## 2. First outputs of each stage, compared with the plan commit

### R1

| Item | Time | Before or after the plan commit |
|---|---|---|
| Plan, sections 1 to 4 (3c9ce0f) | 2026-10-03 14:18:55 | |
| First hit file (created when the collector started) | 2026-10-03 14:18:55 | same second |
| Query log | created 14:19:03 | after, by 8 seconds |
| Last hit file closed | 14:42:50 | after |
| First population output (`population.jsonl`, counts table) | 16:34:02 to 16:34:03 | after |
| Edit of removal steps S3b and S4(c) (75c75a3) | 16:34:19 | after the first population output was written, in the same commit as the counts table |

For R1 the plan and the first collection output are in the same second, so the timestamps cannot show that the collection was fixed before it ran. The removal steps were first committed about two hours before the first population output, but two of them were edited in the commit that contains that output. The report marks no analysis as fixed in advance for R1.

### R2

| Item | Time | Before or after the plan commit |
|---|---|---|
| R1 homework check output (`r1_check`) | 2026-10-03 16:37:44 | before (the definition of P1 in the plan rests on it, which the plan states) |
| Plan, sections 0 to 5 (2065033) | 16:38:44 | |
| Population file for R2 (`pop_r2`) | 16:40:32 | after |
| Parsed records (`ir`) | created 16:40:35 | after |
| First as-is loss output (loss file and log) | created 16:42:27 | after (about 3 minutes 43 seconds) |
| Type tabulation (`r2_types`) | 16:42:53 | after |
| First commit of the R2 scripts and a type table, with the report script holding the list of main shapes (cf29191) | 16:51:30 | after |
| Last write to the loss file | 17:31:11 | after |
| Commit of the loss and checker results (7de921d) | 17:32:13 | after |

R2 matches Section 5 of the report: the plan was committed at 16:38 and the first as-is loss output is at 16:42. The two files at 16:40 are the population and the parsed records, which are inputs to the measurement.

### R3

The R3 plan was committed on 2026-10-05 at 00:28:19 (9d9dedd). File times of the outputs, from the repository's own record of 2026-11-29:

| Output | File time | Relative to the R3 plan commit |
|---|---|---|
| Baselines, ModSecurity (two files) | 10-04 06:34:15 and 06:41:39 | before |
| Baselines, Coraza (two files) | 10-04 06:34:22 and 06:41:54 | before |
| Payload table | 10-04 06:43:28 | before |
| Location baseline, ModSecurity | 10-04 07:08:43 | before |
| Location baseline, Coraza | 10-04 07:17:13 | before |
| False-positive estimates | 10-04 10:37:22 to 10:37:35 | before |
| Full configurations, ModSecurity (current) | 10-04 16:32:37 | before |
| Target-exclusion-only configurations, ModSecurity (current) | 10-05 01:28:36 | after (the earlier part, about 88 of 388 files by a progress note, was written before; per-row times are not stored) |
| Target-exclusion-only and full configurations, Coraza (current) | 10-05 04:13:53 and 04:17:27 | after (re-run) |
| False-positive estimates by location | 10-05 04:33:51 | after |

So the R3 plan was committed after the baselines, the location baselines on both engines, the false-positive estimates and the ModSecurity run of the full configurations, and before the final target-exclusion runs and the re-runs. Earlier versions of the Coraza runs also pre-date the plan commit. This agrees with Section 5 of the report ("committed after part of that measurement had run"). The modification time of the plan file in the working tree (10-04 06:37:18) would put the last write of the R3 section before most of the measurement, but file times change on copy and restore, so it is weak evidence and the report does not rely on it.

## 3. Which mark of the report belongs to which part of the plan

Section 5 of the report ("Marks on the analyses") uses three marks.

| Mark in the report | Where it comes from in the plan (lines of `analysis_plan.md`) |
|---|---|
| Fixed before the as-is measurement | R2 section 0, populations P0 and P1 (43 to 48); section 1, records (50 to 60); section 2, shapes and thresholds (62 to 74); section 3, variants t and w, the set D, loss, the blocking loss of the as-is stage, the loadability procedure, quantiles of loss(t) by shape with the shares at 1%, 5% and 20%, and the contrasts R_WIDE against R_ID and T_COLL against T_KEY (76 to 87); section 4, checkers L1 and L2 with the 5% threshold (89 to 94). |
| In the plan for the second measurement, committed after part of that measurement had run | R3 S1, relocation of values and loss for a location (103 to 111); S2, checker L3 and its two truths (113 to 122); S3, the comparison with the second engine (124 to 126); S4, the false-positive comparison (128 to 132). |
| Post hoc | Not in the plan: the list of main shapes and therefore the "only" sets (the plan asks for "that shape only", line 87, without a list), loss_949 by shape with its 50% line, the contrasts of R_TAG_WIDE and ENGINE against R_ID, the split of the claim by the two shapes, and the other analyses marked post hoc in the text. |

Further correspondences:

- Stage R1 (lines 1 to 38) is the collection and the removal steps of Section 3 of the report and Appendix A. The report places no mark on them.
- P1 is defined in the plan at line 46 and labelled there as a change made after the R1 check (line 47); Section 3 of the report says the same.
- The plan's name for the blocking loss (`loss_block`, lines 82 and 109) covers two quantities that the report names apart: the anomaly-rule loss of the as-is stage (rule 949110 firing, line 82) and the interruption loss of the relocation stage (lines 109 and 115).
- Retries: the plan says at most 30 attempts in R2 (line 85) and 60 in R3 (line 108); the report (Section 5) states that the as-is code allowed 60, a deviation from the first.
- Items of the second plan that the report leaves out (Section 5): the checker figures with Coraza as truth (S3, line 125), and the false-positive reduction by type, by location and per point of loss (S4, line 131); relocation losses by rule family (S1, line 110) are also left out.
