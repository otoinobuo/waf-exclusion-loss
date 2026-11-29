# Redactions in analysis_plan.md

`analysis_plan.md` is a copy of the analysis plan (`docs/plan.md`, commit 9d9dedd, unchanged since) with only the replacements below. Each replacement is written `[redacted: reason]` in the text, so line numbers are the same in the copy and in the original. The redacted words themselves are not repeated here. Nothing else was changed: the plan has no machine names, absolute paths or personal or business words (checked with a leak scan).

| Line | Kind | Count | Reason |
|---|---|---|---|
| 1 | task ID | 1 | Identifier of the author's internal task tracker (stage R1). |
| 41 | task ID | 1 | Same, stage R2. |
| 77 | related study name | 1 | Name of a related study of the author; the report does not name related studies. |
| 100 | task ID | 1 | Same as line 1, stage R3. |
| 101 | internal status label | 1 | Status word of the internal task tracker. |
| 126 | related study name | 1 | As line 77. |
| 129 | related study name | 1 | As line 77. |
| 129 | related study number | 1 | Number of that study in the author's internal numbering. |
| 129 | class name in unpublished related work | 1 | Name of a class in the code of the author's unpublished related work (the report states in Section 9 that the false-positive model comes from separate unpublished work). |
| 130 | related study number | 2 | As above. |
| 132 | related study number | 1 | As above. |
| 135 | internal status label | 1 | As line 101. |

Totals: task ID 3, related study name 3, related study number 4, internal status label 2, class name in unpublished related work 1 (13 replacements on 10 lines).

Notes:

1. Lines 8 to 11 list the search strings of the collection; a leak scan reports them as a configuration quotation (a directive name followed by a space). They are the same query strings as Table A1 of the report and are left as written.
2. Stage R1 section 3 names the official projects whose files were removed (the CRS, ModSecurity and Coraza organisations); these are the same names as in the report and are left.
3. The plan names scripts and result files of the stages (`scripts/`, `results/`) that are not all part of this release.
