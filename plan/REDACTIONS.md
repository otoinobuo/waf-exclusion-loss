# Redactions in analysis_plan.md

`analysis_plan.md` is a copy of the analysis plan (`docs/plan.md`, stages R1 to R6, commit 6d80e53, unchanged since) with only the replacements below. Each replacement is written `[redacted: reason]` in the text, so line numbers are the same in the copy and in the original. The redacted words themselves are not repeated here. Nothing else was changed.

| Line | Kind | Count | Reason |
|---|---|---|---|
| 1 | task ID | 1 | Identifier of the author's internal task tracker. |
| 41 | task ID | 1 | Identifier of the author's internal task tracker. |
| 77 | related study name | 1 | Name of a related study of the author; the report does not name related studies. |
| 100 | task ID | 1 | Identifier of the author's internal task tracker. |
| 101 | internal status label | 1 | Status word of the internal task tracker. |
| 126 | related study name | 1 | Name of a related study of the author; the report does not name related studies. |
| 129 | related study name and number | 1 | Name and number of a related study (as above). |
| 129 | class name in unpublished related work | 1 | Name of a class in the code of the author's unpublished related work (Section 9 of the report says the false-positive model comes from separate unpublished work). |
| 130 | related study number | 2 | Number of a related study in the author's internal numbering. |
| 132 | related study number | 1 | Number of a related study in the author's internal numbering. |
| 135 | internal status label | 1 | Status word of the internal task tracker. |
| 138 | task ID | 1 | Identifier of the author's internal task tracker. |
| 139 | internal decision record reference | 1 | Reference to the author's internal decision record. |
| 145 | internal decision record reference | 1 | Reference to the author's internal decision record. |
| 146 | internal decision record reference | 1 | Reference to the author's internal decision record. |
| 178 | internal decision record reference | 1 | Reference to the author's internal decision record. |
| 192 | internal decision record reference | 1 | Reference to the author's internal decision record. |
| 202 | machine description | 1 | Hardware or operating-system description that identifies a machine of the author. |
| 202 | internal rule reference | 1 | Reference to an internal rule of the author's working notes. |
| 202 | personal or business term | 1 | Name of software installed on a machine of the author, with an internal note. |
| 202 | machine name | 7 | Name of a machine of the author. |
| 203 | absolute path | 1 | Path in the home directory of a machine of the author. |
| 203 | related study script | 1 | File name of a script of a related study. |
| 203 | related study name | 1 | Name of a related study of the author; the report does not name related studies. |
| 203 | machine name | 2 | Name of a machine of the author. |
| 204 | machine name | 1 | Name of a machine of the author. |
| 205 | related study script | 1 | File name of a script of a related study. |
| 205 | related study name | 1 | Name of a related study of the author; the report does not name related studies. |
| 205 | machine name | 1 | Name of a machine of the author. |
| 205 | internal role | 1 | Name of a role in the author's internal workflow. |
| 209 | machine name | 3 | Name of a machine of the author. |
| 209 | internal role | 1 | Name of a role in the author's internal workflow. |
| 211 | other jobs on the host | 1 | Names and resource figures of other jobs of the author running on the same machine. |
| 211 | machine name | 2 | Name of a machine of the author. |
| 212 | machine description | 1 | Hardware or operating-system description that identifies a machine of the author. |
| 212 | machine name | 3 | Name of a machine of the author. |
| 212 | internal note file | 1 | Name of an internal state-note file. |
| 213 | run tag | 1 | Run tag of the author's internal job runner; it carries a task number. |
| 213 | related study tag | 1 | Run tag used in a related study. |
| 213 | related study name | 1 | Name of a related study of the author; the report does not name related studies. |
| 213 | machine name | 1 | Name of a machine of the author. |
| 213 | internal role | 1 | Name of a role in the author's internal workflow. |
| 214 | absolute path | 1 | Path in the home directory of a machine of the author. |
| 214 | machine name | 7 | Name of a machine of the author. |
| 216 | internal decision record reference | 1 | Reference to the author's internal decision record. |

Totals: 64 replacements on 26 lines (machine name 27, internal decision record reference 6, related study name 5, task ID 4, related study number 3, internal role 3, internal status label 2, machine description 2, absolute path 2, related study script 2, related study name and number 1, class name in unpublished related work 1, internal rule reference 1, personal or business term 1, other jobs on the host 1, internal note file 1, run tag 1, related study tag 1).

Notes:

1. Lines 8 to 11 list the search strings of the collection; a leak scan reports them as a configuration quotation (a directive name followed by a space). They are the same query strings as Table A1 of the report and are left as written.
2. Stage R1 section 3 names the official projects whose files were removed (the CRS, ModSecurity and Coraza organisations); these are the same names as in the report and are left.
3. The plan names scripts and result files of the stages (`scripts/`, `results/`) that are not all part of this release.
4. Stage R6 section 8 (environment and procedure) is the part with most redactions; its statements about the build, the order of the stages and the stop rules are otherwise unchanged.
