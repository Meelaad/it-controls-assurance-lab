# it-controls-assurance-lab

I built this to practise how a second line IT risk team tests controls from start to finish. Using a simulated company (Northwind) and my other lab projects, I picked 10 information risk controls (12 after the December follow-up), mapped them to NIST CSF 2.0, ISO 27001:2022 and OSFI B-13, and ran each one through a walkthrough, a test of design and a test of operating effectiveness on real evidence. Failed controls became findings with a root cause, owner and due date.

The testing is in [reports/workpaper.xlsx](reports/workpaper.xlsx) and the write up is [reports/findings-report.pdf](reports/findings-report.pdf). I also loaded the engagement (ENG0020002), the control tests and the issues into a ServiceNow developer instance using Policy and Compliance Management and Audit Management.

## Scope and evidence
The evidence comes from systems I actually run:
- Northwind's Entra ID tenant. setup_tenant.py creates the staff, department groups and directory roles, seeded with common control gaps: a leaver who is still enabled, an IT support analyst who kept User Administrator after a migration, and a global admin set up "for later" that never registered MFA.
- My other repos (cve-triage, access-governance-lab, splunk-detections, traffic-analysis) for change review, secret scanning and CI security checks.
- The VULN project in Jira from cve-triage for the P1 remediation SLA. [cve-triage](https://github.com/Meelaad/cve-triage) now also has the operating side of C-05 and C-06: a Greenbone lab, a check of the inventory against nmap sweeps and scan reports, and weekly SLA metrics.
- The Salesforce SoD lab from access-governance-lab.

control_matrix.csv has the 12 controls with the risk, owner, frequency, evidence and framework mapping. test_results.csv has the walkthrough, design test and operating test for each control, findings.csv has the 9 findings and retest.csv tracks the fixes.

## Running it
The Entra scripts call Microsoft Graph through `az rest`, using the `az login` session, so there's no client secret anywhere.

```
az login --tenant <your tenant>.onmicrosoft.com --allow-no-subscriptions
export LAB_DOMAIN=<your tenant>.onmicrosoft.com
python setup_tenant.py
python entra_evidence.py
python collect_evidence.py
python build_workpaper.py
```

collect_evidence.py needs the gh CLI logged in. Don't run setup_tenant.py again after the fixes, it puts the seeded roles back.

The fixes and the retest:

```
python remediate_tenant.py
python remediate_tenant.py --apply
python conditional_access.py --apply
python entra_evidence.py --out evidence/retest
python collect_evidence.py --out evidence/retest --settings-only
python build_workpaper.py
```

The December follow-up:

```
python entra_evidence.py --out evidence/followup-2026-12
python collect_evidence.py --out evidence/followup-2026-12 --settings-only
python build_workpaper.py
```

Both scripts are dry runs until you pass --apply, and they check what's already in place before making a change. With BREAK_GLASS_UPN set (or --break-glass), remediate_tenant.py creates that account with Global Administrator and conditional_access.py leaves it out of CA01 and CA02. The first password is random and isn't printed, so set the real one and a FIDO2 key in the portal right after.

collect_evidence.py takes --since and --until (YYYY-MM-DD) to keep the commit sample inside the audit period.

Tests (no tenant needed):

```
pip install -r requirements.txt
python -m unittest test_graph
```

## Sample run
```
$ python collect_evidence.py
cve-triage: 102 commits on the default branch, sampled 10
access-governance-lab: 25 commits on the default branch, sampled 10
splunk-detections: 11 commits on the default branch, sampled 10
traffic-analysis: 10 commits on the default branch, sampled 10
wrote evidence

$ python remediate_tenant.py
disable rpatel (left 2026-09-30, HR-1057)
disable tempadmin
remove Global Administrator from tempadmin
remove standing User Administrator from jwalsh

$ python entra_evidence.py --out evidence/retest
8 users, 1 role assignments
```

## Results
3 of the 10 controls operated effectively: the SoD check (C-02), the asset inventory (C-06) and secret scanning (C-08). The other 7 have findings:
- F-01 High: rpatel could still sign in 48 days after their last day.
- F-02 High: tempadmin held standing Global Administrator with no owner and no MFA, and jwalsh kept User Administrator after a migration.
- F-03 Medium: the Q3 access review was signed off late, two people approved their own access and rpatel was approved after leaving.
- F-04 High: two P1 tickets went past the 7 day SLA and three had no due date.
- F-05 Medium: 0 of 40 sampled commits went through a reviewed pull request and no repo has branch protection.
- F-06 Low: only cve-triage runs CI security checks and Dependabot security updates were off on all four repos.
- F-07 Low: there's no record that the Splunk alerts are reviewed.

What was fixed is in retest.csv. For F-01 and F-02, rpatel and tempadmin are disabled, jwalsh has no standing role and gets Helpdesk Administrator as an eligible role in PIM (4 hours max, MFA, a reason and a ticket to activate), and three Conditional Access policies require MFA and block legacy sign-in. F-03 got a quarterly Entra access review where the reviewer is the Access Governance Lead, not the person's own manager. Its first run denied both leavers, and their group memberships came off when it closed on Nov 20. F-04 and F-06 are partly fixed. Turning on Dependabot also added GitHub's Dependency Graph workflow to cve-triage, the only repo with a requirements.txt, which is why its workflow count went from 1 to 2.

tempadmin before the fix, a Global Administrator with no MFA method:

![tempadmin with no authentication methods](screenshots/tempadmin-no-mfa.jpg)

The Conditional Access policies after the fix, and the first access review on AP-Clerks:

![conditional access policies](screenshots/conditional-access.jpg)
![access review decisions](screenshots/access-review.png)

The control tests and issues in ServiceNow:

![control tests in servicenow](screenshots/servicenow-control-tests.jpg)
![issues in servicenow](screenshots/servicenow-issues.jpg)

C-05 as a swimlane in Visio ([diagrams/c05-remediation.vsdx](diagrams/c05-remediation.vsdx)). This is how the control is meant to run. The Q4 test only pulled the 11 P1 tickets and compared their created, due and resolved dates, which is where F-04 came from: two were past the 7 day SLA, three had no due date, and nothing reported overdue tickets. The rescan, the weekly report and the exception path are the parts cve-triage does. A rejected exception goes back to the fix, and an approved one keeps the ticket open with an exception label and out of the SLA numbers until it expires.

![C-05 remediation swimlane](diagrams/c05-remediation.png)

## December follow-up
I went back in December with two new controls and a second look at the first round.

- C-11 (restricted data in exports) and C-12 (third-party app consent and AI features) both failed design and operating testing. F-08 High: srivera in the Salesforce lab can read vendor bank accounts, classified Restricted, and export them, because Export Reports comes from a standard profile. F-09 Medium: any Entra user can register apps and consent to apps themselves, and two Salesforce admin accounts had AI permission sets nobody approved. The AI sets are gone. On Dec 27 I turned off user consent and app registration and set up the admin consent workflow, so F-09 is remediated, pending sustainability.
- F-01 and F-02 are partially remediated instead of closed. The accounts are fixed, but parts of the root cause aren't (the leaver ticket SLA, the weekly HR check, the monthly role review), and they're past the Nov 24 due date, like F-04. F-02 got its break-glass account on Dec 27 (emergency01, left out of CA01 and CA02). It still needs a FIDO2 key, because Microsoft enforces MFA on the admin portals no matter what the CA policies exclude. F-07 is remediated, pending sustainability: splunk-detections has a review log now, but only as a backtest of October 22, so the daily review still has to run for a while before it counts.
- F-03 is reopened. The Q4 review fixed the timing and the leavers, but the Access Governance Lead reviewed every group without knowing what the Finance staff actually do, and Global Administrator wasn't in it. The Q1 review will have managers review their own staff, someone above them review the managers, and a separate review for admin roles.
- I re-rated C-03 and C-04 ineffective on design. In November I passed their design and only failed them on operation, but a leaver process with no ticket SLA or HR check, and an admin MFA rule that nothing enforced, are design gaps.
- F-04: VULN-1 and VULN-2 have no host either. They were fixed in time so the result doesn't change, but a ticket without a host can't be traced to a scan, so the host field is now part of the fix. I didn't re-pull Jira for the follow-up. F-04 is partially remediated too, the overdue report still doesn't exist.
- access-governance-lab now has SOD-07 for admins who can bypass the payment approval. It flags both Salesforce admins as High, and that risk is accepted until Mar 31, 2027.
- Branch protection (F-05) is still off and went past its Dec 15 due date. CI on the other three repos (F-06) is still missing.

The evidence is in evidence/followup-2026-12, the Dec 27 retest of F-02 and F-09 is in evidence/retest-2026-12, and the Salesforce side of C-11 and C-12 is in access-governance-lab's reports/second-run, with the after-fix run next to it.

## Executive readout
[reports/northwind-executive-readout.pdf](reports/northwind-executive-readout.pdf) is a 6-slide PowerPoint deck for leadership: the key messages, a risk indicator scorecard across all five of my labs, the three business exposures in plain language, a licensing business case and a 2027 roadmap. [reports/roadmap_cost_model.xlsx](reports/roadmap_cost_model.xlsx) has the numbers behind it. The business case compares three ways to close the identity and data gaps for a 50-person Northwind, using Microsoft Canada's list prices for Entra ID P1 and P2, and the roadmap is a work breakdown with first and second line owners, dependencies, effort and a Gantt chart. The headcount and the hours are my assumptions, and they're the yellow input cells in the workbook. The findings report and the readout are as of Dec 24. The Dec 27 retest of F-02 and F-09 is only in retest.csv and the work paper.

![business case slide](screenshots/readout-business-case.png)
![2027 roadmap slide](screenshots/readout-roadmap.png)

## Design notes
Because this is a solo lab, I did both sides: I built the fixes as the first line and retested them as the second line. Only hr_leavers.csv and evidence/access_review_q3.csv are made up. The rest comes from the lab tenant, the Salesforce org, Jira, GitHub and Splunk.

The tenant started on Entra ID Free, which is what the testing ran on. PIM, Conditional Access and Access Reviews need P1/P2, so I turned on the Entra ID P2 trial for the fixes. That's why the before evidence has no MFA or sign-in columns and the retest evidence does.

I used the az CLI instead of an app registration with a client secret. There's no secret to store, and the evidence is pulled as whoever is doing the testing. The downside is the CLI's token can't write PIM or access reviews, so those were set up in the portal. It also lacks RoleEligibilitySchedule.Read.Directory, so entra_evidence.py can't read PIM eligible assignments and prints a warning instead.

Small populations were tested in full (2 leavers, 3 role holders, 11 P1 tickets). Only the commit history was big enough to sample, so collect_evidence.py picks 10 commits per repo with a fixed seed, and rerunning it with --until 2026-11-17 gets the same 40.

My repos have one maintainer, so C-07 was always going to fail. I recorded what's actually there.

The work paper is built from the CSVs so the spreadsheet can't drift from the evidence.

## Rough edges
- The MFA registration report (userRegistrationDetails) was still empty three days into the P2 trial, so mfa_registered is n/a in the retest. By December it had data: labadmin has MFA and the four enabled staff accounts don't, because they've never signed in. CA02 would make them register on their first sign-in.
- The staff accounts have never signed in, so last_sign_in is "never" for all of them and an inactivity check would flag everyone. It only becomes useful in a tenant with real sign-ins.
- The ServiceNow developer instance was reclaimed for inactivity after the November run, so ENG0020002 only has the first 10 controls and 7 findings. The December changes are only in the CSVs, the work paper and the report.
- graph.py calls the CLI's bundled python on Windows because az.cmd breaks URLs with & in them. A change to how the CLI is installed would break this.
- Access review decisions only apply when the review closes, so rpatel and eclarke stayed in their groups for three days after they were denied. remediate_tenant.py now also removes the leaver's groups and revokes their sessions when it disables the account.
- Nothing checks the ServiceNow records against the CSVs, so an edit to findings.csv has to be copied to ServiceNow by hand.
