import argparse
import csv
import json
import os
import random
import subprocess
import sys

OWNER = "Meelaad"
REPOS = ["cve-triage", "access-governance-lab", "splunk-detections", "traffic-analysis"]
SAMPLE_SIZE = 10
SEED = 2026


def gh(path):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if r.returncode != 0:
        if "HTTP 404" in r.stderr:
            return None
        sys.exit(f"gh api {path} failed: {r.stderr.strip()}")
    return json.loads(r.stdout)


def all_commits(repo, since=None, until=None):
    period = (f"&since={since}T00:00:00Z" if since else "") + (f"&until={until}T23:59:59Z" if until else "")
    out, page = [], 1
    while True:
        batch = gh(f"repos/{OWNER}/{repo}/commits?per_page=100&page={page}{period}")
        if not batch:
            return out
        out += batch
        page += 1


def repo_settings(repo):
    info = gh(f"repos/{OWNER}/{repo}")
    sec = info.get("security_and_analysis") or {}
    protection = gh(f"repos/{OWNER}/{repo}/branches/{info['default_branch']}/protection") or {}
    reviews = protection.get("required_pull_request_reviews") or {}
    workflows = gh(f"repos/{OWNER}/{repo}/actions/workflows")
    return {
        "repo": repo,
        "visibility": info["visibility"],
        "branch_protection": "yes" if protection else "no",
        "required_reviews": reviews.get("required_approving_review_count", 0),
        "secret_scanning": sec.get("secret_scanning", {}).get("status", "unknown"),
        "push_protection": sec.get("secret_scanning_push_protection", {}).get("status", "unknown"),
        "dependabot_updates": sec.get("dependabot_security_updates", {}).get("status", "unknown"),
        "workflows": workflows["total_count"],
    }


def change_sample(repo, since=None, until=None):
    commits = all_commits(repo, since, until)
    rng = random.Random(SEED)
    picked = rng.sample(commits, min(SAMPLE_SIZE, len(commits)))
    rows = []
    for c in picked:
        # GitHub links a commit to the PR it was merged from
        prs = gh(f"repos/{OWNER}/{repo}/commits/{c['sha']}/pulls") or []
        approved = 0
        for pr in prs:
            reviews = gh(f"repos/{OWNER}/{repo}/pulls/{pr['number']}/reviews") or []
            approved += sum(1 for rv in reviews if rv["state"] == "APPROVED")
        rows.append({
            "repo": repo,
            "sha": c["sha"][:7],
            "date": c["commit"]["author"]["date"][:10],
            "message": c["commit"]["message"].splitlines()[0],
            "via_pr": "yes" if prs else "no",
            "approvals": approved,
        })
    return len(commits), rows


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="evidence")
    p.add_argument("--settings-only", action="store_true", help="skip the commit sample, for the retest")
    p.add_argument("--since", help="first day of the audit period, YYYY-MM-DD")
    p.add_argument("--until", help="last day of the audit period, YYYY-MM-DD")
    args = p.parse_args()
    os.makedirs(args.out, exist_ok=True)

    settings, samples = [], []
    for repo in REPOS:
        settings.append(repo_settings(repo))
        if not args.settings_only:
            total, rows = change_sample(repo, args.since, args.until)
            samples += rows
            window = f" ({args.since or '..'} to {args.until or '..'})" if args.since or args.until else ""
            print(f"{repo}: {total} commits on the default branch{window}, sampled {len(rows)}")
    write_csv(os.path.join(args.out, "repo_settings.csv"), settings)
    if samples:
        write_csv(os.path.join(args.out, "change_samples.csv"), samples)
    print("wrote", args.out)
