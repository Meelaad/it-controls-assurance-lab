import argparse
import os

import graph

# admin roles that always need MFA
ADMIN_ROLES = [
    "62e90394-69f5-4237-9190-012177145e10",  # global administrator
    "e8611ab8-c189-46e8-94e1-60213ab1f814",  # privileged role administrator
    "194ae4cb-b126-40b2-bd5b-6091b380977d",  # security administrator
    "fe930be7-5e62-47db-91af-98c3a49a38b1",  # user administrator
    "729827e3-9c14-49f7-bb1b-9608f156bbb8",  # helpdesk administrator
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",  # conditional access administrator
    "c4e39bd9-1100-46d3-8c65-fb160da0071f",  # authentication administrator
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",  # application administrator
]

# Replaces security defaults (they have to be off before CA policies can be turned on).
POLICIES = [
    {
        "displayName": "CA01 Require MFA for admin roles",
        "conditions": {"users": {"includeRoles": ADMIN_ROLES},
                       "applications": {"includeApplications": ["All"]},
                       "clientAppTypes": ["all"]},
        "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
    },
    {
        "displayName": "CA02 Require MFA for all users",
        "conditions": {"users": {"includeUsers": ["All"]},
                       "applications": {"includeApplications": ["All"]},
                       "clientAppTypes": ["all"]},
        "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
    },
    {
        # legacy protocols can't do MFA
        "displayName": "CA03 Block legacy authentication",
        "conditions": {"users": {"includeUsers": ["All"]},
                       "applications": {"includeApplications": ["All"]},
                       "clientAppTypes": ["exchangeActiveSync", "other"]},
        "grantControls": {"operator": "OR", "builtInControls": ["block"]},
    },
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--apply", action="store_true", help="create the policies, otherwise just print them")
    p.add_argument("--break-glass", default=os.environ.get("BREAK_GLASS_UPN"),
                   help="UPN to leave out of the MFA policies, defaults to BREAK_GLASS_UPN")
    args = p.parse_args()

    exclude = []
    if args.break_glass:
        account = graph.get(f"/users/{args.break_glass}?$select=id")
        if not account:
            raise SystemExit(f"break-glass account {args.break_glass} not found")
        exclude = [account["id"]]
    else:
        print("no break-glass account given, nothing is excluded from the MFA policies")

    existing = {x["displayName"]: x for x in graph.get_all("/identity/conditionalAccess/policies")}
    for policy in POLICIES:
        mfa = "mfa" in policy["grantControls"]["builtInControls"]
        if policy["displayName"] not in existing:
            if mfa and exclude:
                policy["conditions"]["users"]["excludeUsers"] = exclude
            print("create", policy["displayName"])
            if args.apply:
                graph.post("/identity/conditionalAccess/policies", {**policy, "state": "enabled"})
            continue
        current = existing[policy["displayName"]]
        users = current["conditions"]["users"]
        missing = [i for i in exclude if mfa and i not in (users.get("excludeUsers") or [])]
        if not missing:
            print(policy["displayName"], "already in place")
            continue
        print(f"exclude the break-glass account from {policy['displayName']}")
        if args.apply:
            graph.patch(f"/identity/conditionalAccess/policies/{current['id']}",
                        {"conditions": {"users": {**users, "excludeUsers": (users.get("excludeUsers") or []) + missing}}})


if __name__ == "__main__":
    main()
