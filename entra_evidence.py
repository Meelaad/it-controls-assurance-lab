import argparse
import csv
import os

import graph

# signInActivity and the MFA registration report need P1/P2, otherwise those columns are n/a


def write_csv(path, rows, fields):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def alias(user):
    return user["userPrincipalName"].split("@")[0]


def ca_row(policy, names):
    users = policy["conditions"].get("users") or {}

    def named(*keys):
        return "|".join(names.get(i, i) for k in keys for i in users.get(k) or [])

    return {
        "policy": policy["displayName"],
        "state": policy["state"],
        "include": named("includeUsers", "includeRoles", "includeGroups"),
        "exclude": named("excludeUsers", "excludeRoles", "excludeGroups"),
        "client_apps": "|".join(policy["conditions"].get("clientAppTypes") or []),
        "grant": "|".join((policy.get("grantControls") or {}).get("builtInControls") or []),
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="evidence")
    args = p.parse_args()
    os.makedirs(args.out, exist_ok=True)

    users = graph.get_all("/users?$select=id,userPrincipalName,displayName,department,jobTitle,accountEnabled")
    by_id = {u["id"]: u for u in users}

    last_sign_in = {}
    if graph.get("/users?$select=id,signInActivity&$top=1") is not None:
        for u in graph.get_all("/users?$select=id,signInActivity"):
            last_sign_in[u["id"]] = ((u.get("signInActivity") or {}).get("lastSignInDateTime") or "never")[:10]
    mfa = {}
    if graph.get("/reports/authenticationMethods/userRegistrationDetails?$top=1", optional=True) is not None:
        for r in graph.get_all("/reports/authenticationMethods/userRegistrationDetails"):
            mfa[r["id"]] = "yes" if r["isMfaRegistered"] else "no"

    groups_of = {u["id"]: [] for u in users}
    group_names = {}
    for g in graph.get_all("/groups?$select=id,displayName"):
        group_names[g["id"]] = g["displayName"]
        for m in graph.get_all(f"/groups/{g['id']}/members?$select=id"):
            if m["id"] in groups_of:
                groups_of[m["id"]].append(g["displayName"])

    role_names = {r["id"]: r["displayName"] for r in graph.get_all("/roleManagement/directory/roleDefinitions?$select=id,displayName")}
    roles_of = {u["id"]: [] for u in users}
    eligible_of = {u["id"]: [] for u in users}
    role_rows = []
    sources = [("active", "/roleManagement/directory/roleAssignments?$expand=principal")]
    pim_ok = graph.get("/roleManagement/directory/roleEligibilitySchedules?$top=1", optional=True) is not None
    if not pim_ok:
        print("skipping PIM eligible roles, the az token has no RoleEligibilitySchedule.Read.Directory scope")
    else:
        sources.append(("eligible", "/roleManagement/directory/roleEligibilitySchedules?$expand=principal"))
    for kind, path in sources:
        for a in graph.get_all(path):
            name = role_names.get(a["roleDefinitionId"], a["roleDefinitionId"])
            principal = a.get("principal") or {}
            user = by_id.get(a["principalId"])
            if user:
                (roles_of if kind == "active" else eligible_of)[user["id"]].append(name)
            role_rows.append({
                "principal": alias(user) if user else principal.get("displayName", a["principalId"]),
                "type": principal.get("@odata.type", "").split(".")[-1],
                "role": name,
                "assignment": kind,
                "scope": a["directoryScopeId"],
            })

    user_rows = []
    for u in sorted(users, key=lambda u: u["userPrincipalName"]):
        user_rows.append({
            "user": u["userPrincipalName"].split("@")[0],
            "name": u["displayName"],
            "department": u.get("department") or "",
            "job_title": u.get("jobTitle") or "",
            "enabled": "yes" if u["accountEnabled"] else "no",
            "mfa_registered": mfa.get(u["id"], "n/a"),
            "last_sign_in": last_sign_in.get(u["id"], "n/a"),
            "groups": "|".join(sorted(groups_of[u["id"]])),
            "roles": "|".join(sorted(roles_of[u["id"]])),
            "eligible_roles": "|".join(sorted(eligible_of[u["id"]])) if pim_ok else "n/a",
        })

    names = {u["id"]: alias(u) for u in users} | role_names | group_names
    ca = [ca_row(p, names) for p in graph.get_all("/identity/conditionalAccess/policies")]

    # delegated grants only, application permissions are appRoleAssignments
    apps, consents = {}, []

    def sp_of(sp_id):
        if sp_id not in apps:
            apps[sp_id] = graph.get(f"/servicePrincipals/{sp_id}?$select=displayName,publisherName") or {"displayName": sp_id}
        return apps[sp_id]

    for g in graph.get_all("/oauth2PermissionGrants"):
        app = sp_of(g["clientId"])
        user = by_id.get(g.get("principalId") or "")
        consents.append({
            "app": app["displayName"],
            "publisher": app.get("publisherName") or "",
            "resource": sp_of(g["resourceId"])["displayName"],
            "consent": "admin, all users" if g["consentType"] == "AllPrincipals" else "user",
            "user": alias(user) if user else "",
            "scopes": " ".join(sorted((g.get("scope") or "").split())),
        })
    policy = graph.get("/policies/authorizationPolicy") or {}
    defaults = policy.get("defaultUserRolePermissions") or {}
    consent_settings = [
        {"setting": "user consent policies", "value": "|".join(defaults.get("permissionGrantPoliciesAssigned") or []) or "none"},
        {"setting": "users can register apps", "value": "yes" if defaults.get("allowedToCreateApps") else "no"},
    ]

    write_csv(os.path.join(args.out, "entra_users.csv"), user_rows, list(user_rows[0]))
    write_csv(os.path.join(args.out, "entra_roles.csv"),
              sorted(role_rows, key=lambda r: (r["role"], r["assignment"], r["principal"])),
              ["principal", "type", "role", "assignment", "scope"])
    write_csv(os.path.join(args.out, "conditional_access.csv"), ca,
              ["policy", "state", "include", "exclude", "client_apps", "grant"])
    write_csv(os.path.join(args.out, "oauth_consents.csv"), sorted(consents, key=lambda c: (c["app"], c["resource"], c["user"])),
              ["app", "publisher", "resource", "consent", "user", "scopes"])
    write_csv(os.path.join(args.out, "consent_settings.csv"), consent_settings, ["setting", "value"])
    print(f"{len(user_rows)} users, {len(role_rows)} role assignments, {len(ca)} CA policies, {len(consents)} app consents")


if __name__ == "__main__":
    main()
