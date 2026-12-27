import argparse
import os
import secrets

import graph

DOMAIN = os.environ.get("LAB_DOMAIN")
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
USER_ADMIN = "fe930be7-5e62-47db-91af-98c3a49a38b1"
HELPDESK_ADMIN = "729827e3-9c14-49f7-bb1b-9608f156bbb8"

# F-01, F-02 and F-09. F-03 is a process change, nothing to do in the tenant for it


def user(alias):
    u = graph.get(f"/users/{alias}@{DOMAIN}?$select=id,accountEnabled")
    if not u:
        raise SystemExit(f"{alias} not found")
    return u


def assignments(user_id, role_id):
    return graph.get_all(f"/roleManagement/directory/roleAssignments"
                         f"?$filter=principalId eq '{user_id}' and roleDefinitionId eq '{role_id}'")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--apply", action="store_true", help="make the changes, otherwise just print them")
    p.add_argument("--break-glass", default=os.environ.get("BREAK_GLASS_UPN"),
                   help="UPN of the emergency account, defaults to BREAK_GLASS_UPN")
    args = p.parse_args()
    if not DOMAIN:
        raise SystemExit("set LAB_DOMAIN to the tenant's onmicrosoft.com domain first")

    # F-01: leaver still enabled
    rpatel = user("rpatel")
    if rpatel["accountEnabled"]:
        print("disable rpatel (left 2026-09-30, HR-1057)")
        if args.apply:
            graph.patch(f"/users/{rpatel['id']}", {"accountEnabled": False})
    groups = graph.get_all(f"/users/{rpatel['id']}/memberOf/microsoft.graph.group?$select=id,displayName")
    for g in groups:
        print(f"remove rpatel from {g['displayName']}")
        if args.apply:
            graph.call("delete", f"/groups/{g['id']}/members/{rpatel['id']}/$ref")
    if rpatel["accountEnabled"] or groups:
        print("revoke rpatel's sign-in sessions")
        if args.apply:
            graph.post(f"/users/{rpatel['id']}/revokeSignInSessions", {})

    # F-02: disabled, not deleted, so the audit logs still resolve to it
    temp = user("tempadmin")
    if temp["accountEnabled"]:
        print("disable tempadmin")
        if args.apply:
            graph.patch(f"/users/{temp['id']}", {"accountEnabled": False})
    for a in assignments(temp["id"], GLOBAL_ADMIN):
        print("remove Global Administrator from tempadmin")
        if args.apply:
            graph.call("delete", f"/roleManagement/directory/roleAssignments/{a['id']}")

    # F-02: jwalsh gets Helpdesk Admin as eligible in PIM instead, so no standing roles.
    # PIM was set up in the portal, the CLI token can't write it
    jwalsh = user("jwalsh")
    for role, name in ((USER_ADMIN, "User Administrator"), (HELPDESK_ADMIN, "Helpdesk Administrator")):
        for a in assignments(jwalsh["id"], role):
            print(f"remove standing {name} from jwalsh")
            if args.apply:
                graph.call("delete", f"/roleManagement/directory/roleAssignments/{a['id']}")

    # F-02: the first password isn't printed, set the real one and a FIDO2 key in the portal
    if args.break_glass:
        bg = graph.get(f"/users/{args.break_glass}?$select=id")
        if not bg:
            print("create", args.break_glass)
            if args.apply:
                bg = graph.post("/users", {
                    "accountEnabled": True, "displayName": "Emergency Access",
                    "mailNickname": args.break_glass.split("@")[0], "userPrincipalName": args.break_glass,
                    "passwordProfile": {"password": secrets.token_urlsafe(32), "forceChangePasswordNextSignIn": False},
                    "passwordPolicies": "DisablePasswordExpiration",
                })
        if not bg or not assignments(bg["id"], GLOBAL_ADMIN):
            print("give", args.break_glass, "Global Administrator")
            if args.apply:
                graph.post("/roleManagement/directory/roleAssignments",
                           {"principalId": bg["id"], "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"})
    else:
        print("BREAK_GLASS_UPN not set, no break-glass account")

    # F-09: the admin consent workflow is set in the portal, the CLI token can't write it
    perms = graph.get("/policies/authorizationPolicy")["defaultUserRolePermissions"]
    grants = [g for g in perms["permissionGrantPoliciesAssigned"] if not g.startswith("ManagePermissionGrantsForSelf.")]
    if grants != perms["permissionGrantPoliciesAssigned"] or perms["allowedToCreateApps"]:
        print("turn off user consent and app registration")
        if args.apply:
            graph.patch("/policies/authorizationPolicy",
                        {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": grants,
                                                        "allowedToCreateApps": False}})


if __name__ == "__main__":
    main()
