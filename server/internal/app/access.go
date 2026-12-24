package app

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5"
	"net/http"
	"slices"
	"strings"
)

// Legacy expansion runs once, never when evaluating a newly delegated scope.
var permissionSplits = map[string][]string{
	"devices.manage":    {"devices.enroll", "devices.approve", "devices.revoke", "devices.delete", "devices.assign_group", "groups.manage"},
	"devices.read":      {"groups.read"},
	"members.read":      {"roles.read"},
	"members.manage":    {"members.invite", "members.remove", "members.assign_role", "members.update_language"},
	"events.read":       {"conversations.read", "cartography.read", "exports.create", "filters.share", "dlp.decisions.read", "history.query"},
	"policy.manage":     {"policy.read", "dlp.read", "dlp.manage", "dlp.publish", "governance.read", "governance.manage", "history.query"},
	"settings.manage":   {"privacy.read", "privacy.manage", "retention.read", "retention.manage"},
	"directory.manage":  {"ldap.manage", "sso.manage"},
	"installers.manage": {"installers.download", "deployment_keys.read", "deployment_keys.rotate", "deployment_keys.revoke"},
	"reports.aggregate": {"reports.export"},
	"identity.erase":    {"identity.rotate"},
	"audit.read":        {"history.query"},
	"discovery.read":    {"history.query"},
}
var retiredPermissions = []string{"devices.manage", "members.manage", "directory.manage", "installers.manage"}

func expandedPermissions(old []string, personal bool) []string {
	out := []string{}
	for _, p := range old {
		if !slices.Contains(retiredPermissions, p) {
			out = append(out, p)
		}
		out = append(out, permissionSplits[p]...)
	}
	if personal {
		out = append(out, "apikeys.create")
	}
	slices.Sort(out)
	return slices.Compact(out)
}
func keyUsable(p string) bool {
	switch p {
	case "roles.manage", "content.purge", "identity.reveal", "identity.erase", "identity.rotate", "devices.delete", "privacy.manage", "apikeys.create", "apikeys.revoke", "apikeys.audit", "reports.export", "history.query":
		return false
	}
	return slices.Contains(permissionCatalog, p)
}

var accessTemplates = map[string][]string{
	"analyst":    {"events.read", "conversations.read", "cartography.read", "devices.read", "discovery.read", "dlp.decisions.read", "history.query"},
	"dlp":        {"dlp.read", "dlp.manage", "dlp.publish", "dlp.decisions.read", "devices.read", "groups.read"},
	"dpo":        {"privacy.read", "privacy.manage", "retention.read", "retention.manage", "audit.read", "reports.aggregate", "identity.reveal", "events.read", "conversations.read"},
	"auditor":    {"audit.read", "reports.aggregate", "roles.read", "history.query"},
	"technician": {"devices.read", "devices.enroll", "devices.approve", "devices.revoke", "devices.assign_group", "groups.read", "groups.manage"},
	"governance": {"devices.read", "discovery.read", "governance.read", "governance.manage", "ai.governance.approve"},
	"deployment": {"installers.download", "deployment_keys.read"},
	"management": {"overview.read", "reports.aggregate", "reports.export"},
}
var accessNeeds = map[string][]string{
	"installers.download": {"deployment_keys.read"}, "deployment_keys.rotate": {"deployment_keys.read"}, "deployment_keys.revoke": {"deployment_keys.read"},
	"apikeys.revoke": {"apikeys.audit"}, "privacy.manage": {"privacy.read"}, "retention.manage": {"retention.read"}, "dlp.manage": {"dlp.read"}, "dlp.publish": {"dlp.read"},
	"governance.manage": {"governance.read"}, "ai.governance.approve": {"devices.read", "discovery.read"},
	"members.assign_role": {"members.read", "roles.read"}, "members.invite": {"members.read", "roles.read"}, "members.remove": {"members.read"},
	"devices.assign_group": {"devices.read", "groups.read"}, "groups.manage": {"groups.read"}, "reports.export": {"reports.aggregate"},
	"exports.create": {"events.read"}, "filters.share": {"events.read"}, "policy.manage": {"policy.read"},
}

func accessCatalog() []map[string]any {
	rows := []map[string]any{}
	for _, p := range permissionCatalog {
		mfa := slices.Contains([]string{"roles.manage", "privacy.manage", "identity.reveal", "identity.erase", "identity.rotate", "content.purge", "apikeys.revoke", "ai.governance.approve", "ldap.manage", "sso.manage", "governance.manage"}, p)
		rows = append(rows, map[string]any{"id": p, "category": strings.SplitN(p, ".", 2)[0], "delegable": p != permRolesManage, "api_key": keyUsable(p), "requires": accessNeeds[p], "fresh_mfa": mfa})
	}
	return rows
}
func (a *App) registerAccess() {
	a.sessionOnly("GET /api/reports/export", "reports.export", a.exportReports)
	a.sessionOnly("GET /api/permissions/catalog", "", func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		reply(w, 200, accessCatalog())
		return nil
	})
	a.sessionOnly("GET /api/roles/templates", permRolesManage, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		reply(w, 200, accessTemplates)
		return nil
	})
	a.sessionOnly("GET /api/profile/permissions", "", a.effectiveRights)
	a.sessionOnly("GET /api/members/{id}/permissions", permMembersRead, a.effectiveRights)
	a.sessionOnly("GET /api/roles/{name}/impact", permRolesManage, a.roleMembers)
	a.sessionOnly("GET /api/organization/api-keys", "apikeys.audit", a.organizationKeys)
	a.sessionOnly("DELETE /api/organization/api-keys/{id}", "apikeys.revoke", a.revokeManagedKey)
}
func (a *App) effectiveRights(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	user := r.PathValue("id")
	if user == "" {
		user = s.UserID
	} else {
		if !uuidPattern.MatchString(user) || !hasPermission(s.Permissions, "roles.read") {
			return forbidden()
		}
		var exists bool
		if err := tx.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM memberships WHERE organization_id=$1 AND user_id=$2)", s.OrganizationID, user).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return forbidden()
		}
	}
	var source, role string
	var rights []string
	if err := tx.QueryRow(r.Context(), "SELECT source_org,role,permissions FROM effective_access($1,$2)", user, s.OrganizationID).Scan(&source, &role, &rights); err != nil {
		return forbidden()
	}
	if source != s.OrganizationID {
		rights = slices.DeleteFunc(rights, func(p string) bool { return p == "content.read" })
	}
	reply(w, 200, map[string]any{"role": role, "source": source, "inherited": source != s.OrganizationID, "permissions": rights, "aggregate_only": privacyFor(r).view.Config.AggregateOnly})
	return nil
}
func (a *App) organizationKeys(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	limit, offset, err := collectionPage(r)
	if err != nil {
		return err
	}
	return jsonQuery(w, r, tx, `SELECT jsonb_build_object('items',coalesce(jsonb_agg(t),'[]')) FROM (SELECT id,user_id,name,permissions,content_access,created_at,last_used_at,expires_at,revoked_at FROM api_keys ORDER BY created_at DESC,id LIMIT $1 OFFSET $2)t`, limit, offset)
}
func (a *App) revokeManagedKey(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		return bad("Invalid key identity.")
	}
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	ctx := r.Context()
	var rights []string
	if err := tx.QueryRow(ctx, `SELECT e.permissions FROM api_keys k CROSS JOIN LATERAL effective_access(k.user_id,k.organization_id) e WHERE k.id=$1 AND k.revoked_at IS NULL FOR UPDATE OF k`, id).Scan(&rights); err != nil || !s.mayGrant(rights) {
		return forbidden()
	}
	if _, err := tx.Exec(ctx, "UPDATE api_keys SET revoked_at=now() WHERE id=$1", id); err != nil {
		return err
	}
	if err := audit(ctx, tx, s.OrganizationID, s.UserID, "api_key.admin_revoke", id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	reply(w, 200, map[string]bool{"ok": true})
	return nil
}

func migrateAccess(ctx context.Context, tx pgx.Tx) error {
	var done bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=20261215)").Scan(&done); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, org := range ids {
		if _, err = tx.Exec(ctx, sqlSetOrganizationContext, org); err != nil {
			return err
		}
		for name, rights := range builtinRolePermissions {
			tag, e := tx.Exec(ctx, `INSERT INTO roles(organization_id,name,permissions,builtin) VALUES($1,$2,$3,true) ON CONFLICT(organization_id,name) DO UPDATE SET permissions=excluded.permissions WHERE roles.builtin AND roles.permissions IS DISTINCT FROM excluded.permissions`, org, name, rights)
			if e != nil {
				return e
			}
			if tag.RowsAffected() == 0 {
				var builtin bool
				if e = tx.QueryRow(ctx, "SELECT builtin FROM roles WHERE name=$1 AND organization_id=$2", name, org).Scan(&builtin); e != nil || !builtin {
					return fmt.Errorf("reserved role conflict: %s", name)
				}
			}
		}
		if !done {
			if _, err = tx.Exec(ctx, "UPDATE memberships SET role='viewer' WHERE organization_id=$1 AND role='analyst' AND NOT EXISTS(SELECT 1 FROM roles WHERE name='analyst' AND organization_id=$1)", org); err != nil {
				return err
			}
		}
		if done {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT name,permissions,false FROM roles WHERE NOT builtin AND organization_id=$1 UNION ALL SELECT id::text,permissions,true FROM api_keys WHERE organization_id=$1 AND revoked_at IS NULL AND expires_at>now()`, org)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[accessRecord])
		if err != nil {
			return err
		}
		for _, item := range items {
			rights, err := migratedRights(item)
			if err != nil {
				return fmt.Errorf("organization %s: %w", org, err)
			}
			if item.Key {
				if len(rights) == 0 {
					_, err = tx.Exec(ctx, "UPDATE api_keys SET revoked_at=coalesce(revoked_at,now()) WHERE id=$1", item.Name)
				} else {
					_, err = tx.Exec(ctx, "UPDATE api_keys SET permissions=$2 WHERE id=$1", item.Name, rights)
				}
			} else {
				_, err = tx.Exec(ctx, "UPDATE roles SET permissions=$2 WHERE name=$1 AND NOT builtin AND organization_id=$3", item.Name, rights, org)
			}
			if err != nil {
				return err
			}
		}
	}
	_, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id','',true); DELETE FROM schema_migrations WHERE version IN (2026110563,2026121501); INSERT INTO schema_migrations(version) VALUES(20261215) ON CONFLICT DO NOTHING`)
	return err
}

type accessRecord struct {
	Name   string
	Rights []string
	Key    bool
}

func availableKeyScopes() []string {
	return slices.DeleteFunc(slices.Clone(permissionCatalog), func(p string) bool { return !keyUsable(p) })
}

func accessComplete(rights []string) bool {
	for _, p := range rights {
		if !allHeld(rights, accessNeeds[p]) {
			return false
		}
	}
	return true
}

func migratedRights(item accessRecord) ([]string, error) {
	rights := expandedPermissions(item.Rights, !item.Key)
	if !validPermissions(rights) {
		return nil, fmt.Errorf("unknown legacy permission")
	}
	rights = slices.DeleteFunc(rights, func(p string) bool { return p == permRolesManage || item.Key && !keyUsable(p) })
	if item.Key && len(rights) > 64 {
		return nil, fmt.Errorf("key scope limit exceeded")
	}
	return rights, nil
}

func canReadDecisions(r *http.Request) bool {
	p := privacyFor(r)
	return p != nil && p.session != nil && hasPermission(p.session.Permissions, "dlp.decisions.read")
}
