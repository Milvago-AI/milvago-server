package app

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Permission keys, declared once. A route registration, the catalog and an
// authorization check used to repeat the same literal, so a typo in one of them
// could open or close a route without anything failing to build.
//
// The tests keep the literals on purpose: they pin the wire values these
// constants must keep, which a test written against the constant could not do.
const (
	permOverviewRead        = "overview.read"
	permEventsRead          = "events.read"
	permDevicesRead         = "devices.read"
	permDevicesManage       = "devices.manage"
	permMembersRead         = "members.read"
	permMembersManage       = "members.manage"
	permRolesManage         = "roles.manage"
	permSettingsManage      = "settings.manage"
	permPolicyManage        = "policy.manage"
	permInstallersManage    = "installers.manage"
	permContentRead         = "content.read"
	permContentPurge        = "content.purge"
	permAuditRead           = "audit.read"
	permOrganizationsManage = "organizations.manage"
	permDirectoryManage     = "directory.manage"
	permReportsAggregate    = "reports.aggregate"
	permIdentityReveal      = "identity.reveal"
	permIdentityErase       = "identity.erase"
	permObservabilityManage = "observability.manage"
)

// permissionCatalog is the full set of permission keys. Custom roles may hold
// any subset; built-in roles use the fixed sets below.
var permissionCatalog = expandedPermissions(append([]string{
	permOverviewRead, permEventsRead, permDevicesRead, permDevicesManage,
	permMembersRead, permMembersManage, permRolesManage, permSettingsManage,
	permPolicyManage, permInstallersManage, permContentRead, permContentPurge, permAuditRead,
	permOrganizationsManage, permDirectoryManage, permReportsAggregate, permIdentityReveal, permIdentityErase,
	permDiscoveryRead, permDiscoveryManage, permDiscoveryCatalogManage, permDiscoveryRun, permAIGovernanceApprove,
	"apikeys.audit", "apikeys.revoke"}, observabilityPermissions...), true)

// builtinRolePermissions defines the seeded, non-deletable roles.
// owner = everything; admin = everything except audit, roles, organizations, the
// directory, observability, and the destructive or identity-revealing keys
// (identity.reveal, identity.erase, content.purge); viewer = read-only.
//
// The migration and organization creation share this definition.
var builtinRolePermissions = map[string][]string{
	"owner": permissionCatalog,
	"admin": expandedPermissions([]string{
		permOverviewRead, permEventsRead, permDevicesRead, permDevicesManage,
		permMembersRead, permMembersManage, permSettingsManage, permPolicyManage,
		permInstallersManage, permContentRead, permReportsAggregate,
		permDiscoveryRead, permDiscoveryManage, permDiscoveryCatalogManage, permDiscoveryRun,
	}, true),
	"viewer":   expandedPermissions([]string{permOverviewRead, permEventsRead, permDevicesRead, permReportsAggregate, permDiscoveryRead}, true),
	"reporter": expandedPermissions([]string{permOverviewRead, permReportsAggregate}, true),
}

// seedBuiltinRoles inserts the built-in roles for a freshly created organization
// (the org context must already be set for RLS). Idempotent.
func seedBuiltinRoles(ctx context.Context, tx pgx.Tx, org string) error {
	_, e := tx.Exec(ctx,
		`INSERT INTO roles(organization_id,name,permissions,builtin) VALUES ($1,'owner',$2,true),($1,'admin',$3,true),($1,'viewer',$4,true),($1,'reporter',$5,true) ON CONFLICT (organization_id,name) DO NOTHING`,
		org, builtinRolePermissions["owner"], builtinRolePermissions["admin"], builtinRolePermissions["viewer"], builtinRolePermissions["reporter"])
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "INSERT INTO privacy_settings(organization_id) VALUES($1) ON CONFLICT DO NOTHING", org)
	return e
}

func validPermissions(perms []string) bool {
	return allHeld(permissionCatalog, perms)
}

// customRolePermissions is what a custom role may carry. Managing roles is
// reserved to the built-in owner role (the handlers check the role name), so a
// custom role holding roles.manage would only open a page whose actions refuse.
var customRolePermissions = func() []string {
	out := []string{}
	for _, p := range permissionCatalog {
		if p != permRolesManage {
			out = append(out, p)
		}
	}
	return out
}()

func validCustomRolePermissions(perms []string) bool {
	return allHeld(customRolePermissions, perms)
}

func (a *App) roles(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	rows, e := tx.Query(r.Context(), `SELECT name,permissions,builtin,revision,(SELECT count(*) FROM memberships m WHERE m.role=roles.name) FROM roles ORDER BY builtin DESC,name`)
	if e != nil {
		return e
	}
	defer rows.Close()
	type role struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
		Revision    int64    `json:"revision"`
		Count       int      `json:"count"`
		Builtin     bool     `json:"builtin"`
	}
	items := []role{}
	for rows.Next() {
		var it role
		if e := rows.Scan(&it.Name, &it.Permissions, &it.Builtin, &it.Revision, &it.Count); e != nil {
			return e
		}
		items = append(items, it)
	}
	if e := rows.Err(); e != nil {
		return e
	}
	reply(w, 200, map[string]any{"items": items, "catalog": customRolePermissions, "metadata": accessCatalog(), "templates": accessTemplates})
	return nil
}

// roleMemberLimit caps the list returned with a role_in_use conflict; the total
// count is always exact so the console can say how many are left.
const roleMemberLimit = 50

type roleMember struct {
	ID                   string `json:"id"`
	Email                string `json:"email"`
	DisplayName          string `json:"display_name"`
	MembershipGeneration string `json:"membership_generation"`
}

// roleHolders lists the members of the current organization that hold a role.
// RLS scopes memberships to that organization, which is exactly the set that
// blocks a deletion.
func roleHolders(ctx context.Context, tx pgx.Tx, name string) ([]roleMember, int, error) {
	var total int
	if e := tx.QueryRow(ctx, `SELECT count(*) FROM memberships WHERE role=$1`, name).Scan(&total); e != nil {
		return nil, 0, e
	}
	rows, e := tx.Query(ctx, `SELECT u.id,u.email,u.display_name,m.recovery_generation::text FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.role=$1 ORDER BY u.email LIMIT $2`, name, roleMemberLimit)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	items := []roleMember{}
	for rows.Next() {
		var it roleMember
		if e := rows.Scan(&it.ID, &it.Email, &it.DisplayName, &it.MembershipGeneration); e != nil {
			return nil, 0, e
		}
		items = append(items, it)
	}
	return items, total, rows.Err()
}

// roleMembers answers "who still holds this role?" so the console can offer the
// reassignment or removal that unblocks a deletion.
func (a *App) roleMembers(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if s.Role != "owner" {
		return forbidden()
	}
	items, total, e := roleHolders(r.Context(), tx, r.PathValue("name"))
	if e != nil {
		return e
	}
	reply(w, 200, map[string]any{"items": items, "total": total})
	return nil
}

func (a *App) createRole(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	if s.Role != "owner" {
		return forbidden()
	}
	var body struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	body.Name = strings.TrimSpace(body.Name)
	if len(body.Name) < 1 || len(body.Name) > 60 || !utf8.ValidString(body.Name) || strings.ContainsAny(body.Name, "/\\") || body.Name == "." || body.Name == ".." || strings.IndexFunc(body.Name, unicode.IsControl) >= 0 {
		return bad("Role name must contain 1 to 60 characters.")
	}
	for name := range builtinRolePermissions {
		if !strings.EqualFold(body.Name, name) {
			continue
		}
		return bad("This role name is reserved.")
	}
	if body.Permissions == nil || !validCustomRolePermissions(body.Permissions) || !accessComplete(body.Permissions) {
		return bad("Unknown permission.")
	}
	// A key must not define a role carrying more than the key itself holds:
	// otherwise a narrow key assigns that role to a second account and the
	// per-request intersection has been walked around rather than enforced.
	slices.Sort(body.Permissions)
	body.Permissions = slices.Compact(body.Permissions)
	if !s.mayGrant(body.Permissions) {
		return notGranted()
	}
	tag, e := tx.Exec(r.Context(), `INSERT INTO roles(organization_id,name,permissions,builtin) VALUES($1,$2,$3,false) ON CONFLICT (organization_id,name) DO NOTHING`, s.OrganizationID, body.Name, body.Permissions)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return apiError{409, "role_exists", "A role with this name already exists."}
	}
	if e := auditAccessChange(r.Context(), tx, s, "role.create", body.Name, nil, body.Permissions); e != nil {
		return e
	}
	if e := tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 201, map[string]any{"name": body.Name, "permissions": body.Permissions, "builtin": false, "revision": 1})
	return nil
}

func (a *App) updateRole(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	if s.Role != "owner" {
		return forbidden()
	}
	name := r.PathValue("name")
	var body struct {
		Revision    int64    `json:"revision"`
		Permissions []string `json:"permissions"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	if body.Permissions == nil || !validCustomRolePermissions(body.Permissions) || !accessComplete(body.Permissions) {
		return bad("Unknown permission.")
	}
	slices.Sort(body.Permissions)
	body.Permissions = slices.Compact(body.Permissions)
	if !s.mayGrant(body.Permissions) {
		return notGranted()
	}
	var previous []string
	var rev int64
	if err := tx.QueryRow(r.Context(), "SELECT permissions,revision FROM roles WHERE name=$1 AND NOT builtin FOR UPDATE", name).Scan(&previous, &rev); err != nil {
		if err == pgx.ErrNoRows {
			return forbidden()
		}
		return err
	}
	if rev != body.Revision {
		return apiError{409, "revision_conflict", "Reload this role."}
	}
	tag, e := tx.Exec(r.Context(), `UPDATE roles SET permissions=$1,revision=revision+1 WHERE name=$2 AND NOT builtin`, body.Permissions, name)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return apiError{404, "role_not_editable", "Only custom roles can be edited."}
	}
	if e := auditAccessChange(r.Context(), tx, s, "role.update", name, previous, body.Permissions); e != nil {
		return e
	}
	if e := tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 200, map[string]any{"name": name, "permissions": body.Permissions, "builtin": false, "revision": rev + 1})
	return nil
}

func (a *App) deleteRole(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	if s.Role != "owner" {
		return forbidden()
	}
	name := r.PathValue("name")
	// A user can never delete the role they currently hold in this organization.
	if name == s.Role {
		return apiError{409, "own_role", "You cannot delete the role you currently hold."}
	}
	var previous []string
	var rev int64
	if err := tx.QueryRow(r.Context(), "SELECT permissions,revision FROM roles WHERE name=$1 AND NOT builtin FOR UPDATE", name).Scan(&previous, &rev); err != nil {
		if err == pgx.ErrNoRows {
			return forbidden()
		}
		return err
	}
	var version struct {
		Revision int64 `json:"revision"`
	}
	if err := decode(w, r, &version); err != nil {
		return err
	}
	if version.Revision != rev {
		return apiError{409, "revision_conflict", "Reload this role."}
	}
	_, used, e := roleHolders(r.Context(), tx, name)
	if e != nil {
		return e
	}
	if used > 0 {
		return apiError{409, "role_in_use", "Reassign the members that hold this role before deleting it."}
	}
	tag, e := tx.Exec(r.Context(), `DELETE FROM roles WHERE name=$1 AND NOT builtin`, name)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return apiError{404, "role_not_found", "Only custom roles can be deleted."}
	}
	if e := auditAccessChange(r.Context(), tx, s, "role.delete", name, previous, nil); e != nil {
		return e
	}
	if e := tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 200, map[string]bool{"ok": true})
	return nil
}

func auditAccessChange(ctx context.Context, tx pgx.Tx, s *Session, action, target string, previous, current any) error {
	details, err := json.Marshal(map[string]any{"before": previous, "after": current})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit(organization_id,actor,action,target,details,api_key_id,oauth_client)
 VALUES($1,$2,$3,$4,$5::jsonb,nullif(current_setting('milvago.api_key_id',true),'')::uuid,nullif(current_setting('milvago.oauth_client',true),''))`, s.OrganizationID, s.UserID, action, target, details)
	return err
}
