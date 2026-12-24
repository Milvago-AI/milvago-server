package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestAccessBoundary(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/overview", nil)
	if err := (&App{}).aggregateReports(httptest.NewRecorder(), r, nil, &Session{Permissions: []string{"overview.read"}}); err == nil {
		t.Fatal("reports require independent grant")
	}
	for _, p := range []string{"roles.manage", "content.purge", "identity.reveal", "identity.erase", "apikeys.create"} {
		if keyUsable(p) {
			t.Fatal(p)
		}
	}
	for _, role := range []string{"viewer", "admin", "reporter", "owner"} {
		if !slices.Contains(builtinRolePermissions[role], "apikeys.create") {
			t.Fatal(role)
		}
	}
	for name, ps := range accessTemplates {
		if !validCustomRolePermissions(ps) || slices.Contains(ps, "apikeys.create") || slices.Contains(ps, "identity.erase") || slices.Contains(ps, "content.read") {
			t.Fatal(name)
		}
	}
	if len(accessTemplates) != 8 {
		t.Fatal("missing templates")
	}
}

func TestAccessCatalogConsistency(t *testing.T) {
	seen := map[string]bool{}
	for _, entry := range accessCatalog() {
		p := entry["id"].(string)
		if seen[p] || entry["api_key"] != keyUsable(p) || entry["delegable"] != (p != "roles.manage") || !validPermissions(accessNeeds[p]) {
			t.Fatal(p)
		}
		seen[p] = true
	}
	for name, rights := range accessTemplates {
		if !accessComplete(rights) {
			t.Fatal(name)
		}
	}
	for name, rights := range builtinRolePermissions {
		if !validPermissions(rights) || !accessComplete(rights) || slices.Contains(rights, permRolesManage) != (name == "owner") {
			t.Fatal(name)
		}
	}
	if len(availableKeyScopes()) > 64 {
		t.Fatal("database key ceiling")
	}
}
func TestLegacyAccessExpansion(t *testing.T) {
	for _, p := range retiredPermissions {
		got, err := migratedRights(accessRecord{Rights: []string{p, p}})
		if err != nil || !allHeld(got, permissionSplits[p]) || slices.Contains(got, p) || !slices.Contains(got, "apikeys.create") || len(got) != len(permissionSplits[p])+1 {
			t.Fatal(p, got, err)
		}
	}
	for _, p := range []string{"roles.manage", "content.purge", "identity.erase"} {
		got, err := migratedRights(accessRecord{Rights: []string{p}, Key: true})
		if err != nil || len(got) != 0 {
			t.Fatal(p, got, err)
		}
	}
	if _, err := migratedRights(accessRecord{Rights: []string{"fake.permission"}}); err == nil {
		t.Fatal("unknown right accepted")
	}
	if accessComplete([]string{"reports.export"}) || accessComplete([]string{"dlp.publish"}) || hasPermission([]string{"events.read"}, "conversations.read") {
		t.Fatal("implicit grant")
	}
	for _, sql := range []string{historicalAuthoritySQL, historicalJobsAPISQL} {
		previous := legacyAccessSQL(sql)
		if previous == sql || strings.Contains(previous, "history.query") || !strings.Contains(previous, "WHEN 'dlp' THEN 'events.read'") || !strings.Contains(previous, "WHEN 'conversations' THEN 'events.read'") {
			t.Fatal("unrecognized historical contract")
		}
	}
}
func TestDeploymentRequiresRead(t *testing.T) {
	for _, p := range []string{"installers.download", "deployment_keys.rotate", "deployment_keys.revoke"} {
		if accessComplete([]string{p}) || !accessComplete([]string{p, "deployment_keys.read"}) {
			t.Fatal(p)
		}
	}
	a := &App{}
	for _, h := range []apiHandler{a.downloadInstaller, a.downloadWindowsPackage, a.downloadWindowsProvision, a.rotateOrganizationKey, a.revokeOrganizationKey} {
		if err := h(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), nil, &Session{Permissions: []string{"installers.download", "deployment_keys.rotate", "deployment_keys.revoke"}}); err == nil {
			t.Fatal("deployment credential exposed")
		}
	}
}
func TestAccessPersonBoundary(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/roles", nil)
	for _, s := range []*Session{{Role: "owner"}, {Role: "owner", MFA: true}, {Role: "owner", MFA: true, TokenHash: []byte{1}, tokenAuth: true}, {Role: "owner", MFA: true, TokenHash: []byte{1}, APIKeyID: "key"}} {
		for _, h := range []apiHandler{(&App{}).createRole, (&App{}).updateRole, (&App{}).deleteRole} {
			if err := h(httptest.NewRecorder(), r, nil, s); err == nil {
				t.Fatal("missing recent person verification")
			}
		}
	}
	for _, body := range []string{"{}{}", "{\"permissions\":[123]}", "{\"permissions\":{}}", "{\"permissions\":[],\"builtin\":true}", strings.Repeat("x", 150000), "\x89PNG"} {
		var request struct{ Permissions []string }
		r := httptest.NewRequest("PUT", "/api/roles/role", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if err := decode(httptest.NewRecorder(), r, &request); err == nil {
			t.Fatal("malformed request accepted")
		}
	}
}

func TestSeparateDLPDecisions(t *testing.T) {
	s := &Session{Permissions: []string{"events.read", "conversations.read", "history.query"}}
	for _, key := range []string{"dlp_rule", "dlp_mode", "dlp_consequence", "dlp_outcome"} {
		r := httptest.NewRequest("GET", "/api/shadow/events?"+key+"=value", nil)
		if _, err := (&App{}).requestShadowFilter(r, nil, s); err == nil {
			t.Fatal(key)
		}
		if err := (&historicalAuditHTTP{}).conversationDLP(httptest.NewRecorder(), r, nil, s); err == nil {
			t.Fatal("unexpected DLP access")
		}
		r = r.WithContext(context.WithValue(r.Context(), privacyContextKey{}, &privacyRequest{session: s}))
		if canReadDecisions(r) {
			t.Fatal("decision exposure")
		}
	}
	q := historicalQuery{Family: "conversations", Filters: historicalQueryFilters{Conversation: &historicalConversationFilters{DLPRule: "example"}}}
	if !slices.Contains(q.requiredPermissions(), "dlp.decisions.read") {
		t.Fatal("historical filter missing permission")
	}
}
func TestRoleRevisionAndFreshnessIntegration(t *testing.T) {
	f, _, _ := privacyFixture(t)
	path := "/api/roles/reviewer"
	call := func(method, path string, body any, status int) {
		t.Helper()
		requireHTTP(t, f.call(method, path, body, f.csrf), status)
	}
	for _, name := range []string{"OWNER", "a/b", "..", "bad\nname"} {
		call("POST", "/api/roles", map[string]any{"name": name, "permissions": []string{"events.read"}}, 400)
	}
	call("POST", "/api/roles", map[string]any{"name": "reviewer", "permissions": []string{"reports.export"}}, 400)
	call("POST", "/api/roles", map[string]any{"name": "reviewer", "permissions": []string{"events.read"}}, 201)
	change := map[string]any{"permissions": []string{"reports.aggregate"}, "revision": 1}
	call("PUT", path, change, 200)
	call("PUT", path, change, 409)
	call("DELETE", path, map[string]int{"revision": 1}, 409)
	if _, err := f.admin.Exec(context.Background(), "UPDATE sessions SET mfa_verified_at=now()-interval '6 minutes' WHERE token_hash=$1", hash(f.owner.Value)); err != nil {
		t.Fatal(err)
	}
	call("DELETE", path, map[string]int{"revision": 2}, 403)
	if _, err := f.admin.Exec(context.Background(), "UPDATE sessions SET mfa_verified_at=now() WHERE token_hash=$1", hash(f.owner.Value)); err != nil {
		t.Fatal(err)
	}
	call("DELETE", path, map[string]int{"revision": 2}, 200)
}

func TestAccessMigrationOnlyExpandsOnce(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run(sqlSetOrganizationContext, f.org)
	run("DELETE FROM schema_migrations WHERE version=20261215")
	run("INSERT INTO roles(organization_id,name,permissions) VALUES($1,'legacy reader',ARRAY['events.read','devices.manage'])", f.org)
	run("INSERT INTO api_keys(organization_id,user_id,name,secret_hash,permissions,expires_at) VALUES($1,$2,'old role key',$3,ARRAY['roles.manage'],now()+interval '30 days')", f.org, f.user, hash(randomToken()))
	if err = migrateAccess(ctx, tx); err != nil {
		t.Fatal(err)
	}
	run(sqlSetOrganizationContext, f.org)
	var rights []string
	var revoked bool
	if err = tx.QueryRow(ctx, "SELECT permissions FROM roles WHERE organization_id=$1 AND name='legacy reader'", f.org).Scan(&rights); err != nil || !allHeld(rights, []string{"devices.approve", "conversations.read", "apikeys.create"}) {
		t.Fatal(rights, err)
	}
	if err = tx.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM api_keys WHERE organization_id=$1 AND name='old role key'", f.org).Scan(&revoked); err != nil || !revoked {
		t.Fatal("unusable key survived", err)
	}
	run("UPDATE roles SET permissions=ARRAY['events.read'] WHERE organization_id=$1 AND name='legacy reader'", f.org)
	if err = migrateAccess(ctx, tx); err != nil {
		t.Fatal(err)
	}
	run(sqlSetOrganizationContext, f.org)
	if err = tx.QueryRow(ctx, "SELECT permissions FROM roles WHERE organization_id=$1 AND name='legacy reader'", f.org).Scan(&rights); err != nil || !slices.Equal(rights, []string{"events.read"}) {
		t.Fatal("second run changed custom permissions", rights, err)
	}
}

func TestAccessConcurrentRoleRevisions(t *testing.T) {
	f, _, _ := privacyFixture(t)
	const path = "/api/roles/concurrent"
	requireHTTP(t, f.call("POST", "/api/roles", map[string]any{"name": "concurrent", "permissions": []string{"events.read"}}, f.csrf), 201)
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, grant := range []string{"reports.aggregate", "overview.read"} {
		go func() {
			<-start
			responses <- f.call("PUT", path, map[string]any{"revision": 1, "permissions": []string{grant}}, f.csrf)
		}()
	}
	close(start)
	first, second := <-responses, <-responses
	if first.Code == 409 {
		first, second = second, first
	}
	requireHTTP(t, first, 200)
	requireHTTP(t, second, 409)
	var updated struct {
		Permissions []string
	}
	if err := json.Unmarshal(first.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	var revision, changes int
	var grants []string
	if err := f.admin.QueryRow(t.Context(), `SELECT revision, permissions,
 (SELECT count(*) FROM audit WHERE action='role.update' AND organization_id=$1)
 FROM roles WHERE organization_id=$1 AND name='concurrent'`, f.org).Scan(&revision, &grants, &changes); err != nil {
		t.Fatal(err)
	}
	if revision != 2 || changes != 1 || len(grants) != 1 || !slices.Equal(grants, updated.Permissions) {
		t.Fatal("unexpected role revision, audit count or winner", revision, changes, grants)
	}
}

func TestAccessDraftPublication(t *testing.T) {
	f, _, _ := privacyFixture(t)
	read := func() DLPSettings {
		t.Helper()
		w := f.call("GET", "/api/dlp/settings", nil, "")
		requireHTTP(t, w, 200)
		var settings DLPSettings
		if err := json.Unmarshal(w.Body.Bytes(), &settings); err != nil {
			t.Fatal(err)
		}
		return settings
	}
	const path = "/api/dlp/draft"
	before := read()
	input := map[string]any{"draft": dlpUpdate{Revision: before.Revision, Policy: before.Policy}}
	w := f.call("PUT", path, input, f.csrf)
	requireHTTP(t, w, 200)
	var draft struct{ Version string }
	if err := json.Unmarshal(w.Body.Bytes(), &draft); err != nil || draft.Version == "" {
		t.Fatal("missing draft version", err)
	}
	requireHTTP(t, f.call("PUT", path, input, f.csrf), 409)
	requireHTTP(t, f.call("POST", path+"/publish", map[string]string{"version": "stale"}, f.csrf), 409)
	if read().Revision != before.Revision {
		t.Fatal("draft changed the active policy")
	}
	requireHTTP(t, f.call("POST", path+"/publish", draft, f.csrf), 200)
	requireHTTP(t, f.call("POST", path+"/publish", draft, f.csrf), 409)
	if read().Revision <= before.Revision {
		t.Fatal("publishing did not advance the active policy")
	}
	var remaining, published int
	if err := f.admin.QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM dlp_drafts WHERE organization_id=$1),
 (SELECT count(*) FROM audit WHERE action='dlp.publish' AND organization_id=$1)`, f.org).Scan(&remaining, &published); err != nil || remaining != 0 || published != 1 {
		t.Fatal("publication was not atomic", remaining, published, err)
	}
}

func TestAccessUpgradeAndTenantIsolation(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := t.Context()
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	preview := func() map[string]int {
		t.Helper()
		return previewAccessFixture(t, f)
	}
	reopen := func() error {
		pool, err := openFixtureDatabase(ctx, f.a.config)
		if pool != nil {
			pool.Close()
		}
		return err
	}
	var version int
	var native bool
	if err := f.admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::int,
 EXISTS (SELECT FROM pg_extension WHERE extname='milvago_lockcheck' AND extversion='1.0')`).Scan(&version, &native); err != nil || version/10000 != 19 || !native {
		t.Fatal("expected native PostgreSQL 19", version, native, err)
	}
	t.Log("server_version_num", version, "milvago_lockcheck 1.0")
	run("DELETE FROM schema_migrations WHERE version=20261215")
	run("INSERT INTO roles(organization_id,name,permissions) VALUES($1,'legacy',ARRAY['events.read']),($1,'invalid',ARRAY['unknown.permission'])", f.org)
	run("INSERT INTO api_keys(organization_id,user_id,name,secret_hash,permissions,expires_at) VALUES($1,$2,'obsolete',$3,ARRAY['roles.manage'],now()+interval '1 day')", f.org, f.user, hash(randomToken()))
	if stats := preview(); stats["blocked"] != 1 || stats["keys_revoked"] != 1 {
		t.Fatal("incorrect upgrade preview", stats)
	}
	if err := reopen(); err == nil || !strings.Contains(err.Error(), "unknown legacy permission") {
		t.Fatal("unexpected migration result", err)
	}
	checkState := func(migrated, wantConversation bool) {
		t.Helper()
		requireAccessMigrationState(t, f, migrated, wantConversation)
	}
	checkState(false, false)
	run("DELETE FROM roles WHERE organization_id=$1 AND name='invalid'", f.org)
	if err := reopen(); err != nil {
		t.Fatal(err)
	}
	checkState(true, true)
	run("UPDATE roles SET permissions=ARRAY['events.read'] WHERE organization_id=$1 AND name='legacy'", f.org)
	if err := reopen(); err != nil {
		t.Fatal(err)
	}
	checkState(true, false)
	if stats := preview(); stats["already_migrated"] != 1 {
		t.Fatal("migration not recorded", stats)
	}

	var other string
	if err := f.admin.QueryRow(ctx, "INSERT INTO organizations(name) VALUES('second fixture') RETURNING id").Scan(&other); err != nil {
		t.Fatal(err)
	}
	run("INSERT INTO dlp_drafts(organization_id,domain,kind,scope_id,body) VALUES($1,'endpoint','organization',$1,'{}')", f.org)
	requireAccessTenantIsolation(t, f, other)
}

func requireAccessMigrationState(t testing.TB, f *observabilityFixture, migrated, wantConversation bool) {
	t.Helper()
	var marked, revoked, conversation bool
	err := f.admin.QueryRow(t.Context(), `SELECT
 EXISTS(SELECT FROM schema_migrations WHERE version=20261215),
 (SELECT revoked_at IS NOT NULL FROM api_keys WHERE organization_id=$1 AND name='obsolete'),
 (SELECT 'conversations.read'=ANY(permissions) FROM roles WHERE organization_id=$1 AND name='legacy')`, f.org).Scan(&marked, &revoked, &conversation)
	if err != nil || marked != migrated || revoked != migrated || conversation != wantConversation {
		t.Fatal("incorrect migration state", marked, revoked, conversation, err)
	}
}

func previewAccessFixture(t testing.TB, f *observabilityFixture) map[string]int {
	t.Helper()
	ctx := t.Context()
	c, err := f.admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	stats, err := PreviewAccessMigration(ctx, c.Conn())
	if err != nil {
		t.Fatal(err)
	}
	return stats
}

func requireAccessTenantIsolation(t testing.TB, f *observabilityFixture, other string) {
	t.Helper()
	ctx := t.Context()
	tx, err := tenantTx(ctx, f.a.db, other)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var visible bool
	if err = tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM roles WHERE organization_id=$1) OR
 EXISTS(SELECT FROM memberships WHERE organization_id=$1) OR
 EXISTS(SELECT FROM api_keys WHERE organization_id=$1) OR
 EXISTS(SELECT FROM dlp_drafts WHERE organization_id=$1)`, f.org).Scan(&visible); err != nil || visible {
		t.Fatal("unexpected tenant visibility", visible, err)
	}
	if tag, err := tx.Exec(ctx, "DELETE FROM roles WHERE name='legacy'"); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("unexpected cross-tenant deletion", tag, err)
	}
	_, err = tx.Exec(ctx, "INSERT INTO roles(organization_id,name) VALUES($1,'foreign')", f.org)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("expected cross-tenant row security rejection", err)
	}
}
