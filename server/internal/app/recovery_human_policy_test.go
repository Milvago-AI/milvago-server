package app

import (
	"bytes"
	"context"
	"testing"
)

func TestRecoveryHumanPolicyRetirementRejectsHiddenDeleteBeforeChangingIdentity(t *testing.T) {
	p, store, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	id := recoveryHumanExtraPrincipal(t, p, "synthetic-policy-obsolete")
	before := recoveryHumanRestoreGraphBytes(t, store, base.boot)
	rows, err := p.admin.Query(ctx, `SELECT c.relname,p.polname,p.polcmd::text,p.polpermissive,coalesce(pg_catalog.pg_get_expr(p.polqual,p.polrelid),''),coalesce(pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid),'') FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid WHERE c.oid=ANY(ARRAY['public.memberships'::regclass,'public.roles'::regclass,'public.settings'::regclass,'public.ldap_directories'::regclass,'public.sso_domains'::regclass]) ORDER BY c.relname,p.polname`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var table, name, command, using, check string
		var permissive bool
		if err = rows.Scan(&table, &name, &command, &permissive, &using, &check); err != nil {
			t.Fatal(err)
		}
		t.Logf("HUMAN-POLICY-BASE table=%s name=%s command=%s permissive=%t using=%q check=%q", table, name, command, permissive, using, check)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if _, err = p.admin.Exec(ctx, `CREATE POLICY synthetic_hidden_delete ON public.memberships AS RESTRICTIVE FOR DELETE TO PUBLIC USING(false)`); err != nil {
		t.Fatal(err)
	}
	_, scanned, retired, err := recoveryHumanRetireBatch(t, base, requireRecoveryHumanRetirer(t, target), cursor, record, "", 128)
	if err == nil || scanned != 0 || retired != 0 {
		t.Fatal("unverified human policy allowed a falsely complete retirement", scanned, retired, err)
	}
	var active bool
	var members int
	if err = p.admin.QueryRow(ctx, `SELECT NOT recovery_retired AND subject='synthetic-policy-obsolete' AND email<>'' FROM public.users WHERE id=$1`, id).Scan(&active); err != nil || !active {
		t.Fatal("policy refusal changed identity", err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, id).Scan(&members); err != nil || members != 1 {
		t.Fatal("policy refusal changed membership", members, err)
	}
	recoveryHumanRestoreState(t, base, cursor, 0)
	if _, err = p.admin.Exec(ctx, `DROP POLICY synthetic_hidden_delete ON public.memberships`); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, recoveryHumanRestoreGraphBytes(t, store, base.boot)) {
		t.Fatal("policy refusal did not preserve full graph")
	}
	if got := recoveryHumanRetireAll(t, base, requireRecoveryHumanRetirer(t, target), cursor, record, 3); got != 1 {
		t.Fatal(got)
	}
	if err = recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal("repair did not allow the exact original commit", err)
	}
	t.Log("HUMAN-POLICY hidden_delete_refused=true graph_unchanged=true repaired_retry=true blocked=true")
}

func TestRecoveryHumanPolicyRuntimeAdmissionRefusesEveryHumanPolicyDriftWithoutDDL(t *testing.T) {
	p, _, _, _, _, _, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	var originalSSO string
	if err := p.admin.QueryRow(ctx, `SELECT pg_catalog.pg_get_functiondef('public.sso_domain_lookup_role()'::regprocedure)`).Scan(&originalSSO); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, change, repair string }{
		{"membership-delete", `CREATE POLICY synthetic_drift ON public.memberships AS RESTRICTIVE FOR DELETE USING(false)`, `DROP POLICY synthetic_drift ON public.memberships`},
		{"membership-lookup-role", `ALTER POLICY identity_lookup ON public.memberships TO PUBLIC`, `ALTER POLICY identity_lookup ON public.memberships TO milvago_lookup`},
		{"roles-lookup-expression", `ALTER POLICY identity_lookup ON public.roles USING(true)`, `ALTER POLICY identity_lookup ON public.roles USING(current_user='milvago_lookup' AND current_setting('milvago.lookup_user',true)<>'')`},
		{"settings-write-check", `ALTER POLICY tenant ON public.settings WITH CHECK(true)`, `ALTER POLICY tenant ON public.settings WITH CHECK(current_user<>'milvago_lookup' AND organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)`},
		{"directory-read", `CREATE POLICY synthetic_drift ON public.ldap_directories FOR SELECT USING(true)`, `DROP POLICY synthetic_drift ON public.ldap_directories`},
		{"sso-delete", `CREATE POLICY synthetic_drift ON public.sso_domains AS RESTRICTIVE FOR DELETE USING(false)`, `DROP POLICY synthetic_drift ON public.sso_domains`},
		{"sso-policy-helper", `CREATE OR REPLACE FUNCTION public.sso_domain_lookup_role() RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT true $$`, originalSSO},
		{"disabled-policy-on-users", `CREATE POLICY synthetic_drift ON public.users USING(true)`, `DROP POLICY synthetic_drift ON public.users`},
	}
	for _, v := range cases {
		t.Run(v.name, func(t *testing.T) {
			if err := requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err != nil {
				t.Fatal("valid policy contract refused", err)
			}
			if _, err := p.admin.Exec(ctx, v.change); err != nil {
				t.Fatal(err)
			}
			if err := requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err == nil {
				t.Fatal("unverified human policy admitted runtime", v.name)
			}
			// Admission is read-only and must leave the operator's rejected policy intact.
			if _, err := p.admin.Exec(ctx, v.repair); err != nil {
				t.Fatal("admission modified policy instead of refusing it", err)
			}
		})
	}
	if err := requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryHumanPolicyExportAndGenesisRefuseDriftBeforeAnyAuthorityWrite(t *testing.T) {
	p, store, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	before := recoveryHumanRestoreGraphBytes(t, store, base.boot)
	if _, err := p.admin.Exec(ctx, `CREATE POLICY synthetic_extra_reader ON public.roles FOR SELECT TO PUBLIC USING(true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.snapshotHumanGraph(ctx, base.boot); err == nil {
		t.Fatal("unverified human policy was exported as authenticated authority")
	}
	if err := recoveryHumanRestoreApply(t, base, target, cursor, record); err == nil {
		t.Fatal("unverified human policy was accepted during genesis")
	}
	recoveryHumanRestoreState(t, base, cursor, 0)
	if _, err := p.admin.Exec(ctx, `DROP POLICY synthetic_extra_reader ON public.roles`); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, recoveryHumanRestoreGraphBytes(t, store, base.boot)) {
		t.Fatal("policy refusal rewrote authority")
	}
	if err := recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryHumanPolicyRetirementCannotAcknowledgeASilentlySkippedDelete(t *testing.T) {
	p, store, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	recoveryHumanExtraPrincipal(t, p, "synthetic-policy-skipped")
	before := recoveryHumanRestoreGraphBytes(t, store, base.boot)
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	// Keep the existing allowed trigger name, but give it a DELETE action. The
	// old relation check accepted this shape and never checked the DELETE result.
	if _, err = tx.Exec(ctx, `CREATE FUNCTION public.synthetic_skip_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
 CREATE OR REPLACE TRIGGER membership_role_valid BEFORE DELETE ON public.memberships FOR EACH ROW EXECUTE FUNCTION public.synthetic_skip_delete()`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, n, r, err := recoveryHumanRetireBatch(t, base, requireRecoveryHumanRetirer(t, target), cursor, record, "", 128); err == nil || n != 0 || r != 0 {
		t.Fatal("unverified human policy or trigger acknowledged an incomplete retirement", n, r, err)
	}
	// Restore using the original migration definition, not a hand-written weakened guard.
	tx, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, migration); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `DROP FUNCTION public.synthetic_skip_delete()`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, recoveryHumanRestoreGraphBytes(t, store, base.boot)) {
		t.Fatal("skipped-delete refusal changed authority")
	}
	recoveryHumanRestoreState(t, base, cursor, 0)
	if got := recoveryHumanRetireAll(t, base, requireRecoveryHumanRetirer(t, target), cursor, record, 2); got != 1 {
		t.Fatal(got)
	}
}
