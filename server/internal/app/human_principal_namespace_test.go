package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func humanPrincipalNamespaceConstraint(t *testing.T, tx pgx.Tx) {
	t.Helper()
	var present bool
	if err := tx.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_constraint
 WHERE conrelid='public.users'::regclass AND conname='users_realm_subject_key' AND contype='u')`).Scan(&present); err != nil || !present {
		t.Fatal("realm-scoped principal namespace is unavailable", err)
	}
}

func TestHumanPrincipalNamespaceKeepsSameSubjectDistinctAcrossRealms(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var root, other string
	if err := tx.QueryRow(ctx, `INSERT INTO public.users(subject,realm,email,display_name) VALUES('synthetic-shared-subject','','first@example.invalid','First') RETURNING id::text`).Scan(&root); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO public.users(subject,realm,email,display_name) VALUES('synthetic-shared-subject','synthetic-other-realm','second@example.invalid','Second') RETURNING id::text`).Scan(&other); err != nil || root == other {
		t.Fatal("separate realm identities could not retain separate principal IDs", err)
	}
	child, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = child.Exec(ctx, `INSERT INTO public.users(subject,realm,email,display_name) VALUES('synthetic-shared-subject','','third@example.invalid','Duplicate')`)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "23505" {
		t.Fatal("one realm admitted a duplicate identity", err)
	}
	rollbackReadmodelWork(child)
	humanPrincipalNamespaceConstraint(t, tx)
}

func TestHumanPrincipalNamespaceMigrationPreservesEightThousandIDsAndReferences(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_realm_subject_key;
 ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_subject_key;
 ALTER TABLE public.users ADD CONSTRAINT users_subject_key UNIQUE(subject);
 WITH added AS(INSERT INTO public.users(subject,email,display_name)
 SELECT 'synthetic-namespace-upgrade-'||n,'namespace-'||n||'@example.invalid','Synthetic namespace principal'
 FROM generate_series(1,8000)n RETURNING id)
 INSERT INTO public.memberships(organization_id,user_id,role) SELECT $1,id,'viewer' FROM added`, pgx.QueryExecModeSimpleProtocol, f.org); err != nil {
		t.Fatal(err)
	}
	fingerprint := func() string {
		var value string
		if err := tx.QueryRow(ctx, `SELECT md5(string_agg(u.id::text||':'||u.subject||':'||m.recovery_generation::text,',' ORDER BY u.id))
 FROM public.users u JOIN public.memberships m ON m.user_id=u.id WHERE m.organization_id=$1`, f.org).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := fingerprint()
	for pass := 0; pass < 2; pass++ {
		if err := applyBaseDatabaseSchema(ctx, tx, f.a.config); err != nil {
			t.Fatal("keyless namespace upgrade failed", pass, err)
		}
		humanPrincipalNamespaceConstraint(t, tx)
		if fingerprint() != before {
			t.Fatal("namespace migration rewrote principal IDs or membership generations")
		}
	}
	var legacy bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.users'::regclass AND conname='users_subject_key')`).Scan(&legacy); err != nil || legacy {
		t.Fatal("legacy global identity restriction survived upgrade", err)
	}
	t.Log("HUMAN-PRINCIPAL-NAMESPACE preserved_principals=8000 references=true resume=true")
}

func TestHumanPrincipalNamespaceInvitationCannotOverwriteOtherRealm(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var foreign string
	if err := tx.QueryRow(ctx, `INSERT INTO public.users(subject,realm,email,display_name,identity_type,language)
 VALUES('synthetic-invite-same-subject','synthetic-foreign-realm','foreign@example.invalid','Foreign identity','sso','es') RETURNING id::text`).Scan(&foreign); err != nil {
		t.Fatal(err)
	}
	user, err := persistInvitedMember(ctx, tx, &Session{OrganizationID: f.org, UserID: f.user}, inviteRequest{Email: "local@example.invalid", Role: "viewer", Language: "fr"}, resolvedInvite{subject: "synthetic-invite-same-subject", realm: "", kind: "local", name: "Local identity", username: "local"})
	if err != nil || user == foreign {
		t.Fatal("invitation did not preserve the separate realm identity", err)
	}
	tx, err = tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var unchanged bool
	if err := tx.QueryRow(ctx, `SELECT email='foreign@example.invalid' AND display_name='Foreign identity' AND identity_type='sso' AND language='es'
 AND NOT EXISTS(SELECT 1 FROM public.memberships WHERE user_id=$1) FROM public.users WHERE id=$1`, foreign).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("invitation changed or granted access to the other realm's identity", err)
	}
	var local bool
	if err := tx.QueryRow(ctx, `SELECT u.realm='' AND u.subject='synthetic-invite-same-subject' AND m.role='viewer'
 FROM public.users u JOIN public.memberships m ON m.user_id=u.id WHERE u.id=$1 AND m.organization_id=$2`, user, f.org).Scan(&local); err != nil || !local {
		t.Fatal("invitation granted the wrong principal", err)
	}
}

func TestHumanPrincipalNamespaceRuntimeRefusesLegacyIdentityShapeWithoutDDL(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	pool, err := OpenRuntimeDatabase(ctx, f.a.config)
	if err != nil {
		t.Fatal("valid namespace could not pass runtime admission", err)
	}
	pool.Close()
	if _, err := f.admin.Exec(ctx, `ALTER TABLE public.users DROP CONSTRAINT users_realm_subject_key;
 ALTER TABLE public.users ADD CONSTRAINT users_subject_key UNIQUE(subject)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tx, err := f.admin.Begin(context.Background())
		if err != nil {
			t.Error(err)
			return
		}
		defer rollbackReadmodelWork(tx)
		if err := initializeHumanPrincipalNamespace(context.Background(), tx); err != nil {
			t.Error(err)
			return
		}
		if err := tx.Commit(context.Background()); err != nil {
			t.Error(err)
		}
	})
	pool, err = OpenRuntimeDatabase(ctx, f.a.config)
	if pool != nil {
		pool.Close()
	}
	if err == nil {
		t.Fatal("runtime accepted legacy principal identity shape despite the current schema marker")
	}
	var unchanged bool
	if err := f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.users'::regclass AND conname='users_subject_key')
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.users'::regclass AND conname='users_realm_subject_key')`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("runtime admission performed identity schema DDL", err)
	}
}

func TestHumanPrincipalNamespaceDirectoryMembershipCannotUseOtherRealmSubject(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `WITH added AS(INSERT INTO public.users(subject,realm,email,display_name)
 VALUES('synthetic-directory-shared','synthetic-foreign-realm','foreign-directory@example.invalid','Foreign directory identity') RETURNING id)
 INSERT INTO public.memberships(organization_id,user_id,role) SELECT $1,id,'viewer' FROM added`, f.org); err != nil {
		t.Fatal(err)
	}
	members, err := directoryMemberSet(ctx, tx, []identityUser{{ID: "synthetic-directory-shared", FederationLink: "synthetic-component"}}, "synthetic-component", "")
	if err != nil || members["synthetic-directory-shared"] {
		t.Fatal("directory membership confused identities from separate realms", members, err)
	}
	r := httptest.NewRequest("POST", "/synthetic-invitation", nil)
	s := &Session{OrganizationID: f.org, UserID: f.user}
	if err := validateInviteMembership(r, tx, s, "synthetic-directory-shared", ""); err != nil {
		t.Fatal("another realm's membership blocked this realm's invitation", err)
	}
	if err := validateInviteMembership(r, tx, s, "synthetic-directory-shared", "synthetic-foreign-realm"); err == nil {
		t.Fatal("the exact realm's existing membership was ignored")
	}
}

func TestHumanPrincipalNamespaceDamagedConstraintIsRefusedWithoutRepairAndRuntimeCannotDDL(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	humanPrincipalNamespaceConstraint(t, tx)
	if _, err := tx.Exec(ctx, `ALTER TABLE public.users DROP CONSTRAINT users_realm_subject_key;
 ALTER TABLE public.users ADD CONSTRAINT users_realm_subject_key UNIQUE(email)`); err != nil {
		t.Fatal(err)
	}
	child, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = applyBaseDatabaseSchema(ctx, child, f.a.config)
	rollbackReadmodelWork(child)
	if err == nil {
		t.Fatal("migration accepted an incompatible named namespace constraint")
	}
	var untouched bool
	if err := tx.QueryRow(ctx, `SELECT pg_get_constraintdef(oid)='UNIQUE (email)' FROM pg_constraint
 WHERE conrelid='public.users'::regclass AND conname='users_realm_subject_key'`).Scan(&untouched); err != nil || !untouched {
		t.Fatal("migration repaired incompatible authority instead of refusing it", err)
	}
	rollbackReadmodelWork(tx)
	runtimeTx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(runtimeTx)
	_, err = runtimeTx.Exec(ctx, `ALTER TABLE public.users DROP CONSTRAINT users_realm_subject_key`)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "42501" {
		t.Fatal("runtime gained identity schema authority", err)
	}
}
