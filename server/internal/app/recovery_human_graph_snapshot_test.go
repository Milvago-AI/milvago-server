package app

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type recoveryHumanGraphSnapshotter interface {
	snapshotHumanGraph(context.Context, string) (recoveryHumanGraph, error)
}

func requireRecoveryHumanSnapshotter(t *testing.T, store *recoveryJournalIntentStore) recoveryHumanGraphSnapshotter {
	t.Helper()
	capture, ok := any(store).(recoveryHumanGraphSnapshotter)
	if !ok {
		t.Fatal("coherent private human graph snapshot is unavailable")
	}
	return capture
}

func newRecoveryHumanSnapshotFixture(t *testing.T) (*observabilityFixture, *recoveryJournalIntentStore, string) {
	t.Helper()
	requireRecoveryHumanSnapshotter(t, &recoveryJournalIntentStore{})
	f := newObservabilityFixture(t)
	useRecoveryComponentDatabase(t, f)
	ctx := context.Background()
	instance, boot := strings.Repeat("a", 32), strings.Repeat("7", 32)
	if err := initializeRecoveryJournalCheckpoint(ctx, f.admin, instance); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,false)`, instance); err != nil {
		t.Fatal(err)
	}
	if tag, err := f.admin.Exec(ctx, `UPDATE public.recovery_journal_checkpoint SET boot=$1 WHERE singleton`, boot); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture boot missing", err)
	}
	return f, &recoveryJournalIntentStore{pool: f.admin, instance: instance}, boot
}

func TestRecoveryHumanSnapshotEightThousandPrincipalsPreservePoliciesLeasesAndGenerations(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.users(subject,email,display_name,pending_invitation_until)
 SELECT 'synthetic-snapshot-'||i,'synthetic-'||i||'@example.invalid',E'Synthetic\nprincipal',
 CASE i WHEN 2 THEN '1969-12-31 23:59:59.999999+00'::timestamptz WHEN 3 THEN '1970-01-01 00:00:00+00'::timestamptz END
 FROM generate_series(2,8000) i`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role)
 SELECT $1,id,'viewer' FROM public.users WHERE subject LIKE 'synthetic-snapshot-%'`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `UPDATE public.settings SET require_mfa=true WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `UPDATE public.app_config SET bootstrap_email='Synthetic-Owner@Example.Invalid',bootstrap_consumed=true WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.sso_domains(organization_id,domain,challenge,verified_at,created_at)
 VALUES($1,'example.invalid',repeat('a',32),'1970-01-01 00:00:00+00','1969-12-31 23:59:59.999999+00')`, f.org); err != nil {
		t.Fatal(err)
	}
	directory := directoryConfig{Name: "Synthetic directory", Vendor: "ad", ConnectionURL: "ldaps://directory.example.invalid", UsersDN: "dc=example,dc=invalid",
		UsernameAttribute: "uid", RDNAttribute: "uid", UUIDAttribute: "entryUUID", UserObjectClasses: "person", SearchScope: 2, AuthType: "none", UseTruststore: "always", Pagination: true}
	if err := directory.validate(); err != nil {
		t.Fatal(err)
	}
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err := saveDirectory(ctx, tx, f.org, "synthetic-component", directory); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	graph, err := requireRecoveryHumanSnapshotter(t, store).snapshotHumanGraph(ctx, boot)
	if err != nil || len(graph.Principals) != 8000 || len(graph.Memberships) != 8000 || len(graph.Organizations) != 1 || !graph.Organizations[0].RequireMFA ||
		graph.Bootstrap.Email != "Synthetic-Owner@Example.Invalid" || !graph.Bootstrap.Consumed || len(graph.Directories) != 1 || graph.Directories[0].Configuration != directory ||
		len(graph.Domains) != 1 || graph.Domains[0].VerifiedAt == nil || *graph.Domains[0].VerifiedAt != 0 || graph.Domains[0].CreatedAt != -1 {
		t.Fatal("the PostgreSQL snapshot lost authority data", err)
	}
	leases := map[string]*int64{}
	for _, principal := range graph.Principals {
		leases[principal.Subject] = principal.PendingInvitationUntil
	}
	if leases["synthetic-snapshot-2"] == nil || *leases["synthetic-snapshot-2"] != -1 || leases["synthetic-snapshot-3"] == nil || *leases["synthetic-snapshot-3"] != 0 || leases["synthetic-snapshot-4"] != nil {
		t.Fatal("absent, epoch and pre-epoch invitation leases were conflated")
	}
	incarnations := map[string]string{}
	for _, membership := range graph.Memberships {
		incarnations[membership.Principal] = membership.Generation
	}
	rows, err := f.admin.Query(ctx, `SELECT user_id::text,recovery_generation::text FROM public.memberships WHERE organization_id=$1`, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var user, generation string
		if err := rows.Scan(&user, &generation); err != nil || incarnations[user] != generation {
			t.Fatal("capture changed a membership incarnation", err)
		}
		count++
	}
	if rows.Err() != nil || count != 8000 {
		t.Fatal("membership verification was incomplete", count, rows.Err())
	}
	chunks, err := chunkRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := joinRecoveryHumanGraph(chunks)
	if err != nil || !reflect.DeepEqual(graph, recovered) {
		t.Fatal("the captured graph did not survive canonical chunk transport", err)
	}
	assertRecoveryHumanSnapshotGate(t, f, boot)
}

type recoveryHumanSnapshotPause struct {
	ready, release chan struct{}
	armed          atomic.Bool
}

type recoveryHumanSnapshotQueryKey struct{}

func (pause *recoveryHumanSnapshotPause) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, recoveryHumanSnapshotQueryKey{}, data.SQL)
}
func (pause *recoveryHumanSnapshotPause) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(recoveryHumanSnapshotQueryKey{}).(string)
	if data.Err == nil && strings.Contains(sql, " FROM public.organizations LIMIT $1") && pause.armed.CompareAndSwap(true, false) {
		close(pause.ready)
		select {
		case <-pause.release:
		case <-ctx.Done():
		}
	}
}

func TestRecoveryHumanSnapshotKeepsOnePostgresViewAcrossConcurrentAuthorityChanges(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.roles(organization_id,name,permissions) VALUES($1,'synthetic-capture',ARRAY['overview.read'])`, f.org); err != nil {
		t.Fatal(err)
	}
	pause := &recoveryHumanSnapshotPause{ready: make(chan struct{}), release: make(chan struct{})}
	pause.armed.Store(true)
	config := f.admin.Config()
	config.ConnConfig.Tracer = pause
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store.pool = pool
	var release sync.Once
	defer release.Do(func() { close(pause.release) })
	type result struct {
		graph recoveryHumanGraph
		err   error
	}
	finished := make(chan result, 1)
	capture := requireRecoveryHumanSnapshotter(t, store)
	go func() { graph, err := capture.snapshotHumanGraph(ctx, boot); finished <- result{graph, err} }()
	select {
	case <-pause.ready:
	case <-ctx.Done():
		t.Fatal("capture did not reach its concurrent-change barrier")
	}
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for _, statement := range []struct {
		sql   string
		value any
	}{
		{`UPDATE public.organizations SET name='Synthetic after' WHERE id=$1`, f.org},
		{`UPDATE public.users SET display_name='Synthetic after' WHERE id=$1`, f.user},
		{`UPDATE public.settings SET require_mfa=true WHERE organization_id=$1`, f.org},
		{`UPDATE public.roles SET permissions=ARRAY['members.read'] WHERE organization_id=$1 AND name='synthetic-capture'`, f.org},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.value); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	release.Do(func() { close(pause.release) })
	var first result
	select {
	case first = <-finished:
	case <-ctx.Done():
		t.Fatal("capture did not finish after the concurrent commit")
	}
	if first.err != nil || first.graph.Organizations[0].Name != "Test organization" || first.graph.Organizations[0].RequireMFA || first.graph.Principals[0].DisplayName != "Test owner" {
		t.Fatal("the captured graph mixed instants across PostgreSQL tables", first.err)
	}
	second, err := requireRecoveryHumanSnapshotter(t, store).snapshotHumanGraph(ctx, boot)
	if err != nil || second.Organizations[0].Name != "Synthetic after" || !second.Organizations[0].RequireMFA || second.Principals[0].DisplayName != "Synthetic after" {
		t.Fatal("a later snapshot did not see the committed change", err)
	}
	for index, graph := range []recoveryHumanGraph{first.graph, second} {
		found := false
		for _, role := range graph.Roles {
			if role.Name == "synthetic-capture" {
				expected := []string{permOverviewRead}
				if index == 1 {
					expected = []string{permMembersRead}
				}
				if !reflect.DeepEqual(role.Permissions, expected) {
					t.Fatal("role permissions came from a different instant")
				}
				found = true
			}
		}
		if !found {
			t.Fatal("a custom role vanished from the capture")
		}
	}
	assertRecoveryHumanSnapshotGate(t, f, boot)
}

func TestRecoveryHumanSnapshotRefusesUnsafeAuthorityBootDriftAndDisabledGuards(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx := context.Background()
	for _, name := range []string{"runtime", "sender", "instance", "boot", "image", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			copy := *store
			proposed := boot
			callCtx := ctx
			switch name {
			case "runtime":
				copy.pool = f.a.db
			case "sender":
				copy.sender = true
			case "instance":
				copy.instance = strings.Repeat("b", 32)
			case "boot":
				proposed = strings.Repeat("8", 32)
			case "image":
				proposed = "image/png"
			case "cancelled":
				var cancel context.CancelFunc
				callCtx, cancel = context.WithCancel(ctx)
				cancel()
			}
			graph, err := requireRecoveryHumanSnapshotter(t, &copy).snapshotHumanGraph(callCtx, proposed)
			if err == nil || graph.Version != 0 || len(graph.Principals) != 0 {
				t.Fatal("an unsafe caller obtained a graph", err)
			}
		})
	}
	for _, change := range []struct{ name, damage, restore string }{
		{"generation", `ALTER TABLE public.memberships DISABLE TRIGGER membership_recovery_generation`, `ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_recovery_generation`},
		{"profile", `ALTER TABLE public.membership_recovery_profile DISABLE TRIGGER membership_recovery_profile_no_rewrite`, `ALTER TABLE public.membership_recovery_profile ENABLE ALWAYS TRIGGER membership_recovery_profile_no_rewrite`},
		{"open_gate", `UPDATE public.recovery_journal_checkpoint SET blocked=false,identity_verified_at=clock_timestamp(),head=convert_to('{}','UTF8') WHERE singleton`, `UPDATE public.recovery_journal_checkpoint SET blocked=true,identity_verified_at=NULL,head=NULL WHERE singleton`},
	} {
		t.Run(change.name, func(t *testing.T) {
			if _, err := f.admin.Exec(ctx, change.damage); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := f.admin.Exec(ctx, change.restore); err != nil {
					t.Error(err)
				}
			}()
			if graph, err := requireRecoveryHumanSnapshotter(t, store).snapshotHumanGraph(ctx, boot); err == nil || graph.Version != 0 {
				t.Fatal("damaged recovery state was exported", err)
			}
		})
	}
	if _, err := requireRecoveryHumanSnapshotter(t, store).snapshotHumanGraph(ctx, boot); err != nil {
		t.Fatal("refusals stranded the single owner connection", err)
	}
	assertRecoveryHumanSnapshotGate(t, f, boot)
}

func TestRecoveryHumanSnapshotRefusesOversizedTextUnknownPermissionsAndNonfiniteDates(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx := context.Background()
	for _, change := range []struct{ name, damage, restore string }{
		{"oversized_text", `UPDATE public.users SET display_name=repeat('x',16385)`, `UPDATE public.users SET display_name='Test owner'`},
		{"invitation_infinity", `UPDATE public.users SET pending_invitation_until='infinity'::timestamptz`, `UPDATE public.users SET pending_invitation_until=NULL`},
		{"invitation_out_of_range", `UPDATE public.users SET pending_invitation_until='10000-01-01 00:00:00+00'::timestamptz`, `UPDATE public.users SET pending_invitation_until=NULL`},
		{"unknown_permission", `UPDATE public.roles SET permissions=ARRAY['synthetic.unknown'] WHERE name='viewer'`, `UPDATE public.roles SET permissions=ARRAY['overview.read'] WHERE name='viewer'`},
		{"oversized_permission_set", `UPDATE public.roles SET permissions=array_fill('overview.read'::text,ARRAY[1025]) WHERE name='viewer'`, `UPDATE public.roles SET permissions=ARRAY['overview.read'] WHERE name='viewer'`},
		{"null_permission", `UPDATE public.roles SET permissions=ARRAY[NULL]::text[] WHERE name='viewer'`, `UPDATE public.roles SET permissions=ARRAY['overview.read'] WHERE name='viewer'`},
		{"missing_mfa", `DELETE FROM public.settings`, `INSERT INTO public.settings(organization_id) SELECT organization_id FROM public.app_config WHERE singleton`},
	} {
		t.Run(change.name, func(t *testing.T) {
			if _, err := f.admin.Exec(ctx, change.damage); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := f.admin.Exec(ctx, change.restore); err != nil {
					t.Error(err)
				}
			}()
			if graph, err := requireRecoveryHumanSnapshotter(t, store).snapshotHumanGraph(ctx, boot); err == nil || graph.Version != 0 {
				t.Fatal("an incomplete or unbounded graph escaped validation", err)
			}
		})
	}
	if _, err := requireRecoveryHumanSnapshotter(t, store).snapshotHumanGraph(ctx, boot); err != nil {
		t.Fatal("valid state did not remain capturable after refusal", err)
	}
	assertRecoveryHumanSnapshotGate(t, f, boot)
}

func TestRecoveryHumanSnapshotKeepsPerOrganizationPoliciesAndEditionBoundary(t *testing.T) {
	f, store, boot := newRecoveryHumanSnapshotFixture(t)
	ctx := context.Background()
	var child string
	if err := f.admin.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic child',$1) RETURNING id::text`, f.org).Scan(&child); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, f.admin, child)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO public.settings(organization_id,require_mfa) VALUES($1,true)`, child); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.roles(organization_id,name,permissions,builtin) VALUES($1,'viewer',ARRAY['overview.read'],true)`, child); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,'viewer')`, child, f.user); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	graph, err := requireRecoveryHumanSnapshotter(t, store).snapshotHumanGraph(ctx, boot)
	if Edition == "community" {
		if err == nil || graph.Version != 0 {
			t.Fatal("Community exported a multi-organization authority graph")
		}
		return
	}
	if err != nil || len(graph.Organizations) != 2 || len(graph.Memberships) != 2 || len(graph.Principals) != 1 {
		t.Fatal("Enterprise graph lost a tenant", err)
	}
	policies := map[string]bool{}
	for _, organization := range graph.Organizations {
		policies[organization.ID] = organization.RequireMFA
	}
	if policies[f.org] || !policies[child] {
		t.Fatal("one organization's MFA policy replaced another's")
	}
	assertRecoveryHumanSnapshotGate(t, f, boot)
}

func assertRecoveryHumanSnapshotGate(t *testing.T, f *observabilityFixture, boot string) {
	t.Helper()
	var unchanged bool
	if err := f.admin.QueryRow(context.Background(), `SELECT boot=$1 AND blocked AND sequence=0 AND identity_verified_at IS NULL AND head IS NULL FROM public.recovery_journal_checkpoint WHERE singleton`, boot).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("capturing application data changed the recovery gate", err)
	}
	var restored bool
	if err := f.admin.QueryRow(context.Background(), `SELECT current_setting('milvago.organization_id',true)=$1 AND current_setting('transaction_read_only')='off'`, f.org).Scan(&restored); err != nil || !restored {
		t.Fatal("snapshot leaked its tenant or read-only transaction settings", err)
	}
	if f.admin.Stat().AcquiredConns() != 0 {
		t.Fatal("snapshot left the single owner connection acquired")
	}
}
