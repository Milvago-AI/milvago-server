package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type humanChangesInitializer interface {
	initializeHumanChanges(context.Context, recoveryJournalRecord) error
}

type humanChangesFixture struct {
	p       *projectionFixture
	store   *recoveryJournalIntentStore
	creator *recoveryJournalIntentCreator
	base    *recoveryJournalPostgresTarget
	target  recoveryJournalReplayTarget
	genesis recoveryJournalRecord
	cursor  recoveryJournalReplayCursor
	graph   recoveryHumanGraph
	next    int
}

func requireHumanChanges(t *testing.T, base *recoveryJournalPostgresTarget) humanChangesInitializer {
	t.Helper()
	value, ok := any(base).(humanChangesInitializer)
	if !ok {
		t.Fatal("verified incremental human SQL application is unavailable")
	}
	return value
}

func newHumanChangesFixture(t *testing.T, count int, seed ...func(*projectionFixture)) *humanChangesFixture {
	t.Helper()
	requireHumanChanges(t, &recoveryJournalPostgresTarget{})
	p, store, base, target, cursor, genesis, g := recoveryHumanRestoreFixture(t, count, seed...)
	if err := recoveryHumanRestoreApply(t, base, target, cursor, genesis); err != nil {
		t.Fatal(err)
	}
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "device", Target: p.device})
	base.applyFact = func(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact) error {
		if record.Envelope.Kind == "retention_floor" {
			return applyRecoveryJournalRetentionFloor(ctx, tx, record, fact)
		}
		return applyRecoveryJournalCredentialRevocation(ctx, tx, record, fact)
	}
	digest, err := verifyRecoveryJournalRecord(base.publicKeys[genesis.SigningKey], genesis.SigningKey, base.instance, genesis.Sequence, cursor.Hash, genesis)
	if err != nil {
		t.Fatal(err)
	}
	f := &humanChangesFixture{p, store, creator, base, target, genesis, recoveryJournalReplayCursor{Sequence: genesis.Sequence, Hash: digest}, g, 1000000}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.recovery_human_membership_generations,public.recovery_human_changes_state; DROP FUNCTION IF EXISTS public.guard_recovery_human_changes_state()`); err != nil {
			t.Error(err)
		}
	})
	for range 2 {
		if err := requireHumanChanges(t, base).initializeHumanChanges(context.Background(), genesis); err != nil {
			t.Fatal("human change state did not initialize or resume", err)
		}
	}
	return f
}

func (f *humanChangesFixture) snapshot(t *testing.T) recoveryHumanGraph {
	t.Helper()
	g, err := f.store.snapshotHumanGraph(context.Background(), f.base.boot)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (f *humanChangesFixture) state(t *testing.T) (int64, uint64, string, int) {
	t.Helper()
	tx, err := f.base.begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var revision int64
	var sequence uint64
	var graphHash string
	var generations int
	err = tx.QueryRow(context.Background(), `SELECT revision,sequence,encode(graph_hash,'hex'),(SELECT count(*) FROM public.recovery_human_membership_generations) FROM public.recovery_human_changes_state WHERE singleton`).Scan(&revision, &sequence, &graphHash, &generations)
	if err != nil {
		t.Fatal(err)
	}
	return revision, sequence, graphHash, generations
}

func (f *humanChangesFixture) fact(t *testing.T, g recoveryHumanGraph, revision int64, changes []humanDeltaTestChange) recoveryJournalFact {
	t.Helper()
	raw := humanDeltaEncode(t, humanDeltaValue(t, g, revision, changes))
	defer clear(raw)
	delta, err := decodeRecoveryHumanDelta(raw)
	if err != nil {
		t.Fatal(err)
	}
	return humanChangeFact(t, delta)
}

func (f *humanChangesFixture) accepted(t *testing.T, kind string, fact recoveryJournalFact) (recoveryJournalRecord, string) {
	t.Helper()
	ctx := context.Background()
	f.next++
	id := fmt.Sprintf("cafe%028x", f.next)
	tx := recoveryJournalProducerTx(t, f.p)
	var err error
	if kind == "human_change" {
		_, err = f.creator.stageAtHead(ctx, tx, f.p.org, id, kind, fact, f.cursor)
	} else {
		_, err = f.creator.stage(ctx, tx, f.p.org, id, kind, fact)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	delivery, err := f.store.send(ctx, id)
	if err != nil || !delivery.Saved {
		t.Fatal("fixture proposal was not independently accepted", err)
	}
	digest, err := verifyRecoveryJournalRecord(f.base.publicKeys[delivery.Record.SigningKey], delivery.Record.SigningKey, f.base.instance, f.cursor.Sequence+1, f.cursor.Hash, delivery.Record)
	if err != nil {
		t.Fatal(err)
	}
	return delivery.Record, digest
}

func (f *humanChangesFixture) apply(t *testing.T, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	t.Helper()
	err := f.target.applyRecovery(context.Background(), f.cursor, record, digest, fact)
	if err == nil {
		f.cursor = recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: digest}
	}
	return err
}

func humanChangesPrincipal(t *testing.T, g recoveryHumanGraph, id string) recoveryHumanPrincipal {
	t.Helper()
	for _, p := range g.Principals {
		if p.ID == id {
			return p
		}
	}
	t.Fatal("fixture principal is absent")
	return recoveryHumanPrincipal{}
}
func humanChangesMembership(t *testing.T, g recoveryHumanGraph, id string) recoveryHumanMembership {
	t.Helper()
	for _, m := range g.Memberships {
		if m.Principal == id {
			return m
		}
	}
	t.Fatal("fixture membership is absent")
	return recoveryHumanMembership{}
}

func humanChangesVersions(t *testing.T, f *humanChangesFixture) map[string]string {
	t.Helper()
	tx, err := tenantTx(context.Background(), f.p.admin, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(context.Background(), `SELECT 'u/'||id::text,xmin::text FROM public.users WHERE NOT recovery_retired UNION ALL SELECT 'm/'||user_id::text,xmin::text FROM public.memberships WHERE organization_id=$1`, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	result := map[string]string{}
	for rows.Next() {
		var id, version string
		if err = rows.Scan(&id, &version); err != nil {
			t.Fatal(err)
		}
		result[id] = version
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

const humanChangesContractFixtureSQL = `CREATE TEMP TABLE recovery_human_changes_state (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 profile uuid NOT NULL CHECK(profile<>'00000000-0000-0000-0000-000000000000'::uuid),
 root uuid NOT NULL CHECK(root<>'00000000-0000-0000-0000-000000000000'::uuid),
 revision bigint NOT NULL CHECK(revision>=0),
 sequence bigint NOT NULL CHECK(sequence>0),
 record_hash bytea NOT NULL CHECK(octet_length(record_hash)=32),
 graph_hash bytea NOT NULL CHECK(octet_length(graph_hash)=32),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 2 AND 65536),
 CHECK(record_hash=sha256(convert_to('milvago/recovery/hash/v1','UTF8')||decode('00','hex')||record)),
 CHECK(((convert_from(record,'UTF8')::jsonb)->'envelope'->>'instance') IS NOT DISTINCT FROM instance),
 CHECK((((convert_from(record,'UTF8')::jsonb)->>'sequence')::bigint) IS NOT DISTINCT FROM sequence),
 CHECK((((convert_from(record,'UTF8')::jsonb)->'envelope'->>'kind') IN('human_genesis','human_change','revoke_identity')) IS TRUE)
) ON COMMIT DROP;
CREATE TEMP TABLE recovery_human_membership_generations (
 instance text NOT NULL CHECK(instance ~ '^[0-9a-f]{32}$'),
 generation uuid NOT NULL CHECK(generation<>'00000000-0000-0000-0000-000000000000'::uuid),
 organization uuid NOT NULL CHECK(organization<>'00000000-0000-0000-0000-000000000000'::uuid),
 principal uuid NOT NULL CHECK(principal<>'00000000-0000-0000-0000-000000000000'::uuid),
 first_sequence bigint NOT NULL CHECK(first_sequence>0),
 PRIMARY KEY(instance,generation)
) ON COMMIT DROP;`

func TestRecoveryHumanChangesSchemaContractExpressionsFixture(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; `+humanChangesContractFixtureSQL); err != nil {
		t.Fatal(err)
	}
	expected := map[string][]string{}
	for _, name := range []string{"recovery_human_changes_state", "recovery_human_membership_generations"} {
		var values []string
		if err = tx.QueryRow(ctx, `SELECT array_agg(pg_get_expr(conbin,conrelid) ORDER BY pg_get_expr(conbin,conrelid)) FROM pg_constraint WHERE conrelid=to_regclass('pg_temp.'||$1) AND contype='c'`, name).Scan(&values); err != nil {
			t.Fatal(err)
		}
		expected[name] = values
	}
	if len(expected["recovery_human_changes_state"]) != 13 || len(expected["recovery_human_membership_generations"]) != 5 {
		t.Fatal("contract check definitions were not complete")
	}
	raw, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("HUMAN-CHANGES-CHECKS " + string(raw))
}

func TestRecoveryHumanChangesSmallSQLDeltaAndLogicalRevisionIgnoreUnrelatedWrites(t *testing.T) {
	f := newHumanChangesFixture(t, 8000)
	ctx := context.Background()
	initializeHumanPendingFixture(t, humanPendingFixture{p: f.p, store: f.store, creator: f.creator, boot: f.base.boot, profile: f.graph.Profile, cursor: f.cursor})
	if _, err := f.p.admin.Exec(ctx, `UPDATE public.app_config SET public_url=public_url; UPDATE public.users SET display_name=display_name WHERE false`); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot(t)
	versions := humanChangesVersions(t, f)
	p := humanChangesPrincipal(t, before, f.p.user)
	p.DisplayName = "Incremental synthetic name"
	m := humanChangesMembership(t, before, f.p.user)
	m.Role = "owner"
	if humanChangesMembership(t, before, f.p.user).Role == m.Role {
		m.Role = "viewer"
	}
	fact := f.fact(t, before, 0, []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}, {Kind: "membership", Organization: m.Organization, Key: m.Principal, Membership: &m}})
	record, digest := f.accepted(t, "human_change", fact)
	old := f.cursor
	if err := f.apply(t, record, digest, fact); err != nil {
		t.Fatal("small accepted delta did not apply", err)
	}
	revision, sequence, _, generations := f.state(t)
	if revision != 1 || sequence != record.Sequence || generations != len(before.Memberships) {
		t.Fatal("logical state counted SQL statements or replaced generations", revision, sequence, generations)
	}
	afterVersions := humanChangesVersions(t, f)
	changed := map[string]bool{}
	for id, v := range versions {
		if afterVersions[id] != v {
			changed[id] = true
		}
	}
	if len(changed) != 2 || !changed["u/"+f.p.user] || !changed["m/"+f.p.user] {
		t.Fatal("small delta rewrote unrelated principals or memberships", len(changed))
	}
	var local int64
	if err := f.p.admin.QueryRow(ctx, `SELECT revision FROM public.recovery_human_authority_state WHERE singleton`).Scan(&local); err != nil || local <= revision {
		t.Fatal("local SQL revision was reused as journal revision", local, revision, err)
	}
	if err := f.target.applyRecovery(ctx, old, record, digest, fact); err != nil {
		t.Fatal("exact applied receipt could not be retried", err)
	}
	if got, _, _, _ := f.state(t); got != 1 {
		t.Fatal("receipt retry reapplied the logical mutation")
	}
	floor := recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: "business", FloorMicros: time.Now().Add(-time.Hour).UnixMicro()}
	floorRecord, floorHash := f.accepted(t, "retention_floor", floor)
	if err := f.apply(t, floorRecord, floorHash, floor); err != nil {
		t.Fatal(err)
	}
	if got, seq, _, _ := f.state(t); got != 1 || seq != record.Sequence {
		t.Fatal("a nonhuman journal fact changed logical authority state")
	}
	current := f.snapshot(t)
	p = humanChangesPrincipal(t, current, f.p.user)
	p.Language = "fr"
	next := f.fact(t, current, 1, []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}})
	r, h := f.accepted(t, "human_change", next)
	if err := f.apply(t, r, h, next); err != nil {
		t.Fatal("global nonhuman gap broke the next logical delta", err)
	}
	recoveryHumanRestoreState(t, f.base, f.cursor, 1)
}

func TestRecoveryHumanChangesWholeAuthorityBatchRetiresPrincipalWithoutDeletingHistory(t *testing.T) {
	f := newHumanChangesFixture(t, 3, func(p *projectionFixture) {
		// A consumed foundation keeps an owner after the explicit retirement.
		if _, err := p.admin.Exec(context.Background(), `UPDATE public.memberships SET role='owner' WHERE organization_id=$1 AND user_id=(SELECT id FROM public.users WHERE subject='synthetic-replay-1')`, p.org); err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	g := f.snapshot(t)
	p := humanChangesPrincipal(t, g, f.p.user)
	p.DisplayName = "Changed principal"
	p.PendingInvitationUntil = recoveryHumanTestInstant(0)
	org := g.Organizations[0]
	org.Name = "Changed organization"
	org.RequireMFA = !org.RequireMFA
	bootstrap := g.Bootstrap
	bootstrap.Consumed = true
	role := recoveryHumanRole{Organization: f.p.org, Name: "synthetic-incremental", Permissions: []string{permOverviewRead}}
	member := humanChangesMembership(t, g, f.p.user)
	member.Role = role.Name
	directory := humanDeltaDirectory(f.p.org)
	domain := recoveryHumanDomain{Organization: f.p.org, Domain: "incremental.example.invalid", Challenge: strings.Repeat("d", 32), CreatedAt: -1, VerifiedAt: recoveryHumanTestInstant(0)}
	changes := []humanDeltaTestChange{{Kind: "bootstrap", Organization: g.Root, Bootstrap: &bootstrap}, {Kind: "organization", Organization: org.ID, Key: org.ID, OrganizationValue: &org}, {Kind: "principal", Key: p.ID, Principal: &p}, {Kind: "role", Organization: role.Organization, Key: role.Name, Role: &role}, {Kind: "membership", Organization: member.Organization, Key: member.Principal, Membership: &member}, {Kind: "directory", Organization: directory.Organization, Directory: &directory}, {Kind: "domain", Organization: domain.Organization, Key: domain.Domain, Domain: &domain}}
	fact := f.fact(t, g, 0, changes)
	expected, err := g.applyHumanDelta([]byte(humanChangeBody(t, fact)), 0)
	if err != nil {
		t.Fatal("fixture did not describe an applicable complete graph", err)
	}
	record, digest := f.accepted(t, "human_change", fact)
	if err := f.apply(t, record, digest, fact); err != nil {
		t.Fatal("complete typed authority batch failed", err)
	}
	want, _ := encodeRecoveryHumanGraph(expected)
	got, _ := encodeRecoveryHumanGraph(f.snapshot(t))
	if !bytes.Equal(want, got) {
		t.Fatal("SQL authority batch lost fields or nullable epoch dates")
	}
	clear(want)
	clear(got)
	tx, err := tenantTx(ctx, f.p.admin, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var exception string
	if err = tx.QueryRow(ctx, `INSERT INTO public.ai_governance_exceptions(organization_id,device_id,rule_id,policy_revision,reason,approved_by,expires_at) VALUES($1,$2,'synthetic-incremental',1,'Synthetic retained approval',$3,now()+interval '1 day') RETURNING id::text`, f.p.org, f.p.device, f.p.user).Scan(&exception); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	g = f.snapshot(t)
	remove := f.fact(t, g, 1, []humanDeltaTestChange{{Kind: "membership", Organization: f.p.org, Key: f.p.user, Remove: true}, {Kind: "principal", Key: f.p.user, Remove: true}, {Kind: "role", Organization: f.p.org, Key: role.Name, Remove: true}, {Kind: "directory", Organization: f.p.org, Remove: true}, {Kind: "domain", Organization: f.p.org, Key: domain.Domain, Remove: true}})
	r, h := f.accepted(t, "human_change", remove)
	if err = f.apply(t, r, h, remove); err != nil {
		t.Fatal("explicit removals did not retire their principal", err)
	}
	var scrubbed bool
	if err = f.p.admin.QueryRow(ctx, `SELECT recovery_retired AND realm='' AND email='' AND display_name='' AND username='' AND language='' AND identity_type='local' AND subject LIKE 'retired:%' AND pending_invitation_until IS NULL FROM public.users WHERE id=$1`, f.p.user).Scan(&scrubbed); err != nil || !scrubbed {
		t.Fatal("retirement removed a historical ID or retained routing identity", err)
	}
	tx, err = tenantTx(ctx, f.p.admin, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var approved string
	if err = tx.QueryRow(ctx, `SELECT approved_by::text FROM public.ai_governance_exceptions WHERE organization_id=$1 AND id=$2`, f.p.org, exception).Scan(&approved); err != nil || approved != f.p.user {
		t.Fatal("retirement deleted or rewrote retained business history", err)
	}
}

func TestRecoveryHumanChangesForgedFactsRevisionAndUnjournaledDriftCannotGrant(t *testing.T) {
	for _, damage := range []string{"signature", "supplied-fact", "future-revision", "before-digest", "profile", "unjournaled-drift", "retired-id"} {
		t.Run(damage, func(t *testing.T) {
			f := newHumanChangesFixture(t, 1)
			g := f.snapshot(t)
			p := humanChangesPrincipal(t, g, f.p.user)
			p.DisplayName = "Requested new display"
			delta := humanChangeDelta(t, g)
			delta.Revision = 0
			delta.Changes = []recoveryHumanChange{{Kind: "principal", Key: p.ID, Principal: &p}}
			if damage == "future-revision" {
				delta.Revision = 1
			}
			if damage == "before-digest" {
				delta.Before = strings.Repeat("a", 64)
			}
			if damage == "profile" {
				delta.Profile = "99999999-9999-4999-8999-999999999999"
			}
			if damage == "unjournaled-drift" {
				if _, err := f.p.admin.Exec(context.Background(), `UPDATE public.users SET display_name='Unjournaled synthetic name' WHERE id=$1`, f.p.user); err != nil {
					t.Fatal(err)
				}
				g = f.snapshot(t)
				delta = humanChangeDelta(t, g)
			}
			if damage == "retired-id" {
				id := "99999999-9999-4999-8999-999999999999"
				if _, err := f.p.admin.Exec(context.Background(), `ALTER TABLE public.users DISABLE TRIGGER human_principal_retirement; INSERT INTO public.users(id,realm,subject,email,display_name,identity_type,language,username,recovery_retired) VALUES($1,'','retired:00000000-0000-4000-8000-000000000001','','','local','','',true); ALTER TABLE public.users ENABLE ALWAYS TRIGGER human_principal_retirement`, pgx.QueryExecModeSimpleProtocol, id); err != nil {
					t.Fatal(err)
				}
				p.ID = id
				p.Subject = "synthetic-new-namespace"
				delta.Changes = []recoveryHumanChange{{Kind: "principal", Key: id, Principal: &p}}
			}
			fact := humanChangeFact(t, delta)
			var r recoveryJournalRecord
			var h string
			if damage == "profile" {
				wire := humanChangeEnvelope(t, f.creator.keys[f.creator.keyID], f.base.instance, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", fact, f.cursor.Sequence, f.cursor.Hash)
				var err error
				r, err = f.store.client.append(context.Background(), wire)
				if err != nil {
					t.Fatal(err)
				}
				h, err = verifyRecoveryJournalRecord(f.base.publicKeys[r.SigningKey], r.SigningKey, f.base.instance, r.Sequence, f.cursor.Hash, r)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				r, h = f.accepted(t, "human_change", fact)
			}
			before := recoveryHumanRestoreGraphBytes(t, f.store, f.base.boot)
			revision, sequence, hash, count := f.state(t)
			if damage == "signature" {
				r.Signature = bytes.Clone(r.Signature)
				r.Signature[0] ^= 1
			}
			if damage == "supplied-fact" {
				delta.Revision++
				fact = humanChangeFact(t, delta)
			}
			if err := f.apply(t, r, h, fact); err == nil {
				t.Fatal("invalid authority context applied a permissive mutation")
			}
			after := recoveryHumanRestoreGraphBytes(t, f.store, f.base.boot)
			if !bytes.Equal(before, after) {
				t.Fatal("refused human delta changed the authority graph")
			}
			clear(before)
			clear(after)
			rv, sq, hs, n := f.state(t)
			if rv != revision || sq != sequence || hs != hash || n != count {
				t.Fatal("refused delta advanced authority metadata")
			}
			recoveryHumanRestoreState(t, f.base, f.cursor, 1)
		})
	}
}

func TestRecoveryHumanChangesCheckpointFailureAndBackendDeathRollbackEveryRow(t *testing.T) {
	for _, mode := range []string{"checkpoint", "backend-death"} {
		t.Run(mode, func(t *testing.T) {
			f := newHumanChangesFixture(t, 0)
			ctx := context.Background()
			g := f.snapshot(t)
			p := humanChangesPrincipal(t, g, f.p.user)
			p.ID = "99999999-9999-4999-8999-999999999999"
			p.Subject = "synthetic-new-member"
			p.Email = "synthetic-new@example.invalid"
			p.Username = ""
			member := humanChangesMembership(t, g, f.p.user)
			member.Principal = p.ID
			member.Generation = "88888888-8888-4888-8888-888888888888"
			fact := f.fact(t, g, 0, []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}, {Kind: "membership", Organization: member.Organization, Key: member.Principal, Membership: &member}})
			record, digest := f.accepted(t, "human_change", fact)
			before := recoveryHumanRestoreGraphBytes(t, f.store, f.base.boot)
			revision, sequence, hash, count := f.state(t)
			if mode == "checkpoint" {
				if _, err := f.p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check; ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence<$1)`, pgx.QueryExecModeSimpleProtocol, record.Sequence); err != nil {
					t.Fatal(err)
				}
				if err := f.apply(t, record, digest, fact); err == nil {
					t.Fatal("final checkpoint failure committed the incremental graph")
				}
				if _, err := f.p.admin.Exec(ctx, `ALTER TABLE public.recovery_journal_checkpoint DROP CONSTRAINT recovery_journal_checkpoint_sequence_check; ALTER TABLE public.recovery_journal_checkpoint ADD CONSTRAINT recovery_journal_checkpoint_sequence_check CHECK(sequence>=0)`); err != nil {
					t.Fatal(err)
				}
			} else {
				barrier := &recoveryHumanRestoreBarrier{reached: make(chan uint32, 1), resume: make(chan struct{})}
				cfg := f.p.admin.Config()
				cfg.ConnConfig.Tracer = barrier
				pool, err := pgxpool.NewWithConfig(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer pool.Close()
				f.base.pool = pool
				done := make(chan error, 1)
				go func() { done <- f.target.applyRecovery(ctx, f.cursor, record, digest, fact) }()
				var pid uint32
				select {
				case pid = <-barrier.reached:
				case err = <-done:
					t.Fatal("application stopped before generation restoration barrier", err)
				case <-time.After(20 * time.Second):
					t.Fatal("application barrier timed out")
				}
				var unblock sync.Once
				defer unblock.Do(func() { close(barrier.resume) })
				writer, err := tenantTx(ctx, f.p.a.db, f.p.org)
				if err != nil {
					t.Fatal(err)
				}
				if err = boundStorageTransaction(ctx, writer); err != nil {
					rollbackReadmodelWork(writer)
					t.Fatal(err)
				}
				_, err = writer.Exec(ctx, `UPDATE public.memberships SET role=role WHERE organization_id=$1 AND user_id=$2`, f.p.org, f.p.user)
				rollbackReadmodelWork(writer)
				var pgerr *pgconn.PgError
				if !errors.As(err, &pgerr) || pgerr.Code != "55P03" {
					t.Fatal("runtime wrote while the generation guard was disabled", err)
				}
				var killed bool
				if err = f.p.admin.QueryRow(ctx, `SELECT pg_terminate_backend($1,5000)`, pid).Scan(&killed); err != nil || !killed {
					t.Fatal(err)
				}
				unblock.Do(func() { close(barrier.resume) })
				select {
				case err = <-done:
					if err == nil {
						t.Fatal("terminated backend acknowledged a grant")
					}
				case <-time.After(10 * time.Second):
					t.Fatal("terminated application did not stop")
				}
				f.base.pool = f.p.admin
			}
			after := recoveryHumanRestoreGraphBytes(t, f.store, f.base.boot)
			if !bytes.Equal(before, after) {
				t.Fatal("failed transaction retained part of the authority delta")
			}
			clear(before)
			clear(after)
			rv, sq, hs, n := f.state(t)
			if rv != revision || sq != sequence || hs != hash || n != count {
				t.Fatal("failed transaction retained authority or generation metadata")
			}
			recoveryHumanRestoreState(t, f.base, f.cursor, 1)
			if err := f.apply(t, record, digest, fact); err != nil {
				t.Fatal("exact accepted delta did not resume after rollback", err)
			}
		})
	}
}

func TestRecoveryHumanChangesRevocationReinvitationAndHistoricalGenerationReuse(t *testing.T) {
	f := newHumanChangesFixture(t, 0)
	g := f.snapshot(t)
	old := humanChangesMembership(t, g, f.p.user)
	revoke := membershipRevocationFact(t, f.p.org, f.p.user, g.Profile, old.Generation)
	r, h := f.accepted(t, "revoke_identity", revoke)
	if err := f.apply(t, r, h, revoke); err != nil {
		t.Fatal(err)
	}
	current := f.snapshot(t)
	fresh := old
	fresh.Generation = "88888888-8888-4888-8888-888888888888"
	invite := f.fact(t, current, 1, []humanDeltaTestChange{{Kind: "membership", Organization: f.p.org, Key: f.p.user, Membership: &fresh}})
	r, h = f.accepted(t, "human_change", invite)
	if err := f.apply(t, r, h, invite); err != nil {
		t.Fatal("fresh generation could not be installed", err)
	}
	r, h = f.accepted(t, "revoke_identity", revoke)
	if err := f.apply(t, r, h, revoke); err != nil {
		t.Fatal(err)
	}
	if generation, found := membershipRevocationGeneration(t, f.p, f.p.user); !found || generation != fresh.Generation {
		t.Fatal("old signed revocation removed a reinvitation")
	}
	revokeFresh := membershipRevocationFact(t, f.p.org, f.p.user, g.Profile, fresh.Generation)
	r, h = f.accepted(t, "revoke_identity", revokeFresh)
	if err := f.apply(t, r, h, revokeFresh); err != nil {
		t.Fatal(err)
	}
	_, _, humanHash, _ := f.state(t)
	tx, err := tenantTx(context.Background(), f.p.admin, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	var keyID string
	err = tx.QueryRow(context.Background(), `SELECT id::text FROM public.api_keys WHERE secret_hash=$1`, hash(f.p.key)).Scan(&keyID)
	rollbackReadmodelWork(tx)
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range []struct{ kind, id string }{{"device", f.p.device}, {"api_key", keyID}} {
		fact := recoveryJournalFact{Version: 1, Organization: f.p.org, TargetType: credential.kind, Target: credential.id}
		r, h = f.accepted(t, "revoke_identity", fact)
		if err := f.apply(t, r, h, fact); err != nil {
			t.Fatal("credential revocation did not advance logical authority", err)
		}
		if _, _, got, _ := f.state(t); got != humanHash {
			t.Fatal("nonmembership revocation adopted a different human graph")
		}
	}
	tx, err = tenantTx(context.Background(), f.p.admin, f.p.org)
	if err != nil {
		t.Fatal(err)
	}
	var credentialsRevoked bool
	err = tx.QueryRow(context.Background(), `SELECT (SELECT status='revoked' FROM public.devices WHERE organization_id=$1 AND id=$2) AND (SELECT revoked_at IS NOT NULL FROM public.api_keys WHERE organization_id=$1 AND id=$3)`, f.p.org, f.p.device, keyID).Scan(&credentialsRevoked)
	rollbackReadmodelWork(tx)
	if err != nil || !credentialsRevoked {
		t.Fatal("logical credential facts did not revoke the actual rows", err)
	}
	current = f.snapshot(t)
	revision, sequence, hash, count := f.state(t)
	if revision != 6 {
		t.Fatal("logical counter did not include every accepted revocation", revision)
	}
	reuse := f.fact(t, current, revision, []humanDeltaTestChange{{Kind: "membership", Organization: f.p.org, Key: f.p.user, Membership: &old}})
	r, h = f.accepted(t, "human_change", reuse)
	if err := f.apply(t, r, h, reuse); err == nil {
		t.Fatal("a historical membership incarnation was reused")
	}
	rv, sq, hs, n := f.state(t)
	if rv != revision || sq != sequence || hs != hash || n != count {
		t.Fatal("generation collision advanced authority state")
	}
	if _, found := membershipRevocationGeneration(t, f.p, f.p.user); found {
		t.Fatal("generation collision committed a membership")
	}
}

func TestRecoveryHumanChangesPendingOldBootAndOrganizationRetirementStayClosed(t *testing.T) {
	for _, mode := range []string{"pending", "old-boot", "organization-removal"} {
		t.Run(mode, func(t *testing.T) {
			f := newHumanChangesFixture(t, 0)
			g := f.snapshot(t)
			p := humanChangesPrincipal(t, g, f.p.user)
			p.DisplayName = "Synthetic pending display"
			changes := []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}}
			if mode == "organization-removal" {
				changes = append(changes, humanDeltaTestChange{Kind: "organization", Organization: g.Root, Key: g.Root, Remove: true})
			}
			fact := f.fact(t, g, 0, changes)
			if mode == "pending" {
				initializeHumanPendingFixture(t, humanPendingFixture{p: f.p, store: f.store, creator: f.creator, boot: f.base.boot, profile: g.Profile, cursor: f.cursor})
				tx, version, err := f.store.beginHumanAuthority(context.Background(), f.base.boot)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(tx)
				if _, err = tx.Exec(context.Background(), `SELECT set_config('milvago.organization_id',$1,true)`, f.p.org); err != nil {
					t.Fatal(err)
				}
				id := "88888888888888888888888888888888"
				event, err := f.creator.stageAtHead(context.Background(), tx, f.p.org, id, "human_change", fact, f.cursor)
				if err != nil {
					t.Fatal(err)
				}
				if err = f.store.holdHumanAuthority(context.Background(), tx, f.base.boot, event, version); err != nil {
					t.Fatal(err)
				}
				if err = tx.Commit(context.Background()); err != nil {
					t.Fatal(err)
				}
				delivery, err := f.store.send(context.Background(), id)
				if err != nil {
					t.Fatal(err)
				}
				digest, err := verifyRecoveryJournalRecord(f.base.publicKeys[delivery.Record.SigningKey], delivery.Record.SigningKey, f.base.instance, delivery.Record.Sequence, f.cursor.Hash, delivery.Record)
				if err != nil {
					t.Fatal(err)
				}
				if err = f.apply(t, delivery.Record, digest, fact); err == nil {
					t.Fatal("replay bypassed a pending fence without its applied-outcome protocol")
				}
				if _, pending, _ := humanPendingState(t, humanPendingFixture{p: f.p}); pending != id {
					t.Fatal("unsupported pending release cleared the slot")
				}
			} else {
				r, h := f.accepted(t, "human_change", fact)
				boot := f.base.boot
				if mode == "old-boot" {
					f.base.boot = strings.Repeat("7", 32)
					defer func() { f.base.boot = boot }()
				}
				if err := f.apply(t, r, h, fact); err == nil {
					t.Fatal("unsupported or old authority context applied part of a grant")
				}
				if mode == "old-boot" {
					f.base.boot = boot
				}
			}
			want, _ := encodeRecoveryHumanGraph(g)
			got, _ := encodeRecoveryHumanGraph(f.snapshot(t))
			if !bytes.Equal(want, got) {
				t.Fatal("refused operation changed some human rows")
			}
			clear(want)
			clear(got)
		})
	}
}

func TestRecoveryHumanChangesMetadataPrivilegesAndDriftAreNeverRepaired(t *testing.T) {
	for _, damage := range []string{"table-grant", "column-grant", "extra-policy", "nullable-hash", "changed-default", "extra-check", "guard-body"} {
		t.Run(damage, func(t *testing.T) {
			f := newHumanChangesFixture(t, 0)
			ctx := context.Background()
			role := pgx.Identifier{f.p.a.config.RuntimeRole}.Sanitize()
			sql := map[string]string{
				"table-grant":     "GRANT SELECT ON public.recovery_human_changes_state TO " + role,
				"column-grant":    "GRANT SELECT(revision) ON public.recovery_human_changes_state TO " + role,
				"extra-policy":    `CREATE POLICY additional_owner ON public.recovery_human_changes_state USING(true) WITH CHECK(true)`,
				"nullable-hash":   `ALTER TABLE public.recovery_human_changes_state ALTER COLUMN graph_hash DROP NOT NULL`,
				"changed-default": `ALTER TABLE public.recovery_human_changes_state ALTER COLUMN singleton SET DEFAULT false`,
				"extra-check":     `ALTER TABLE public.recovery_human_changes_state ADD CONSTRAINT additional_shape CHECK(revision>=-1)`,
				"guard-body":      `CREATE OR REPLACE FUNCTION public.guard_recovery_human_changes_state() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $bad$ BEGIN RETURN NEW; END $bad$`,
			}[damage]
			if _, err := f.p.admin.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
			if err := requireHumanChanges(t, f.base).initializeHumanChanges(ctx, f.genesis); err == nil {
				t.Fatal("unknown metadata contract was admitted or silently repaired", damage)
			}
		})
	}
	f := newHumanChangesFixture(t, 0)
	ctx := context.Background()
	before := f.snapshot(t)
	for _, sql := range []string{`SELECT * FROM public.recovery_human_changes_state`, `UPDATE public.recovery_human_changes_state SET revision=revision+1`, `DELETE FROM public.recovery_human_membership_generations`, `TRUNCATE public.recovery_human_membership_generations`} {
		if _, err := f.p.a.db.Exec(ctx, sql); err == nil {
			t.Fatal("runtime reached private human application metadata")
		}
	}
	for _, sql := range []string{`DELETE FROM public.recovery_human_changes_state`, `TRUNCATE public.recovery_human_changes_state`, `DELETE FROM public.recovery_human_membership_generations`, `UPDATE public.recovery_human_changes_state SET revision=revision+2`} {
		tx, err := f.base.begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, sql)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("owner DML bypassed immutable logical authority history")
		}
	}
	if _, err := f.p.admin.Exec(ctx, `ALTER TABLE public.recovery_human_changes_state DISABLE TRIGGER human_changes_state_guard`); err != nil {
		t.Fatal(err)
	}
	if err := requireHumanChanges(t, f.base).initializeHumanChanges(ctx, f.genesis); err == nil {
		t.Fatal("initializer silently repaired disabled application guard")
	}
	var enabled string
	if err := f.p.admin.QueryRow(ctx, `SELECT tgenabled::text FROM pg_trigger WHERE tgrelid='public.recovery_human_changes_state'::regclass AND tgname='human_changes_state_guard'`).Scan(&enabled); err != nil || enabled != "D" {
		t.Fatal("unknown contract was changed", enabled, err)
	}
	want, _ := encodeRecoveryHumanGraph(before)
	got, _ := encodeRecoveryHumanGraph(f.snapshot(t))
	if !bytes.Equal(want, got) {
		t.Fatal("failed metadata admission changed human data")
	}
	clear(want)
	clear(got)
}

func TestRecoveryHumanChangesPartialApplicationObjectsNeverEnableLegacyServing(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	config := Config{Role: RoleAPI, RuntimeRole: p.a.config.RuntimeRole, DatabaseURL: p.a.config.DatabaseURL}
	for _, item := range []struct{ kind, name string }{{"table", "recovery_human_changes_state"}, {"table", "recovery_human_membership_generations"}, {"function", "guard_recovery_human_changes_state"}} {
		t.Run(item.kind+"/"+item.name, func(t *testing.T) {
			qualified := pgx.Identifier{"public", item.name}.Sanitize()
			create := "CREATE TABLE " + qualified + "(marker boolean)"
			drop := "DROP TABLE " + qualified
			if item.kind == "function" {
				create = "CREATE FUNCTION " + qualified + "(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'"
				drop = "DROP FUNCTION " + qualified + "(integer)"
			}
			if _, err := p.admin.Exec(ctx, create); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := p.admin.Exec(ctx, drop); err != nil {
					t.Error(err)
				}
			}()
			pool, err := OpenRuntimeDatabase(ctx, config)
			if pool != nil {
				pool.Close()
			}
			if pool != nil || !errors.Is(err, errRecoveryBootProof) {
				t.Error("partial human change application enabled legacy serving", err)
			}
		})
	}
}
