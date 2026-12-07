package app

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recoveryHumanRetirer interface {
	retireHumanPrincipals(context.Context, recoveryJournalReplayCursor, recoveryJournalRecord, string, recoveryJournalFact, string, int) (string, int, int, error)
}

func requireRecoveryHumanRetirer(t *testing.T, target recoveryJournalReplayTarget) recoveryHumanRetirer {
	t.Helper()
	r, ok := target.(recoveryHumanRetirer)
	if !ok {
		t.Fatal("verified obsolete-principal retirement is unavailable")
	}
	return r
}

func recoveryHumanRetireBatch(t *testing.T, base *recoveryJournalPostgresTarget, target recoveryHumanRetirer, cursor recoveryJournalReplayCursor, record recoveryJournalRecord, after string, maximum int) (string, int, int, error) {
	t.Helper()
	digest, err := verifyRecoveryJournalRecord(base.publicKeys[record.SigningKey], record.SigningKey, base.instance, record.Sequence, cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := openRecoveryJournalFact(base.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	return target.retireHumanPrincipals(context.Background(), cursor, record, digest, fact, after, maximum)
}

func recoveryHumanExtraPrincipal(t *testing.T, p *projectionFixture, subject string) string {
	t.Helper()
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var id string
	if err = tx.QueryRow(ctx, `INSERT INTO public.users(subject,email,display_name,username,language,identity_type,realm,pending_invitation_until)
 VALUES($1,$1||'@example.invalid','Historical principal',$1,'fr','local','',now()+interval '1 day') RETURNING id::text`, subject).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,'owner')`, p.org, id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return id
}

func recoveryHumanRetireAll(t *testing.T, base *recoveryJournalPostgresTarget, target recoveryHumanRetirer, cursor recoveryJournalReplayCursor, record recoveryJournalRecord, maximum int) int {
	t.Helper()
	after := ""
	total := 0
	for i := 0; i < 200; i++ {
		next, scanned, retired, err := recoveryHumanRetireBatch(t, base, target, cursor, record, after, maximum)
		if err != nil || scanned > maximum || retired > scanned {
			t.Fatal("invalid retirement batch", scanned, retired, err)
		}
		total += retired
		if scanned == 0 {
			return total
		}
		if next <= after {
			t.Fatal("retirement cursor did not advance")
		}
		after = next
	}
	t.Fatal("retirement did not terminate within fixture bound")
	return 0
}

func TestRecoveryHumanRetirementPreservesHistoricalReferencesAndThenAppliesGenesis(t *testing.T) {
	if _, ok := any(&recoveryHumanPostgresTarget{}).(recoveryHumanRetirer); !ok {
		t.Fatal("verified obsolete-principal retirement is unavailable")
	}
	p, store, base, target, cursor, record, graph := recoveryHumanRestoreFixture(t, 0)
	retire := requireRecoveryHumanRetirer(t, target)
	ctx := context.Background()
	id := recoveryHumanExtraPrincipal(t, p, "synthetic-obsolete-history")
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var exception string
	if err = tx.QueryRow(ctx, `INSERT INTO public.ai_governance_exceptions(organization_id,device_id,rule_id,policy_revision,reason,approved_by,expires_at)
 VALUES($1,$2,'synthetic-rule',1,'Historical approval',$3,now()+interval '1 day') RETURNING id::text`, p.org, p.device, id).Scan(&exception); err != nil {
		t.Fatal(err)
	}
	child, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = child.Exec(ctx, `DELETE FROM public.memberships WHERE user_id=$1`, id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = child.Exec(ctx, `DELETE FROM public.users WHERE id=$1`, id)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23503" {
		t.Fatal("fixture lacks retained historical FK", err)
	}
	if err = child.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := recoveryHumanRetireAll(t, base, retire, cursor, record, 2); got != 1 {
		t.Fatal("wrong retirement count", got)
	}
	var scrubbed bool
	if err = p.admin.QueryRow(ctx, `SELECT recovery_retired AND realm='' AND subject LIKE 'retired:%' AND email='' AND display_name='' AND username='' AND language='' AND identity_type='local' AND pending_invitation_until IS NULL FROM public.users WHERE id=$1`, id).Scan(&scrubbed); err != nil || !scrubbed {
		t.Fatal("retired principal retains routing or PII", err)
	}
	var approved string
	if err = p.admin.QueryRow(ctx, `SELECT approved_by::text FROM public.ai_governance_exceptions WHERE organization_id=$1 AND id=$2 AND reason='Historical approval' AND policy_revision=1`, p.org, exception).Scan(&approved); err != nil || approved != id {
		t.Fatal("retirement damaged historical reference", err)
	}
	expected, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, recoveryHumanRestoreGraphBytes(t, store, base.boot)) {
		t.Fatal("retired principal leaked into active graph")
	}
	recoveryHumanRestoreState(t, base, cursor, 0)
	if err = recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal("retired history prevented exact genesis", err)
	}
	if !bytes.Equal(expected, recoveryHumanRestoreGraphBytes(t, store, base.boot)) {
		t.Fatal("genesis changed signed authority")
	}
	t.Log("HUMAN-RETIREMENT history_preserved=true pii_removed=true exact_genesis=true blocked=true")
}

func TestRecoveryHumanRetirementRuntimeCannotReactivateOrAuthenticateRetiredPrincipal(t *testing.T) {
	if _, ok := any(&recoveryHumanPostgresTarget{}).(recoveryHumanRetirer); !ok {
		t.Fatal("verified obsolete-principal retirement is unavailable")
	}
	p, _, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	id := recoveryHumanExtraPrincipal(t, p, "synthetic-obsolete-auth")
	secret := apiKeyPrefix + randomToken()
	opaque := randomToken()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.api_keys(organization_id,user_id,name,secret_hash,permissions,expires_at) VALUES($1,$2,'Synthetic retired key',$3,ARRAY['events.read'],now()+interval '1 day');
 INSERT INTO public.sessions(token_hash,user_id,organization_id,csrf_token,encrypted_tokens,mfa,expires_at,identity_expires_at) VALUES($4,$2,$1,'synthetic-csrf','synthetic',true,now()+interval '1 day',now()+interval '1 day')`, pgx.QueryExecModeSimpleProtocol, p.org, id, hash(secret), hash(opaque)); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/api/session", nil)
	request.Header.Set("Authorization", "Bearer "+secret)
	if tx, _, err := p.a.apiKeyTx(request); err != nil || tx == nil {
		t.Fatal("fixture API key never authenticated", err)
	} else {
		rollbackReadmodelWork(tx)
	}
	if s, err := p.a.loadSession(request, opaque); err != nil || s == nil {
		t.Fatal("fixture session never authenticated", err)
	}
	if got := recoveryHumanRetireAll(t, base, requireRecoveryHumanRetirer(t, target), cursor, record, 3); got != 1 {
		t.Fatal(got)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for _, sql := range []string{`UPDATE public.users SET recovery_retired=false WHERE id=$1`, `UPDATE public.users SET display_name='reactivated' WHERE id=$1`, `DELETE FROM public.users WHERE id=$1`, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES(current_setting('milvago.organization_id')::uuid,$1,'owner')`} {
		child, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = child.Exec(ctx, sql, id)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Fatal("runtime reactivated retired authority", sql, err)
		}
		if err = child.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var fresh string
	var inactive bool
	if err = tx.QueryRow(ctx, `INSERT INTO public.users(subject,email,display_name,recovery_retired) VALUES('synthetic-obsolete-auth','fresh@example.invalid','Fresh principal',true) RETURNING id::text,recovery_retired`).Scan(&fresh, &inactive); err != nil || fresh == id || inactive {
		t.Fatal("retirement prevents fresh identity or accepts forged retirement", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,'owner')`, p.org, fresh); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _, err := p.a.apiKeyTx(request); err == nil || got != nil {
		if got != nil {
			rollbackReadmodelWork(got)
		}
		t.Fatal("retired API key still authenticates", err)
	}
	if got, err := p.a.loadSession(request, opaque); err == nil || got != nil {
		t.Fatal("retired cookie still authenticates", err)
	}
	var live bool
	if err = p.admin.QueryRow(ctx, `SELECT revoked_at IS NULL AND expires_at>now() FROM public.api_keys WHERE secret_hash=$1`, hash(secret)).Scan(&live); err != nil || !live {
		t.Fatal("test did not exercise an otherwise live credential", err)
	}
	t.Log("HUMAN-RETIREMENT runtime_reactivation_denied=true live_credentials_denied=true fresh_identity_distinct=true")
}

func TestRecoveryHumanRetirementBoundsResumesAndRollsBackWithoutCheckpointAdvance(t *testing.T) {
	if _, ok := any(&recoveryHumanPostgresTarget{}).(recoveryHumanRetirer); !ok {
		t.Fatal("verified obsolete-principal retirement is unavailable")
	}
	p, store, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	retire := requireRecoveryHumanRetirer(t, target)
	for i := 0; i < 17; i++ {
		recoveryHumanExtraPrincipal(t, p, "synthetic-obsolete-"+time.Unix(int64(i), 0).Format("150405"))
	}
	before := recoveryHumanRestoreGraphBytes(t, store, base.boot)
	for _, maximum := range []int{0, 129} {
		if _, _, _, err := recoveryHumanRetireBatch(t, base, retire, cursor, record, "", maximum); err == nil {
			t.Fatal("unbounded retirement accepted")
		}
	}
	if _, _, _, err := recoveryHumanRetireBatch(t, base, retire, cursor, record, "not-a-uuid", 3); err == nil {
		t.Fatal("invalid cursor accepted")
	}
	digest, err := verifyRecoveryJournalRecord(base.publicKeys[record.SigningKey], record.SigningKey, base.instance, record.Sequence, cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := openRecoveryJournalFact(base.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = retire.retireHumanPrincipals(ctx, cursor, record, "invalid", fact, "", 128); err == nil {
		t.Fatal("unauthenticated absence accepted")
	}
	wrong := fact
	wrong.Organization = "11111111-1111-4111-8111-111111111111"
	if _, _, _, err = retire.retireHumanPrincipals(ctx, cursor, record, digest, wrong, "", 128); err == nil {
		t.Fatal("substituted plaintext accepted")
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.users ADD CONSTRAINT synthetic_retirement_fault CHECK(NOT recovery_retired)`); err != nil {
		t.Fatal(err)
	}
	if _, scanned, retired, err := recoveryHumanRetireBatch(t, base, retire, cursor, record, "", 128); err == nil || scanned != 0 || retired != 0 {
		t.Fatal("failed retirement acknowledged or committed", err)
	}
	if !bytes.Equal(before, recoveryHumanRestoreGraphBytes(t, store, base.boot)) {
		t.Fatal("failed retirement changed graph or memberships")
	}
	tx := mustRecoveryCheckpointTransaction(t, base)
	var guard bool
	if err = tx.QueryRow(ctx, `SELECT tgenabled='A' FROM pg_catalog.pg_trigger WHERE tgrelid='public.users'::regclass AND tgname='human_principal_retirement'`).Scan(&guard); err != nil || !guard {
		t.Fatal("failed retirement left guard disabled", err)
	}
	rollbackReadmodelWork(tx)
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.users DROP CONSTRAINT synthetic_retirement_fault`); err != nil {
		t.Fatal(err)
	}
	if _, n, r, err := recoveryHumanRetireBatch(t, base, retire, cursor, record, "ffffffff-ffff-8fff-bfff-ffffffffffff", 3); err != nil || n != 0 || r != 0 {
		t.Fatal("suffix scan failed", err)
	}
	if err = recoveryHumanRestoreApply(t, base, target, cursor, record); !errors.Is(err, errRecoveryHumanRetirementPending) {
		t.Fatal("skipped cursor bypassed full scope check", err)
	}
	if got := recoveryHumanRetireAll(t, base, retire, cursor, record, 3); got != 17 {
		t.Fatal("resume lost principals", got)
	}
	recoveryHumanRestoreState(t, base, cursor, 0)
	if err = recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryHumanRetirementMigrationAndAdmissionRefuseDamagedGuardsWithoutRepair(t *testing.T) {
	if _, ok := any(&recoveryHumanPostgresTarget{}).(recoveryHumanRetirer); !ok {
		t.Fatal("verified obsolete-principal retirement is unavailable")
	}
	p, _, _, _, _, _, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	migration, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(migration)
	var before string
	fingerprint := `SELECT md5(string_agg(u.id::text||':'||u.subject||':'||m.recovery_generation::text,',' ORDER BY u.id)) FROM public.users u JOIN public.memberships m ON m.user_id=u.id WHERE m.organization_id=$1`
	if err = migration.QueryRow(ctx, fingerprint, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err = migration.Exec(ctx, `DROP TRIGGER human_principal_retirement ON public.users;
 DROP TRIGGER membership_active_principal ON public.memberships;
 DROP FUNCTION public.protect_human_principal_retirement(); DROP FUNCTION public.require_active_membership_principal();
 DROP INDEX public.users_active_recovery_lookup; ALTER TABLE public.users DROP COLUMN recovery_retired`); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		if err = applyBaseDatabaseSchema(ctx, migration, p.a.config); err != nil {
			t.Fatal("keyless retirement migration failed", pass, err)
		}
		var after string
		if err = migration.QueryRow(ctx, fingerprint, p.org).Scan(&after); err != nil || after != before {
			t.Fatal("retirement migration changed historical identity", err)
		}
		var active bool
		if err = migration.QueryRow(ctx, `SELECT bool_and(NOT recovery_retired) FROM public.users`).Scan(&active); err != nil || !active {
			t.Fatal("migration retired existing accounts", err)
		}
	}
	if err = migration.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err != nil {
		t.Fatal("valid admission refused", err)
	}
	for _, sql := range []string{`ALTER TABLE public.users DISABLE TRIGGER human_principal_retirement`, `ALTER TABLE public.memberships DISABLE TRIGGER membership_active_principal`} {
		if _, err := p.admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
		if err := requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err == nil {
			t.Fatal("damaged retirement guard admitted runtime")
		}
		attempt, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = applyBaseDatabaseSchema(ctx, attempt, p.a.config); err == nil {
			t.Fatal("migration silently repaired damaged retirement guard")
		}
		rollbackReadmodelWork(attempt)
		repair := `ALTER TABLE public.users ENABLE ALWAYS TRIGGER human_principal_retirement; ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_active_principal`
		if _, err := p.admin.Exec(ctx, repair); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.users ALTER COLUMN recovery_retired SET DEFAULT true`); err != nil {
		t.Fatal(err)
	}
	if err := requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err == nil {
		t.Fatal("forged retirement default admitted")
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.users ALTER COLUMN recovery_retired SET DEFAULT false`); err != nil {
		t.Fatal(err)
	}
	if err := requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `DROP INDEX public.users_active_recovery_lookup;CREATE INDEX users_active_recovery_lookup ON public.users(email) WHERE NOT recovery_retired`); err != nil {
		t.Fatal(err)
	}
	if err = requireRuntimeHumanPrincipalNamespace(ctx, p.a.db); err == nil {
		t.Fatal("incompatible partial index admitted")
	}
	if _, err = p.admin.Exec(ctx, `DROP INDEX public.users_active_recovery_lookup;CREATE INDEX users_active_recovery_lookup ON public.users(id) WHERE NOT recovery_retired`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `ALTER TABLE public.users DISABLE TRIGGER human_principal_retirement`); err == nil {
		t.Fatal("runtime obtained retirement DDL authority")
	}
}
