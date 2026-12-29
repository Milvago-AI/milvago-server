package app

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRecoveryCheckpointInvalidatesOnlyRestoredHumanCredentialsBeforeRelease(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	sessionHash := hash(p.sessions["owner"].Value)
	if _, err = tx.Exec(ctx, `INSERT INTO public.trusted_login_devices(token_hash,user_id,realm,credential_hash,expires_at)
 VALUES(sha256('synthetic-trusted'::bytea),$1,'synthetic',sha256('synthetic-fingerprint'::bytea),now()+interval '1 day')`, p.user); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.mobile_sessions(user_id,name,mfa,credential_hash,code_challenge,family_hash,expires_at)
 VALUES($1,'Synthetic phone',false,sha256('synthetic-fingerprint'::bytea),'synthetic',sha256('synthetic-family'::bytea),now()+interval '1 day')`, p.user); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.login_attempts(state_hash,binding_hash,verifier,nonce,expires_at)
 VALUES(sha256('synthetic-attempt'::bytea),sha256('synthetic-binding'::bytea),'synthetic','synthetic',now()+interval '1 day');
 INSERT INTO public.setup_sessions(id_hash,csrf,expires_at)
 VALUES(sha256('synthetic-setup'::bytea),'synthetic',now()+interval '1 day')`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at)
 VALUES($1,$2,$3,$4,1,now()+interval '1 hour')`, p.org, sessionHash, p.user, p.subject); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	read := func() [6]int {
		t.Helper()
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		var result [6]int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.sessions),
 (SELECT count(*) FROM public.trusted_login_devices),(SELECT count(*) FROM public.login_attempts),
 (SELECT count(*) FROM public.setup_sessions),(SELECT count(*) FROM public.identity_reveals),
 (SELECT count(*) FROM public.mobile_sessions)`).
			Scan(&result[0], &result[1], &result[2], &result[3], &result[4], &result[5]); err != nil {
			t.Fatal(err)
		}
		return result
	}
	original := read()
	for _, count := range original {
		if count < 1 {
			t.Fatal("fixture did not contain each kind of stale credential", original)
		}
	}
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sign := func() recoveryJournalHead {
		t.Helper()
		head, err := signRecoveryJournalHead(private, target.signingKey, target.instance,
			cursor.Sequence, cursor.Hash, strings.Repeat("b", 64), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	target.applyFact = applyRecoveryJournalCredentialRevocation
	if err = target.finishRecovery(ctx, cursor, sign()); err == nil || read() != original {
		t.Fatal("restore invalidated credentials before obtaining current identity", err)
	}
	target.identity = func(context.Context) error { return nil } // A synthetic boundary, not a live Keycloak attestation.
	if err = target.reconcileCurrentIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE TABLE public.synthetic_unrelated_session_dependency(
 session_hash bytea REFERENCES public.sessions(token_hash))`); err != nil {
		t.Fatal(err)
	}
	if err = target.finishRecovery(ctx, cursor, sign()); err == nil || read() != original {
		t.Fatal("restore released traffic or mutated data with an unexpected dependency", err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TABLE public.synthetic_unrelated_session_dependency`); err != nil {
		t.Fatal(err)
	}
	if err = target.reconcileCurrentIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if err = target.finishRecovery(ctx, cursor, sign()); err != nil {
		t.Fatal("verified restore could not invalidate the six named transient tables", err)
	}
	if got := read(); got != ([6]int{}) {
		t.Fatal("restore reopened with stale human credentials", got)
	}
	if recoveryJournalFixtureDeviceStatus(t, p) != "approved" {
		t.Fatal("human credential invalidation changed an unrelated endpoint credential")
	}
	if _, err = target.beginRecovery(ctx); err == nil {
		t.Fatal("already released boot could close again and repeat credential invalidation")
	}
}
