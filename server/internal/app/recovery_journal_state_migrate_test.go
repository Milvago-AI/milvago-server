package app

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
)

func recoveryStateMigrationFixtureConfig(t *testing.T, p *projectionFixture) Config {
	t.Helper()
	address, err := url.Parse(os.Getenv("TEST_MIGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config().ConnConfig
	address.User, address.Path = url.UserPassword(cfg.User, cfg.Password), "/"+cfg.Database
	t.Setenv("RECOVERY_JOURNAL_INSTANCE", strings.Repeat("1", 32))
	for _, key := range []string{"RECOVERY_JOURNAL_SIGNING_SEED_FILE", "RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", "CONTENT_KEYS", "SESSION_KEY", "POLICY_SIGNING_KEY", "OIDC_CLIENT_SECRET"} {
		t.Setenv(key, "unavailable-and-not-required")
	}
	return Config{Role: RoleRecoveryStateMigrate, MigrationURL: address.String(), RuntimeRole: p.a.config.RuntimeRole}
}

func TestRecoveryJournalStateMigrationConfigLoadsOnlyDedicatedOwnerConnection(t *testing.T) {
	t.Setenv("MILVAGO_ROLE", RoleRecoveryStateMigrate)
	t.Setenv("EDITION", Edition)
	t.Setenv("RECOVERY_STATE_MIGRATION_DATABASE_URL", "postgres://synthetic-owner@127.0.0.1/synthetic")
	t.Setenv("RECOVERY_STATE_MIGRATION_DATABASE_URL_FILE", "")
	for _, key := range []string{"DATABASE_URL", "MIGRATION_DATABASE_URL", "CONTENT_KEYS", "SESSION_KEY", "POLICY_SIGNING_KEY", "OIDC_ISSUER", "OIDC_CLIENT_SECRET"} {
		t.Setenv(key, "invalid-unrelated-app-setting")
	}
	c, err := LoadConfig()
	if err != nil || c.ProcessRole() != RoleRecoveryStateMigrate || c.MigrationURL == "" || c.DatabaseURL != "" || c.ServesAPI() || c.RunsMigrations() || c.Issuer != "" || c.ClientSecret != "" || c.SessionCipher != nil || len(c.ContentKeys) != 0 || len(c.SigningKey) != 0 || c.Listen != "" {
		t.Fatal("recovery state job loaded unrelated authority", err)
	}
	if err := validateProcessRole(c.ProcessRole()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECOVERY_STATE_MIGRATION_DATABASE_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("recovery migration fell back to application credentials")
	}
}

func TestRecoveryJournalStateMigrationFreshInstallIsKeylessAndDoesNotOpenTraffic(t *testing.T) {
	p := newProjectionFixture(t)
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.prepare_recovery_journal_intent(uuid,text,text,bytea),public.recovery_journal_intent_status(uuid,text,text),public.recovery_journal_retention_floor(uuid,text,text),public.require_recovery_intent_producer_context(uuid,text);
 DROP TABLE IF EXISTS public.recovery_journal_profile_rejections; DROP FUNCTION IF EXISTS public.require_recovery_profile_rejection();
 DROP TABLE IF EXISTS public.recovery_journal_intents;
 DROP FUNCTION IF EXISTS public.require_recovery_journal_intent_immutability();
 DROP TABLE IF EXISTS public.recovery_membership_binding; DROP FUNCTION IF EXISTS public.refuse_recovery_membership_binding_change();
 DROP TABLE IF EXISTS public.recovery_journal_checkpoint`); err != nil {
			t.Error(err)
		}
	})
	pool, _ := newRestrictedRecoverySenderPrincipal(t, p, false)
	c := recoveryStateMigrationFixtureConfig(t, p)
	for range 2 {
		if err := RunRecoveryStateMigration(context.Background(), c); err != nil {
			t.Fatal("fresh recovery state job did not initialize or resume", err)
		}
	}
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, strings.Repeat("1", 32)); err != nil {
		t.Fatal(err)
	}
	var blocked bool
	var sequence uint64
	if err := tx.QueryRow(ctx, `SELECT blocked,sequence FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&blocked, &sequence); err != nil || !blocked || sequence != 0 {
		t.Fatal("state migration falsely certified recovery completion", blocked, sequence, err)
	}
	rollbackReadmodelWork(tx)
	if _, err := pool.Exec(ctx, `SELECT * FROM public.users`); err == nil {
		t.Fatal("fresh migration gave the sender application identities")
	}
	var producerReady bool
	if err := p.admin.QueryRow(ctx, `SELECT has_function_privilege($1,'public.prepare_recovery_journal_intent(uuid,text,text,bytea)','EXECUTE')
 AND has_function_privilege($1,'public.recovery_journal_intent_status(uuid,text,text)','EXECUTE')
 AND has_function_privilege($1,'public.recovery_journal_retention_floor(uuid,text,text)','EXECUTE')
 AND NOT has_function_privilege($1,'public.require_recovery_intent_producer_context(uuid,text)','EXECUTE')`, p.a.config.RuntimeRole).Scan(&producerReady); err != nil || !producerReady {
		t.Fatal("fresh migration did not install the narrow producer entries", err)
	}
}

func TestRecoveryJournalStateMigrationResumesMissingIndexWithoutChangingPendingCiphertext(t *testing.T) {
	p, store, _, fact := newRecoveryJournalIntentFixture(t, false)
	t.Cleanup(func() {
		_, err := p.admin.Exec(context.Background(), `DROP FUNCTION IF EXISTS public.prepare_recovery_journal_intent(uuid,text,text,bytea),public.recovery_journal_intent_status(uuid,text,text),public.recovery_journal_retention_floor(uuid,text,text),public.require_recovery_intent_producer_context(uuid,text)`)
		if err != nil {
			t.Error(err)
		}
	})
	_, _ = newRestrictedRecoverySenderFixture(t, p)
	ctx := context.Background()
	id := strings.Repeat("2", 32)
	original, err := store.stage(ctx, id, "revoke_identity", fact)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.recovery_journal_intents_pending`); err != nil {
		t.Fatal(err)
	}
	c := recoveryStateMigrationFixtureConfig(t, p)
	for range 2 {
		if err := RunRecoveryStateMigration(ctx, c); err != nil {
			t.Fatal("recovery job did not resume its online index and privilege preparation", err)
		}
	}
	retried, err := store.stage(ctx, id, "revoke_identity", fact)
	if err != nil || !bytes.Equal(original.Ciphertext, retried.Ciphertext) {
		t.Fatal("resumable state migration changed a pending encrypted decision", err)
	}
	creator := &recoveryJournalIntentCreator{instance: store.instance, keyID: store.keyID, keys: store.decryptionKeys, publicKeys: store.client.publicKeys}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	fromRuntime, err := creator.stage(ctx, tx, p.org, id, "revoke_identity", fact)
	if err != nil || !bytes.Equal(original.Ciphertext, fromRuntime.Ciphertext) {
		t.Fatal("upgraded producer did not share the same durable intent as storage", err)
	}
}
