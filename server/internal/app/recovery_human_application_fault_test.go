package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRecoveryHumanApplicationNewBootDuringRPCRefusesOldControllerAndResumesPending(t *testing.T) {
	f, api := newHumanApplicationFixture(t)
	ctx := context.Background()
	record, digest, fact := stageHumanApplication(t, f)
	client := *f.store.client
	httpClient := *client.http
	client.http = &httpClient
	calls := 0
	next := *f.base
	next.boot = strings.Repeat("9", 32)
	httpClient.Transport = acceptanceTransport{f.store.client.http.Transport, func() error {
		calls++
		if f.p.admin.Stat().AcquiredConns() != 0 {
			return errors.New("application connection remained borrowed during TLS")
		}
		_, err := next.beginRecovery(ctx)
		return err
	}}
	f.base.setCurrentJournalSource(&client)
	if err := api.applyHumanAuthority(ctx, f.cursor, record, digest, fact); err == nil || calls != 1 {
		t.Fatal("old controller applied through a concurrent new boot", calls, err)
	}
	var pending, boot string
	var outcomes int
	if err := f.p.admin.QueryRow(ctx, `SELECT pending_event,pending_boot,(SELECT count(*) FROM public.recovery_human_authority_outcomes) FROM public.recovery_human_authority_state WHERE singleton`).Scan(&pending, &boot, &outcomes); err != nil || pending != record.Envelope.EventID || boot != f.base.boot || outcomes != 0 {
		t.Fatal("boot change destroyed or completed the pending decision", err)
	}
	next.setCurrentJournalSource(f.store.client)
	f.base = &next
	if err := requireHumanApplication(t, &next).applyHumanAuthority(ctx, f.cursor, record, digest, fact); err != nil {
		t.Fatal("new blocked boot could not resume the original accepted decision", err)
	}
}

func TestRecoveryHumanApplicationFinalDurabilityFailureRollsBackAllState(t *testing.T) {
	for _, operation := range []string{"wal", "commit"} {
		t.Run(operation, func(t *testing.T) {
			f, api := newHumanApplicationFixture(t)
			record, digest, fact := stageHumanApplication(t, f)
			before := humanApplicationState(t, f)
			original := f.base.pool
			cfg := original.Config()
			tracer := &conditionalDecisionCancel{operation: operation}
			cfg.ConnConfig.Tracer = tracer
			pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			f.base.pool = pool
			if err = api.applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err == nil || tracer.calls.Load() != 1 {
				t.Fatal("uncertain final durability acknowledged the pending application", err, tracer.calls.Load())
			}
			f.base.pool = original
			if humanApplicationState(t, f) != before {
				t.Fatal("failed application retained graph, permit, outcome or cursor changes")
			}
			if err = api.applyHumanAuthority(context.Background(), f.cursor, record, digest, fact); err != nil {
				t.Fatal("exact accepted decision failed after rollback", err)
			}
		})
	}
}

func TestRecoveryHumanApplicationRejectsUnknownGuardsAndPrivilegesWithoutRepair(t *testing.T) {
	for _, mode := range []string{"deferred-guard", "owner-body", "runtime-grant"} {
		t.Run(mode, func(t *testing.T) {
			f, api := newHumanApplicationFixture(t)
			ctx := context.Background()
			record, digest, fact := stageHumanApplication(t, f)
			before := humanApplicationState(t, f)
			var restore string
			switch mode {
			case "deferred-guard":
				if _, err := f.p.admin.Exec(ctx, `ALTER TABLE public.recovery_human_authority_application DISABLE TRIGGER human_application_must_finish`); err != nil {
					t.Fatal(err)
				}
				restore = `ALTER TABLE public.recovery_human_authority_application ENABLE ALWAYS TRIGGER human_application_must_finish`
			case "owner-body":
				if err := f.p.admin.QueryRow(ctx, `SELECT pg_get_functiondef('public.guard_recovery_human_application()'::regprocedure)`).Scan(&restore); err != nil {
					t.Fatal(err)
				}
				if _, err := f.p.admin.Exec(ctx, `CREATE OR REPLACE FUNCTION public.guard_recovery_human_application() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'`); err != nil {
					t.Fatal(err)
				}
			case "runtime-grant":
				role := pgx.Identifier{f.p.a.config.RuntimeRole}.Sanitize()
				if _, err := f.p.admin.Exec(ctx, `GRANT SELECT ON public.recovery_human_authority_application TO `+role); err != nil {
					t.Fatal(err)
				}
				restore = `REVOKE SELECT ON public.recovery_human_authority_application FROM ` + role
			}
			if err := api.applyHumanAuthority(ctx, f.cursor, record, digest, fact); err == nil {
				t.Fatal("incompatible application contract was accepted")
			}
			if err := api.initializeHumanApplication(ctx); err == nil {
				t.Fatal("unknown contract was automatically repaired")
			}
			if humanApplicationState(t, f) != before {
				t.Fatal("contract refusal changed application state")
			}
			if _, err := f.p.admin.Exec(ctx, restore); err != nil {
				t.Fatal(err)
			}
			if err := api.applyHumanAuthority(ctx, f.cursor, record, digest, fact); err != nil {
				t.Fatal("verified restored contract cannot apply the original decision", err)
			}
		})
	}
}

func TestRecoveryHumanApplicationPartialObjectsRefuseLegacyServing(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	config := Config{Role: RoleAPI, RuntimeRole: p.a.config.RuntimeRole, DatabaseURL: p.a.config.DatabaseURL}
	for _, item := range []struct{ kind, name string }{{"table", "recovery_human_authority_application"}, {"function", "guard_recovery_human_application"}, {"function", "finish_recovery_human_application"}} {
		t.Run(item.name, func(t *testing.T) {
			name := pgx.Identifier{"public", item.name}.Sanitize()
			create := `CREATE TABLE ` + name + `(marker boolean)`
			drop := `DROP TABLE ` + name
			if item.kind == "function" {
				create = `CREATE FUNCTION ` + name + `(integer) RETURNS boolean LANGUAGE sql AS 'SELECT true'`
				drop = `DROP FUNCTION ` + name + `(integer)`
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
				t.Fatal("partial human application enabled ordinary serving", err)
			}
		})
	}
}
