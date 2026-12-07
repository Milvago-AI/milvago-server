package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalBootstrapFullSchemaReplayWithConversationsAndInventory(t *testing.T) {
	p := newProjectionFixture(t)
	prepareHistoricalBootstrapSources(t, p)
	c := historicalBootstrapFixtureConfig(p)
	c.HistoricalConversations, c.HistoricalInventory = true, true
	c.ProjectorRole = "milvago_projector"
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if err := initializeHistoricalBootstrap(ctx, p.admin, c); err != nil {
		t.Fatal("combined historical families before schema replay", err)
	}
	snapshot := func() map[string]json.RawMessage {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		relations, err := historicalJobCatalog(ctx, tx, "public")
		if err != nil {
			t.Fatal(err)
		}
		var result []map[string]json.RawMessage
		if err := json.Unmarshal(relations, &result); err != nil {
			t.Fatal(err)
		}
		values := map[string]json.RawMessage{}
		for _, row := range result {
			var name string
			if err := json.Unmarshal(row["table"], &name); err != nil {
				t.Fatal(err)
			}
			for field, value := range row {
				values[name+"."+field] = value
			}
		}
		var metadata []byte
		if err := tx.QueryRow(ctx, `SELECT jsonb_build_object(
 'tables',(SELECT jsonb_agg(jsonb_build_array(relname,relowner,relacl::text) ORDER BY relname) FROM pg_class WHERE relnamespace='public'::regnamespace AND relname IN('historical_budget','historical_tenants','historical_jobs','historical_pages')),
 'functions',(SELECT jsonb_agg(jsonb_build_array(proname,proacl::text,proconfig,encode(sha256(convert_to(prosrc,'UTF8')),'hex')) ORDER BY proname) FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname IN('historical_job_actor','prepare_historical_job','historical_job_status','historical_job_page','cancel_historical_job','invalidate_historical_jobs_for_erasure')))`).Scan(&metadata); err != nil {
			t.Fatal(err)
		}
		values["private_metadata"] = metadata
		return values
	}
	before := snapshot()
	// This regression exercises every migration with a one-month calendar. The
	// full 1095-day CLI runs in its own disposable runtime qualification: dropping
	// that many partitions between unrelated fixtures can exhaust lock slots.
	pool, err := openDatabase(ctx, c, 31)
	if err == nil {
		pool.Close()
	} else {
		for key, value := range snapshot() {
			if !bytes.Equal(before[key], value) {
				t.Logf("schema replay changed %s: before=%s after=%s", key, before[key], value)
			}
		}
		tx, e := p.admin.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		for name, check := range map[string]func(context.Context, pgx.Tx) error{"owner": historicalJobOwner, "private catalog": historicalJobPrivateCatalog, "base API": validateHistoricalJobAPI} {
			t.Log("root check", name, check(ctx, tx))
		}
		tx.Rollback(ctx)
		// Keep the original replay failure while identifying which unchanged
		// storage initializer rejects the committed database. No guard is bypassed.
		for _, stage := range []struct {
			name string
			open func() error
		}{
			{"jobs", func() error { _, e := initializeHistoricalJobs(ctx, p.admin, *c.historicalLimits); return e }},
			{"job API", func() error { return initializeHistoricalJobAPI(ctx, p.admin, c.RuntimeRole) }},
			{"authority", func() error { return initializeHistoricalAuthority(ctx, p.admin) }},
			{"conversations", func() error { return initializeHistoricalConversations(ctx, p.admin, c.RuntimeRole) }},
			{"inventory web", func() error { return initializeHistoricalInventoryWebParts(ctx, p.admin, c.RuntimeRole) }},
			{"inventory native", func() error { return initializeHistoricalInventoryNativeParts(ctx, p.admin, c.RuntimeRole) }},
			{"inventory API", func() error { return initializeHistoricalInventorySourceEntry(ctx, p.admin, c.RuntimeRole) }},
		} {
			if e := stage.open(); e != nil {
				t.Log("replay rejected at", stage.name, e)
			}
		}
		t.Fatal("full schema replay rejected existing historical storage", err)
	}
	if err := initializeHistoricalBootstrap(ctx, p.admin, c); err != nil {
		t.Fatal("combined historical families after schema replay", err)
	}
	for key, value := range snapshot() {
		if !bytes.Equal(before[key], value) {
			t.Fatal("full schema replay changed private historical metadata", key)
		}
	}
	t.Log("historical full schema replay preserves Conversations and Inventory private storage; calendar_days=31")
}
