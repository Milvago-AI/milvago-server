package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func seedFencedRetirementEvent(t *testing.T, p *projectionFixture, day time.Time) {
	t.Helper()
	if err := prepareFactStorageDay(context.Background(), p.admin, "events", day); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.events(organization_id,device_id,id,occurred_at,provider,action,source,characters,labels)
 VALUES($1,$2,'d8100000-0000-4000-8000-000000000001',$3,'synthetic-retirement.invalid','observed','browser',1,'[]')`, p.org, p.device, day.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestPartitionRetirementNamespaceQueuesCredentialsWithoutPrivacyOrSourcePins(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	seedFencedRetirementEvent(t, p, day)
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY public.devices IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	type result struct {
		done bool
		err  error
	}
	completed := make(chan result, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		done, err := retireFactGroupDay(ctx, p.admin, "events", day, time.Now().UTC().AddDate(0, 0, -1095))
		completed <- result{done, err}
	}()
	defer func() {
		rollbackReadmodelWork(holder)
		cancel()
		select {
		case <-finished:
		case <-time.After(7 * time.Second):
			t.Error("retirement did not release its owned background transaction")
		}
	}()
	var pid uint32
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		err = holder.QueryRow(ctx, `SELECT pid FROM pg_locks WHERE relation='public.devices'::regclass AND locktype='relation' AND mode='AccessExclusiveLock' AND NOT granted LIMIT 1`).Scan(&pid)
		if err == nil {
			break
		}
		if err != pgx.ErrNoRows {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("fixture did not observe the actual credential-table fence")
	}
	var pins int
	var exclusive bool
	if err = holder.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=$1 AND l.granted AND l.locktype='relation' AND c.relnamespace='public'::regnamespace),
 pg_try_advisory_xact_lock(hashtextextended('milvago-barrier:'||$2::text,0))`, pid, p.org).Scan(&pins, &exclusive); err != nil || pins != 0 || !exclusive {
		t.Fatal("retirement queued AX behind an API while retaining public/privacy pins", pins, exclusive, err)
	}
	rollbackReadmodelWork(holder)
	select {
	case result := <-completed:
		if result.err != nil || !result.done {
			t.Fatal("retirement did not resume after the earlier request finished", result.done, result.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestPartitionRetirementNamespaceDeclinesBusySourceAndReleasesCredentialFence(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	seedFencedRetirementEvent(t, p, day)
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY public.events IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "events", day, time.Now().UTC().AddDate(0, 0, -1095)); err != nil || done {
		t.Fatal("retirement waited on an earlier source reader while holding credentials", done, err)
	}
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY public.devices IN ACCESS SHARE MODE NOWAIT`); err != nil {
		t.Fatal("deferred retirement leaked its credential fence", err)
	}
	rollbackReadmodelWork(holder)
	if done, err := retireFactGroupDay(ctx, p.admin, "events", day, time.Now().UTC().AddDate(0, 0, -1095)); err != nil || !done {
		t.Fatal("deferred source retirement could not resume", done, err)
	}
}

func TestPartitionRetirementNamespaceKeepsEachNativeFamilyAtomic(t *testing.T) {
	for _, table := range []string{"events", "discovery_events", "detector_health", "dlp_decisions", "audit"} {
		t.Run(table, func(t *testing.T) {
			p := newProjectionFixture(t)
			ctx := context.Background()
			day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1150)
			if table == "audit" {
				day = time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, time.UTC)
				tx, err := temporalTx(ctx, p.admin)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(tx)
				if err = createAuditMonth(ctx, tx, "public.audit", day); err != nil {
					t.Fatal(err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			} else if table == "discovery_events" {
				if err := prepareTemporalDay(ctx, p.admin, day); err != nil {
					t.Fatal(err)
				}
			} else {
				for _, relation := range []string{table} {
					if err := prepareFactStorageDay(ctx, p.admin, relation, day); err != nil {
						t.Fatal(err)
					}
				}
				if table == "detector_health" {
					if err := prepareFactStorageDay(ctx, p.admin, "detector_candidate_observations", day); err != nil {
						t.Fatal(err)
					}
				}
			}
			var query string
			switch table {
			case "events":
				seedFencedRetirementEvent(t, p, day)
			case "discovery_events":
				query = `INSERT INTO public.discovery_events(organization_id,device_id,scope,entity_id,kind,occurred_at) VALUES($1,$2,'endpoint','synthetic/fenced','identified',$3)`
			case "detector_health":
				query = `INSERT INTO public.detector_health(organization_id,device_id,id,payload,received_at) VALUES($1,$2,'d8100000-0000-4000-8000-000000000002','{"candidates":[{"domain":"synthetic-fenced.invalid","count":1}]}',$3)`
			case "dlp_decisions":
				if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
					t.Fatal(err)
				}
				query = `INSERT INTO public.dlp_decisions(organization_id,device_id,id,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at) VALUES($1,$2,'d8100000-0000-4000-8000-000000000003',$3,'browser',repeat('a',64),'observe','unknown','[]',statement_timestamp()+interval '1 day')`
			case "audit":
				query = `INSERT INTO public.audit(organization_id,actor,action,target,occurred_at,details) VALUES($1,'system','synthetic.retirement',$2::text,$3,'{}')`
			}
			if query != "" {
				if _, err := p.admin.Exec(ctx, query, p.org, p.device, day.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			if done, err := retireFactGroupDay(ctx, p.admin, table, day, time.Now().UTC().AddDate(0, 0, -1095)); err != nil || !done {
				t.Fatal("fenced native group did not retire", table, done, err)
			}
			if done, err := retireFactGroupDay(ctx, p.admin, table, day, time.Now().UTC().AddDate(0, 0, -1095)); err != nil || !done {
				t.Fatal("fenced native group was not restartable", table, done, err)
			}
		})
	}
}

func TestPartitionRetirementNamespaceRejectsWrongGroupsAndPartialDates(t *testing.T) {
	day := time.Now().UTC().Truncate(24 * time.Hour)
	for _, input := range []struct {
		table string
		end   time.Time
		group []string
	}{
		{"users", day.Add(24 * time.Hour), []string{"users"}},
		{"events", day.Add(time.Hour), []string{"events"}},
		{"events", day.Add(24 * time.Hour), []string{"dlp_decisions"}},
		{"detector_health", day.Add(24 * time.Hour), []string{"detector_health"}},
	} {
		if _, err := finalizeFactGroupRetirement(context.Background(), nil, input.table, day, input.end, input.group); err == nil {
			t.Fatal("unsafe group/date reached the database")
		}
	}
}

func TestPartitionRetirementNamespaceDrainsAuditReferencesBeforeFinalFence(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	old := time.Now().UTC().AddDate(0, 0, -1150)
	day := time.Date(old.Year(), old.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := day.AddDate(0, 1, 0)
	tx, err := temporalTx(ctx, p.admin)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = createAuditMonth(ctx, tx, "public.audit", day); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target)
 SELECT $1,md5('synthetic-fenced-audit/'||n)::uuid,$2::timestamptz+interval '1 hour','system','synthetic.fenced','fixture' FROM generate_series(1,5001)n`, p.org, day); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.privacy_audit_outbox(organization_id,audit_id,configuration_key)
 SELECT organization_id,id,'synthetic-retirement-key' FROM public.audit WHERE organization_id=$1 AND action='synthetic.fenced'`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 0} {
		if done, err := retireFactGroupDay(ctx, p.admin, "audit", day, time.Now().UTC().AddDate(0, 0, -1095)); err != nil || done {
			t.Fatal("reference cleanup entered the final DDL pass", done, err)
		}
		var references int
		var attached bool
		if err = p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.privacy_audit_outbox WHERE organization_id=$1 AND audit_occurred_at>=$2 AND audit_occurred_at<$3),
 EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($4) AND inhparent='public.audit'::regclass)`, p.org, day, end, "milvago_storage.audit_m"+day.Format("200601")).Scan(&references, &attached); err != nil || references != want || !attached {
			t.Fatal("reference batch exceeded its limit or removed source early", references, attached, err)
		}
	}
	if done, err := retireFactGroupDay(ctx, p.admin, "audit", day, time.Now().UTC().AddDate(0, 0, -1095)); err != nil || !done {
		t.Fatal("fully drained audit month could not retire", done, err)
	}
	var collected int
	if err = p.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'sensitive_outbox')::integer),0) FROM public.audit
 WHERE organization_id=$1 AND action='retention.purge' AND details ? 'sensitive_outbox'`, p.org).Scan(&collected); err != nil || collected != 5001 {
		t.Fatal("audit reference collection lost its committed accounting", collected, err)
	}
}

func TestPartitionRetirementNamespaceCommitsMeasuredWorkBeforeFinalFence(t *testing.T) {
	for _, table := range []string{"events", "discovery_events"} {
		t.Run(table, func(t *testing.T) {
			family := "legacy"
			if table == "discovery_events" {
				family = "discovery"
			}
			p, _ := newPresenceReadmodelFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			day := time.Now().UTC().AddDate(0, 0, -1150).Truncate(24 * time.Hour)
			if table == "events" {
				seedFencedRetirementEvent(t, p, day)
			} else {
				if err := prepareTemporalDay(ctx, p.admin, day); err != nil {
					t.Fatal(err)
				}
				if _, err := p.admin.Exec(ctx, `INSERT INTO public.discovery_events(organization_id,device_id,scope,entity_id,kind,occurred_at) VALUES($1,$2,'endpoint','synthetic/measured','identified',$3)`, p.org, p.device, day.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_work(organization_id,device_id,device_scoped,family,bucket_start)
		 SELECT $1,lpad(n::text,32,'0')::uuid,true,$3,$2 FROM generate_series(1,5001)n`, p.org, day, family); err != nil {
				t.Fatal(err)
			}
			if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.fail_measured_purge() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
		 IF NEW.action='retention.purge' THEN RAISE EXCEPTION 'synthetic measured purge failure'; END IF; RETURN NEW; END $f$;
		 CREATE TRIGGER fail_measured_purge BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_measured_purge()`); err != nil {
				t.Fatal(err)
			}
			cutoff := time.Now().UTC().AddDate(0, 0, -1095)
			if _, err := retireFactGroupDay(ctx, p.admin, table, day, cutoff); err == nil {
				t.Fatal("measured work cleanup committed without its audit")
			}
			assertState := func(want int) {
				t.Helper()
				var work, facts int
				if err := p.admin.QueryRow(ctx, `SELECT
		 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family=$3 AND bucket_start=$2),
		 (SELECT count(*) FROM public.`+pgx.Identifier{table}.Sanitize()+` WHERE organization_id=$1 AND occurred_at>=$2 AND occurred_at<$2::timestamptz+interval '24 hours')`, p.org, day, family).Scan(&work, &facts); err != nil || work != want || facts != 1 {
					t.Fatal("measured cleanup lost its batch bound or removed source early", work, facts, want, err)
				}
			}
			assertState(5001)
			if _, err := p.admin.Exec(ctx, `DROP TRIGGER fail_measured_purge ON public.audit; DROP FUNCTION public.fail_measured_purge()`); err != nil {
				t.Fatal(err)
			}
			for _, want := range []int{1, 0} {
				if done, err := retireFactGroupDay(ctx, p.admin, table, day, cutoff); err != nil || done {
					t.Fatal("nonempty measured batch entered the final namespace fence", done, err)
				}
				assertState(want)
			}
			if done, err := retireFactGroupDay(ctx, p.admin, table, day, cutoff); err != nil || !done {
				t.Fatal("fully collected work could not retire source", done, err)
			}
			var audited int
			if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'readmodel_work')::integer),0)
		 FROM public.audit WHERE organization_id=$1 AND action='retention.purge'`, p.org).Scan(&audited); err != nil || audited != 5001 {
				t.Fatal("measured work audit differs from committed deletion", audited, err)
			}
		})
	}
}
