package app

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPartitionWorkerConfigurationNeedsOnlyMigrationCredential(t *testing.T) {
	clearRuntimeConfig(t)
	t.Setenv("MILVAGO_ROLE", RolePartitions)
	t.Setenv("DATABASE_URL", "")
	t.Setenv("CONTENT_KEYS", "")
	t.Setenv("MIGRATION_DATABASE_URL", "postgres://migrator@localhost/milvago_test")
	c, err := LoadConfig()
	if err != nil || c.ServesAPI() || c.RunsMigrations() || c.DatabaseURL != "" || c.SessionCipher != nil || c.ContentKeys != nil || len(c.SigningKey) != 0 {
		t.Fatal("partition worker loaded API secrets or responsibilities", err)
	}
	t.Setenv("MIGRATION_DATABASE_URL", "")
	if _, err = LoadConfig(); err == nil {
		t.Fatal("partition worker accepted missing migration credential")
	}
}

func TestPartitionWorkerPreparesFutureDaysWithoutRuntimeDDL(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	future := time.Now().UTC().AddDate(0, 0, 1)
	if err := maintainFuturePartitions(ctx, p.a.db, future); err == nil {
		t.Fatal("runtime principal was accepted for partition DDL")
	}
	if err := maintainFuturePartitions(ctx, p.admin, future); err != nil {
		t.Fatal(err)
	}
	day := future.AddDate(0, 0, 7).Format("20060102")
	var prepared bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($1) AND inhparent='public.discovery_events'::regclass)`, "milvago_storage.discovery_events_d"+day).Scan(&prepared); err != nil || !prepared {
		t.Fatal("next UTC day was not prepared ahead of ingestion", prepared, err)
	}
	if err := maintainFuturePartitions(ctx, p.admin, future); err != nil {
		t.Fatal("repeated maintenance was not idempotent", err)
	}
}

func TestPartitionWorkerDoesNotWaitForHourlyRetentionLease(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	leaseConnection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer leaseConnection.Close(ctx)
	lease, err := leaseConnection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Rollback(ctx)
	if _, err = lease.Exec(ctx, `SELECT pg_advisory_xact_lock(726403211)`); err != nil {
		t.Fatal(err)
	}
	pass, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err = maintainFuturePartitions(pass, p.admin, time.Now().UTC().AddDate(0, 0, 1)); err != nil {
		t.Fatal("hourly retention lease starved partition preparation", err)
	}
}

func TestPartitionWorkerRepairsReadinessWithoutAPIPrivileges(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	leaf := pgx.Identifier{"milvago_storage", "discovery_events_d" + time.Now().UTC().Format("20060102")}.Sanitize()
	if _, err := p.admin.Exec(ctx, `DROP TABLE `+leaf); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	p.a.ready(response, httptest.NewRequest("GET", "/health/ready", nil))
	if response.Code != 503 {
		t.Fatal("readiness ignored a missing current partition", response.Code)
	}
	if err := maintainFuturePartitions(ctx, p.admin, time.Now().UTC()); err != nil {
		t.Fatal("partition worker could not repair an unready API", err)
	}
	response = httptest.NewRecorder()
	p.a.ready(response, httptest.NewRequest("GET", "/health/ready", nil))
	if response.Code != 200 {
		t.Fatal("partition repair did not restore readiness", response.Code)
	}
}

func TestPartitionWorkerRetirementIsAuditedAndAtomic(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old, recent := now.AddDate(0, 0, -1096), now.AddDate(0, 0, -1094)
	for _, at := range []time.Time{old, recent} {
		if err := prepareTemporalDay(ctx, p.admin, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=1095 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO discovery_events(organization_id,device_id,scope,entity_id,kind,occurred_at) VALUES($1,$2,'endpoint','expired/fixture','identified',$3),($1,$2,'endpoint','retained/fixture','identified',$4)`, p.org, p.device, old, recent); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.fail_partition_audit() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.action='retention.partition.drop' THEN RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END $f$;
CREATE TRIGGER fail_partition_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.fail_partition_audit()`); err != nil {
		t.Fatal(err)
	}
	if err := retireExpiredTemporalPartitions(ctx, p.admin); err == nil {
		t.Fatal("retirement ignored an audit failure")
	}
	var present bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.discovery_events WHERE entity_id='expired/fixture')`).Scan(&present); err != nil || !present {
		t.Fatal("audit failure committed a destructive partition drop", present, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER fail_partition_audit ON public.audit; DROP FUNCTION public.fail_partition_audit()`); err != nil {
		t.Fatal(err)
	}
	if err := retireExpiredTemporalPartitions(ctx, p.admin); err != nil {
		t.Fatal(err)
	}
	var expired, retained, audits int
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.discovery_events WHERE entity_id='expired/fixture'),(SELECT count(*) FROM public.discovery_events WHERE entity_id='retained/fixture'),(SELECT count(*) FROM public.audit WHERE action='retention.partition.drop')`).Scan(&expired, &retained, &audits); err != nil || expired != 0 || retained != 1 || audits != 1 {
		t.Fatal("retirement lost live data or its audit", expired, retained, audits, err)
	}
	if err := retireExpiredTemporalPartitions(ctx, p.admin); err != nil {
		t.Fatal("repeated retirement was not idempotent", err)
	}
}
