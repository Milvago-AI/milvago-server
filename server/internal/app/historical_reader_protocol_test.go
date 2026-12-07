package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func historicalPreviousScopeDefinition(t *testing.T) string {
	t.Helper()
	canonical := strings.ReplaceAll(historicalAuthoritySQL, "\r\n", "\n")
	if strings.Count(canonical, historicalReaderProtocolGuard) != 1 {
		t.Fatal("reader protocol guard is not unique")
	}
	start := strings.Index(canonical, "CREATE FUNCTION public.historical_authority_scope(")
	end := strings.Index(canonical, "END $scope$;")
	return strings.Replace(strings.Replace(canonical[start:end+len("END $scope$;")], historicalReaderProtocolGuard, "", 1), "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
}

func TestHistoricalReaderProtocolUpgradePreservesJobsAndFencesOldClaim(t *testing.T) {
	f, s, limits := newHistoricalJobFixture(t)
	ctx := context.Background()
	scope, created, request := historicalTestRequest(t, f, 3260)
	if err := s.create(ctx, scope, created, request, 1<<20, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `ALTER TABLE public.historical_jobs DROP COLUMN reader_protocol`); err != nil {
		t.Fatal(err)
	}
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := historicalJobCatalog(ctx, tx, "public")
	rollbackReadmodelWork(tx)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &historicalJobStore{pool: s.pool, catalog: previous}
	if _, err = openHistoricalJobStorage(ctx, s.pool, nil); err == nil {
		t.Fatal("a reader performed an implicit schema upgrade")
	}
	for range 2 {
		s, err = initializeHistoricalJobs(ctx, s.pool, limits)
		if err != nil {
			t.Fatal("exact previous schema did not upgrade idempotently", err)
		}
	}
	if _, err = legacy.claim(ctx, f.org, historicalTestID(3261)); err == nil {
		t.Fatal("old catalog store claimed a newer-format job")
	}
	job, err := s.claim(ctx, f.org, historicalTestID(3262))
	if err != nil || job.Attempts != 1 || job.Scope != scope || !bytes.Equal(job.Request, request) {
		t.Fatal("migration changed ciphertext, authority, or consumed a failed legacy attempt", job.Attempts, err)
	}
	if jobs, size := historicalBudget(t, s, f.org); jobs != 1 || size != 1<<20 {
		t.Fatal("migration changed durable quota", jobs, size)
	}
}

func TestHistoricalReaderProtocolUpgradeRejectsUnknownCatalog(t *testing.T) {
	for _, alteration := range []string{
		`ALTER TABLE public.historical_jobs DROP COLUMN reader_protocol; ALTER POLICY owner_tenant ON public.historical_jobs USING(true)`,
		`ALTER TABLE public.historical_jobs DROP COLUMN reader_protocol; GRANT SELECT ON public.historical_jobs TO PUBLIC`,
		`ALTER TABLE public.historical_jobs DROP COLUMN reader_protocol; ALTER TABLE public.historical_jobs DROP CONSTRAINT historical_jobs_attempts_check`,
	} {
		t.Run(alteration[len(alteration)-12:], func(t *testing.T) {
			f, s, limits := newHistoricalJobFixture(t)
			ctx := context.Background()
			if _, err := f.admin.Exec(ctx, alteration); err != nil {
				t.Fatal(err)
			}
			if _, err := initializeHistoricalJobs(ctx, s.pool, limits); err == nil {
				t.Fatal("migration repaired an unknown or weakened schema")
			}
			var added bool
			if err := f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.historical_jobs'::regclass AND attname='reader_protocol' AND NOT attisdropped)`).Scan(&added); err != nil || added {
				t.Fatal("refused migration left a partial protocol change", added, err)
			}
		})
	}
}

func TestHistoricalReaderProtocolAuthorityUpgradePreservesStampAndOID(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	_, created, _ := historicalTestRequest(t, p.observabilityFixture, 3263)
	query := historicalTestQuery(created)
	stamp := historicalCurrentStamp(t, p, query)
	var before uint32
	if err := p.admin.QueryRow(ctx, `SELECT 'public.historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean)'::regprocedure::oid`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, historicalPreviousScopeDefinition(t)); err != nil {
		t.Fatal(err)
	}
	tx, err := s.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = requireHistoricalAuthorityReady(ctx, tx, p.a.config.RuntimeRole); err == nil {
		t.Fatal("new reader accepted the previous unguarded authority body")
	}
	rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeHistoricalAuthority(ctx, p.admin); err != nil {
			t.Fatal("exact previous authority contract did not upgrade", err)
		}
	}
	var after uint32
	if err = p.admin.QueryRow(ctx, `SELECT 'public.historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean)'::regprocedure::oid`).Scan(&after); err != nil || before != after || historicalCurrentStamp(t, p, query) != stamp {
		t.Fatal("authority upgrade changed OID or a stable encryption context", before, after, err)
	}
	tx, err = s.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	previous := strings.Replace(strings.ReplaceAll(historicalAuthoritySQL, "\r\n", "\n"), historicalReaderProtocolGuard, "", 1)
	if err = requireHistoricalAuthorityContract(ctx, tx, p.a.config.RuntimeRole, previous); err == nil {
		t.Fatal("previous binary contract accepted the newer authority body")
	}
}

func TestHistoricalReaderProtocolMissingUnknownAndTransactionLocal(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	scope, created, _ := historicalTestRequest(t, p.observabilityFixture, 3264)
	query := historicalTestQuery(created)
	for _, protocol := range []string{"", "0", "2", "image/png", "1"} {
		tx, err := s.begin(ctx, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.historical_reader_protocol',$1,true)`, protocol); err != nil {
			t.Fatal(err)
		}
		if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
			t.Fatal(err)
		}
		var stamp *string
		err = tx.QueryRow(ctx, `SELECT public.historical_authority_scope($1,$2,$3,$4,$5,$6,$7)`, p.org, scope.Actor, query.Family, query.From, query.Until, query.Content, query.Identity).Scan(&stamp)
		if err != nil || (stamp != nil) != (protocol == "1") {
			t.Fatal("reader capability accepted a missing or unknown protocol", protocol, err)
		}
		rollbackReadmodelWork(tx)
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = requireHistoricalAuthorityReady(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var leaked bool
	if err = conn.QueryRow(ctx, `SELECT current_setting('milvago.historical_reader_protocol',true)='1'`).Scan(&leaked); err != nil || leaked {
		t.Fatal("reader capability escaped its transaction", leaked, err)
	}
	// The capability never grants the runtime raw access or definer scope access.
	runtime := historicalRuntimeTx(t, p.observabilityFixture, true)
	if _, err = runtime.Exec(ctx, `SELECT set_config('milvago.historical_reader_protocol','1',true)`); err != nil {
		t.Fatal(err)
	}
	_, err = runtime.Exec(ctx, `SELECT public.historical_authority_scope($1,$2,$3,$4,$5,$6,$7)`, p.org, scope.Actor, query.Family, query.From, query.Until, false, false)
	requireHistoricalSQLState(t, err, "42501")
	rollbackReadmodelWork(runtime)
}

func TestHistoricalReaderProtocolAuthorityUpgradeRejectsAlteredBodyAndGrants(t *testing.T) {
	for _, grant := range []bool{false, true} {
		t.Run(map[bool]string{false: "body", true: "grant"}[grant], func(t *testing.T) {
			p, _ := newHistoricalAuthorityFixture(t)
			ctx := context.Background()
			definition := historicalPreviousScopeDefinition(t)
			if !grant {
				definition = strings.Replace(definition, "BEGIN\n", "BEGIN\n -- unknown modification\n", 1)
			}
			if _, err := p.admin.Exec(ctx, definition); err != nil {
				t.Fatal(err)
			}
			if grant {
				if _, err := p.admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean) TO PUBLIC`); err != nil {
					t.Fatal(err)
				}
			}
			if err := initializeHistoricalAuthority(ctx, p.admin); err == nil {
				t.Fatal("authority upgrade silently repaired unknown code or ACL")
			}
			var installed bool
			if err := p.admin.QueryRow(ctx, `SELECT position($1 in prosrc)>0 FROM pg_proc WHERE oid='public.historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean)'::regprocedure`, historicalReaderProtocolGuard).Scan(&installed); err != nil || installed {
				t.Fatal("refused upgrade changed the authority body", err)
			}
		})
	}
}
