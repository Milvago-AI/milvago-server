package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type historicalDeviceSelectionFixture struct {
	p        *projectionFixture
	store    *historicalJobStore
	id       string
	codec    *historicalConversationDeviceSelectionCodec
	manifest []byte
	shards   map[uint8][]byte
	ids      []string
}

func newHistoricalDeviceSelectionFixture(t *testing.T, count int) *historicalDeviceSelectionFixture {
	t.Helper()
	p, q := historicalConversationRuntimeFixture(t, 0, false)
	store, err := openHistoricalJobStorage(context.Background(), p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	query, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", query, historicalTestID(123001), nil)
	requireHTTP(t, created, 202)
	f := &historicalDeviceSelectionFixture{p: p, store: store, id: historicalHTTPID(t, created)}
	for i := range count {
		f.ids = append(f.ids, historicalTestID(130000+i))
	}
	p.a.sessionOnly("POST /api/test-device-selection/prepare", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		job, now, err := historicalJobMetadata(r.Context(), tx, p.a.config.RuntimeRole, s, f.id)
		if err != nil {
			return historicalHTTPError(err)
		}
		if f.codec == nil {
			f.codec, err = newHistoricalConversationDeviceSelectionCodec(now, p.a.historicalKeys.keys[job.Scope.KeyID], job.Scope, "device_names")
			if err != nil {
				return err
			}
			f.manifest, f.shards, err = f.codec.seal(now, f.ids)
			if err != nil {
				return err
			}
		}
		if err = prepareHistoricalDeviceSelectionTx(r.Context(), tx, p.a.config.RuntimeRole, now, f.codec, f.manifest, f.shards, s.TokenHash); err != nil {
			return historicalHTTPError(err)
		}
		if err = tx.Commit(r.Context()); err != nil {
			return err
		}
		reply(w, 200, map[string]bool{"prepared": true})
		return nil
	})
	p.a.sessionOnly("GET /api/test-device-selection/read", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		ids := []string{historicalTestID(130000), historicalTestID(999999)}
		matched, err := matchHistoricalDeviceSelectionTx(r.Context(), tx, p.a.config.RuntimeRole, time.Now(), f.codec, f.manifest, ids, s)
		if err != nil {
			return historicalHTTPError(err)
		}
		if err = tx.Commit(r.Context()); err != nil {
			return err
		}
		reply(w, 200, map[string]any{"matches": matched})
		return nil
	})
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/test-device-selection/prepare", nil, "", nil), 200)
	t.Cleanup(f.codec.clear)
	return f
}

func (f *historicalDeviceSelectionFixture) counts(t *testing.T) (int, int64) {
	t.Helper()
	var rows int
	var used int64
	if err := f.p.admin.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM public.historical_conversation_device_selections p WHERE p.organization_id=j.organization_id AND p.job_id=j.job_id),used_bytes FROM public.historical_jobs j WHERE organization_id=$1 AND job_id=$2`, f.p.org, f.id).Scan(&rows, &used); err != nil {
		t.Fatal(err)
	}
	return rows, used
}

// These tests exercise private admission/read primitives. Completion is set by
// the fixture; the public names-filter pipeline is not wired by this component.
func (f *historicalDeviceSelectionFixture) complete(t *testing.T) {
	t.Helper()
	if _, err := f.p.admin.Exec(context.Background(), `UPDATE public.historical_jobs SET state='complete',lease_id=NULL,lease_until=NULL WHERE organization_id=$1 AND job_id=$2`, f.p.org, f.id); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalDeviceSelectionStorageNativeAdmissionLeaseReadAndErasureGC(t *testing.T) {
	f := newHistoricalDeviceSelectionFixture(t, 8000)
	p := f.p
	ctx := context.Background()
	rows, before := f.counts(t)
	if rows != len(f.shards) || rows > 256 {
		t.Fatal("private selection part count", rows)
	}
	var requestBytes int64
	if err := p.admin.QueryRow(ctx, `SELECT octet_length(request_cipher) FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, f.id).Scan(&requestBytes); err != nil {
		t.Fatal(err)
	}
	added := int64(0)
	for _, wire := range f.shards {
		added += int64(len(wire) + historicalConversationFactCharge)
	}
	if before != requestBytes+added {
		t.Fatal("selection bytes not charged", before, requestBytes, added)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/test-device-selection/prepare", nil, "", nil), 200)
	if n, used := f.counts(t); n != rows || used != before {
		t.Fatal("exact retry double charged", n, used)
	}
	denied := historicalHTTPCall(p, "admin", "POST", "/api/test-device-selection/prepare", nil, "", nil)
	if denied.Code < 400 {
		t.Fatal("foreign actor prepared another actor's selection")
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `SELECT fact_cipher FROM public.historical_conversation_device_selections LIMIT 1`)
	rollbackReadmodelWork(tx)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "42501" {
		t.Fatal("runtime gained raw ciphertext SELECT", err)
	}
	job, err := f.store.claim(ctx, p.org, historicalTestID(123002))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := f.store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	matched, err := matchHistoricalDeviceSelectionOwnerTx(ctx, frame, p.a.config.RuntimeRole, job, time.Now(), f.codec, f.manifest, []string{f.ids[0], historicalTestID(999999)})
	rollbackReadmodelWork(frame)
	if err != nil || !slices.Equal(matched, []bool{true, false}) {
		t.Fatal("lease-frame membership", matched, err)
	}
	frame, err = f.store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	foreignLease := job
	foreignLease.Lease = historicalTestID(123003)
	matched, err = matchHistoricalDeviceSelectionOwnerTx(ctx, frame, p.a.config.RuntimeRole, foreignLease, time.Now(), f.codec, f.manifest, f.ids[:1])
	rollbackReadmodelWork(frame)
	if err == nil || matched != nil {
		t.Fatal("replaced lease read selection parts")
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/test-device-selection/read", nil, "", nil), 409)
	f.complete(t)
	res := historicalHTTPCall(p, "owner", "GET", "/api/test-device-selection/read", nil, "", nil)
	requireHTTP(t, res, 200)
	if !bytes.Contains(res.Body.Bytes(), []byte(`"matches":[true,false]`)) {
		t.Fatal("runtime point membership changed")
	}
	denied = historicalHTTPCall(p, "admin", "GET", "/api/test-device-selection/read", nil, "", nil)
	if denied.Code < 400 || bytes.Contains(denied.Body.Bytes(), []byte(`"matches"`)) {
		t.Fatal("foreign actor read a private selection")
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, f.id); err == nil {
		t.Fatal("selection foreign key allowed early job deletion")
	}
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	denied = historicalHTTPCall(p, "owner", "GET", "/api/test-device-selection/read", nil, "", nil)
	if denied.Code < 400 || bytes.Contains(denied.Body.Bytes(), []byte(`"matches"`)) {
		t.Fatal("erasure left selection readable")
	}
	done := false
	previous := rows
	passes := 0
	for ; passes < 20; passes++ {
		done, err = f.store.cleanup(ctx, p.org, f.id, f.codec.job.Actor, false)
		if err != nil {
			t.Fatal("selection GC", err)
		}
		var remaining int
		if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_device_selections WHERE organization_id=$1 AND job_id=$2`, p.org, f.id).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if previous-remaining > 32 || remaining > previous {
			t.Fatal("selection GC crossed its frame", previous, remaining)
		}
		if remaining > 0 && done {
			t.Fatal("selection GC released quota early")
		}
		if jobs, _ := historicalBudget(t, f.store, p.org); !done && jobs != 1 {
			t.Fatal("reservation lost before physical cleanup")
		}
		previous = remaining
		if done {
			break
		}
	}
	if !done || previous != 0 {
		t.Fatal("selection GC failed to drain")
	}
	if jobs, size := historicalBudget(t, f.store, p.org); jobs != 0 || size != 0 {
		t.Fatal("selection quota not released", jobs, size)
	}
	t.Logf("device_selection_native fleet=8000 parts=%d charged_bytes=%d exact_retry_no_charge=true runtime_raw_denied=true lease_read=true current_session_read=true actual_erasure_cancels=true gc_max32=true passes=%d primitive_only=true", rows, added, passes+1)
}

func TestHistoricalDeviceSelectionStorageQuotaRollbackAndCorruptPartRefusal(t *testing.T) {
	f := newHistoricalDeviceSelectionFixture(t, 0)
	p := f.p
	ctx := context.Background()
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/test-device-selection/read", nil, "", nil), 409)
	f.ids = []string{historicalTestID(130000)}
	var err error
	f.manifest, f.shards, err = f.codec.seal(time.Now(), f.ids)
	if err != nil {
		t.Fatal(err)
	}
	var used, reserved int64
	if err = p.admin.QueryRow(ctx, `SELECT used_bytes,reserved_bytes FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, f.id).Scan(&used, &reserved); err != nil {
		t.Fatal(err)
	}
	added := int64(0)
	for _, cipher := range f.shards {
		added += int64(len(cipher) + historicalConversationFactCharge)
	}
	if _, err = p.admin.Exec(ctx, `WITH changed AS(UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2 RETURNING reserved_bytes) UPDATE public.historical_budget SET reserved_bytes=(SELECT reserved_bytes FROM changed) WHERE singleton`, p.org, f.id, used+added-1); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/test-device-selection/prepare", nil, "", nil), 429)
	if count, current := f.counts(t); count != 0 || current != used {
		t.Fatal("failed quota admission wrote or charged parts", count, current)
	}
	if _, err = p.admin.Exec(ctx, `WITH changed AS(UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2 RETURNING reserved_bytes) UPDATE public.historical_budget SET reserved_bytes=(SELECT reserved_bytes FROM changed) WHERE singleton`, p.org, f.id, reserved); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/test-device-selection/prepare", nil, "", nil), 200)
	f.complete(t)
	bucket := f.codec.token(f.ids[0])[0]
	bad := slices.Clone(f.shards[bucket])
	bad[len(bad)-1] ^= 1
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_conversation_device_selections SET fact_cipher=$4 WHERE organization_id=$1 AND job_id=$2 AND event_token=$3`, p.org, f.id, historicalDeviceSelectionPartToken(bucket), bad); err != nil {
		t.Fatal(err)
	}
	res := historicalHTTPCall(p, "owner", "GET", "/api/test-device-selection/read", nil, "", nil)
	requireHTTP(t, res, 409)
	if bytes.Contains(res.Body.Bytes(), []byte(`"matches"`)) {
		t.Fatal("corrupt selection returned partial matches")
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_device_selections WHERE organization_id=$1 AND job_id=$2`, p.org, f.id); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/test-device-selection/read", nil, "", nil), 409)
}

func TestHistoricalDeviceSelectionStorageLostAllPartsCannotBeReadmitted(t *testing.T) {
	f := newHistoricalDeviceSelectionFixture(t, 1)
	_, before := f.counts(t)
	if _, err := f.p.admin.Exec(context.Background(), `DELETE FROM public.historical_conversation_device_selections WHERE organization_id=$1 AND job_id=$2`, f.p.org, f.id); err != nil {
		t.Fatal(err)
	}
	res := historicalHTTPCall(f.p, "owner", "POST", "/api/test-device-selection/prepare", nil, "", nil)
	if res.Code < 400 {
		t.Fatal("lost selection was silently readmitted")
	}
	if count, used := f.counts(t); count != 0 || used != before {
		t.Fatal("missing evidence was repaired or double charged", count, used, before)
	}
}

func TestHistoricalDeviceSelectionStorageSQLScopeAndParameterFences(t *testing.T) {
	f := newHistoricalDeviceSelectionFixture(t, 1)
	p := f.p
	ctx := context.Background()
	original, manifest, shards := f.codec, f.manifest, f.shards
	other, err := newHistoricalConversationDeviceSelectionCodec(time.Now(), p.a.historicalKeys.keys[original.job.KeyID], original.job, "query_names")
	if err != nil {
		t.Fatal(err)
	}
	defer other.clear()
	f.codec = other
	f.manifest, f.shards, err = other.seal(time.Now(), f.ids)
	if err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/test-device-selection/prepare", nil, "", nil), 200)
	f.codec, f.manifest, f.shards = original, manifest, shards
	count, before := f.counts(t)
	if count != 2 {
		t.Fatal("independent name-selection scopes not stored", count)
	}
	p.a.sessionOnly("POST /api/test-device-selection/raw/{case}", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		bucket := f.codec.token(f.ids[0])[0]
		tokens, ciphers := [][]byte{historicalDeviceSelectionPartToken(bucket)}, [][]byte{shards[bucket]}
		scope, authority, job := f.codec.storageScope(), f.codec.job.Authority, f.id
		switch r.PathValue("case") {
		case "third_scope":
			scope = bytes.Repeat([]byte{254}, 32)
		case "duplicate":
			tokens = append(tokens, tokens[0])
			ciphers = append(ciphers, ciphers[0])
		case "oversize":
			for len(tokens) < 257 {
				tokens = append(tokens, tokens[0])
				ciphers = append(ciphers, ciphers[0])
			}
		case "bad_address":
			tokens[0][31] = 1
		case "conflict":
			ciphers[0] = slices.Clone(ciphers[0])
			ciphers[0][0] ^= 1
		case "wrong_job":
			job = historicalTestID(123099)
		case "wrong_authority":
			authority = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		default:
			return bad("Invalid test case.")
		}
		_, err := tx.Exec(r.Context(), `SELECT public.prepare_historical_device_selection($1,$2,$3,$4,$5,$6,$7)`, p.org, job, s.TokenHash, authority, scope, tokens, ciphers)
		if err != nil {
			return historicalHTTPError(err)
		}
		if err = tx.Commit(r.Context()); err != nil {
			return err
		}
		reply(w, 200, map[string]bool{"ok": true})
		return nil
	})
	for _, name := range []string{"third_scope", "duplicate", "oversize", "bad_address", "conflict", "wrong_job", "wrong_authority"} {
		res := historicalHTTPCall(p, "owner", "POST", "/api/test-device-selection/raw/"+name, nil, "", nil)
		if res.Code < 400 {
			t.Fatal("SQL fence accepted invalid admission", name)
		}
		if n, used := f.counts(t); n != count || used != before {
			t.Fatal("refused admission changed durable selection", name, n, used)
		}
	}
	f.complete(t)
	if _, err = p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=retention_days+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	res := historicalHTTPCall(p, "owner", "GET", "/api/test-device-selection/read", nil, "", nil)
	if res.Code < 400 || bytes.Contains(res.Body.Bytes(), []byte(`"matches"`)) {
		t.Fatal("changed current authority disclosed selection membership")
	}
}

func TestHistoricalDeviceSelectionStoragePreparedPlansUseExactPrivateScope(t *testing.T) {
	f := newHistoricalDeviceSelectionFixture(t, 8000)
	p := f.p
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.historical_conversation_device_selections(organization_id,job_id,scope_token,event_token,checkpoint_index,fact_cipher)
 SELECT $1,$2,sha256(convert_to(n::text,'UTF8')),decode(repeat('00',32),'hex'),1,decode(repeat('ab',60),'hex') FROM generate_series(1,10000)n`, p.org, f.id); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.historical_conversation_device_selections`); err != nil {
		t.Fatal(err)
	}
	buckets := []uint8{}
	for bucket := range f.shards {
		buckets = append(buckets, bucket)
	}
	slices.Sort(buckets)
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, count := range []int{1, 128} {
			tx, err := f.store.begin(ctx, p.org)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=`+mode); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `PREPARE selection_private_parts(uuid,uuid,bytea,bytea[]) AS `+historicalDeviceSelectionOwnerPartsSQL); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			tokens := make([][]byte, count)
			for i, bucket := range buckets[:count] {
				tokens[i] = historicalDeviceSelectionPartToken(bucket)
			}
			var wire []byte
			err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE selection_private_parts($1,$2,$3,$4)`, pgx.QueryExecModeSimpleProtocol, p.org, f.id, f.codec.storageScope(), tokens).Scan(&wire)
			if err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			var custom, generic int
			if err = tx.QueryRow(ctx, `SELECT custom_plans,generic_plans FROM pg_prepared_statements WHERE name='selection_private_parts'`).Scan(&custom, &generic); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `DEALLOCATE selection_private_parts`); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			rollbackReadmodelWork(tx)
			if mode == "force_custom_plan" && custom == 0 || mode == "force_generic_plan" && generic == 0 {
				t.Fatal("prepared plan mode not used")
			}
			var plans []struct{ Plan map[string]any }
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("invalid selection plan")
			}
			var visited float64
			var walk func(map[string]any)
			walk = func(node map[string]any) {
				if node["Relation Name"] == "historical_conversation_device_selections" {
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					removed, _ := node["Rows Removed by Filter"].(float64)
					visited += (rows + removed) * loops
				}
				for _, child := range historicalPlanChildren(node) {
					walk(child)
				}
			}
			walk(plans[0].Plan)
			if visited != float64(count) {
				t.Fatal("private selection plan crossed exact bucket addresses", mode, count, visited)
			}
			t.Logf("device_selection_private_plan mode=%s requested=%d visited=%d foreign_scopes=10000 warm_fixture=true not_capacity_evidence=true", mode, count, count)
		}
	}
}

func TestHistoricalDeviceSelectionStorageRefusesCatalogAndEntryDrift(t *testing.T) {
	f := newHistoricalDeviceSelectionFixture(t, 1)
	p := f.p
	ctx := context.Background()
	if err := initializeHistoricalConversationDeviceSelections(ctx, p.a.db, p.a.config.RuntimeRole); err == nil {
		t.Fatal("runtime installed private storage")
	}
	if err := initializeHistoricalDeviceSelectionAPI(ctx, p.a.db, p.a.config.RuntimeRole); err == nil {
		t.Fatal("runtime installed definer entries")
	}
	for _, change := range []struct{ alter, restore string }{
		{`GRANT SELECT ON public.historical_conversation_device_selections TO PUBLIC`, `REVOKE ALL ON public.historical_conversation_device_selections FROM PUBLIC`},
		{`ALTER TABLE public.historical_conversation_device_selections NO FORCE ROW LEVEL SECURITY`, `ALTER TABLE public.historical_conversation_device_selections FORCE ROW LEVEL SECURITY`},
		{`CREATE INDEX synthetic_selection_extra ON public.historical_conversation_device_selections(job_id)`, `DROP INDEX public.synthetic_selection_extra`},
	} {
		if _, err := p.admin.Exec(ctx, change.alter); err != nil {
			t.Fatal(err)
		}
		if err := initializeHistoricalConversationDeviceSelections(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
			t.Fatal("initializer repaired weakened storage")
		}
		if tx, err := f.store.begin(ctx, p.org); err == nil {
			rollbackReadmodelWork(tx)
			t.Fatal("worker accepted weakened storage")
		}
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		err = requireHistoricalErasureInvalidation(ctx, tx)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("erasure accepted weakened selection storage")
		}
		if _, err = p.admin.Exec(ctx, change.restore); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []struct{ alter, restore string }{
		{`GRANT EXECUTE ON FUNCTION public.historical_device_selection_parts(uuid,uuid,bytea,text,bytea,bytea[]) TO PUBLIC`, `REVOKE EXECUTE ON FUNCTION public.historical_device_selection_parts(uuid,uuid,bytea,text,bytea,bytea[]) FROM PUBLIC`},
		{`ALTER FUNCTION public.prepare_historical_device_selection(uuid,uuid,bytea,text,bytea,bytea[],bytea[]) SECURITY INVOKER`, `ALTER FUNCTION public.prepare_historical_device_selection(uuid,uuid,bytea,text,bytea,bytea[],bytea[]) SECURITY DEFINER`},
		{`CREATE FUNCTION public.historical_device_selection_parts(integer) RETURNS integer LANGUAGE sql AS 'SELECT $1'`, `DROP FUNCTION public.historical_device_selection_parts(integer)`},
	} {
		if _, err := p.admin.Exec(ctx, change.alter); err != nil {
			t.Fatal(err)
		}
		if err := initializeHistoricalDeviceSelectionAPI(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
			t.Fatal("initializer repaired changed entry")
		}
		requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/test-device-selection/prepare", nil, "", nil), 409)
		if _, err := p.admin.Exec(ctx, change.restore); err != nil {
			t.Fatal(err)
		}
	}
	if err := initializeHistoricalDeviceSelectionAPI(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal("restored entry unavailable", err)
	}
}
