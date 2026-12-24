package app

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed historical_jobs.sql
var historicalJobsSQL string

var errHistoricalJobQuota = errors.New("historical job quota exhausted")

// This is a durable-storage budget, not a buffer allocation. Per-stage payloads
// remain bounded independently, and admission also checks every quota tier.
const historicalMaximumReservation int64 = 64 << 30

type historicalJobLimits struct {
	Jobs, OrganizationJobs, ActorJobs    int
	Bytes, OrganizationBytes, ActorBytes int64
}

func (l historicalJobLimits) valid() bool {
	return l.Jobs >= 1 && l.Jobs <= 4096 && l.OrganizationJobs >= 1 && l.OrganizationJobs <= l.Jobs && l.ActorJobs >= 1 && l.ActorJobs <= l.OrganizationJobs &&
		l.Bytes >= 1048576 && l.Bytes <= historicalMaximumReservation && l.OrganizationBytes >= 1 && l.OrganizationBytes <= l.Bytes && l.ActorBytes >= 1 && l.ActorBytes <= l.OrganizationBytes
}

// This is private storage, not an authorization service. No application runtime
// receives raw grants. API/worker adapters must recheck current authority before
// decrypting a request, publishing a page, or disclosing even job metadata.
type historicalJobStore struct {
	pool    *pgxpool.Pool
	catalog []byte
}

type historicalJob struct {
	Scope           historicalArtifactContext
	Query           historicalQuerySummary
	Created         time.Time
	State           string
	Reserved, Used  int64
	Pages, Attempts int
	Checkpoint      uint32
	Lease           string
	LeaseUntil      time.Time
	Request, Cursor []byte
}

// Derive the expected catalog from the same DDL in temporary relations. Existing
// storage is validated, never repaired by silently resetting quotas or policies.
func initializeHistoricalJobs(ctx context.Context, pool *pgxpool.Pool, limits historicalJobLimits) (*historicalJobStore, error) {
	return openHistoricalJobStorage(ctx, pool, &limits)
}

func openHistoricalJobStorage(ctx context.Context, pool *pgxpool.Pool, limits *historicalJobLimits) (*historicalJobStore, error) {
	if pool == nil || (limits != nil && !limits.valid()) {
		return nil, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return nil, err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return nil, err
	}
	if err = historicalJobOwner(ctx, tx); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'; SELECT pg_advisory_xact_lock(61006601)`); err != nil {
		return nil, err
	}
	created, err := ensureHistoricalJobTables(ctx, tx, limits != nil)
	if err != nil {
		return nil, err
	}
	if err = lockHistoricalJobTables(ctx, tx); err != nil {
		return nil, err
	}
	reference := strings.ReplaceAll(historicalJobsSQL, "public.historical_", "pg_temp.historical_")
	reference = strings.ReplaceAll(reference, "CREATE TABLE ", "CREATE TEMP TABLE ")
	if _, err = tx.Exec(ctx, reference); err != nil {
		return nil, err
	}
	expected, err := historicalJobCatalog(ctx, tx, "pg_temp")
	if err != nil {
		return nil, err
	}
	actual, err := historicalJobCatalog(ctx, tx, "public")
	if err != nil {
		return nil, err
	}
	upgrade := !bytes.Equal(expected, actual)
	if upgrade {
		if err = requirePreviousHistoricalJobCatalog(ctx, tx, actual, limits != nil); err != nil {
			return nil, err
		}
	}
	if err = historicalJobPrivateCatalog(ctx, tx); err != nil {
		return nil, err
	}
	if created {
		if _, err = tx.Exec(ctx, `INSERT INTO public.historical_budget VALUES(true,$1,$2,$3,$4,$5,$6,0,0,'')`, limits.Jobs, limits.Bytes, limits.OrganizationJobs, limits.OrganizationBytes, limits.ActorJobs, limits.ActorBytes); err != nil {
			return nil, err
		}
	}
	if err = requireHistoricalJobLimits(ctx, tx, limits); err != nil {
		return nil, err
	}
	if limits != nil {
		if err = upgradeHistoricalJobAccess(ctx, tx); err != nil {
			return nil, err
		}
	}
	if err = validateHistoricalJobAPI(ctx, tx); err != nil {
		return nil, err
	}
	if upgrade {
		if actual, err = upgradeHistoricalJobCatalog(ctx, tx, expected); err != nil {
			return nil, err
		}
	}
	// Temporary reference relations must not outlive this transaction on a pooled connection.
	if _, err = tx.Exec(ctx, `DROP TABLE pg_temp.historical_pages,pg_temp.historical_jobs,pg_temp.historical_tenants,pg_temp.historical_budget`); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &historicalJobStore{pool: pool, catalog: actual}, nil
}

func ensureHistoricalJobTables(ctx context.Context, tx pgx.Tx, install bool) (created bool, err error) {
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN('historical_budget','historical_tenants','historical_jobs','historical_pages')`).Scan(&count); err != nil {
		return false, err
	}
	if count == 4 {
		return false, nil
	}
	if count != 0 || !install {
		return false, errHistoricalArtifactEvidence
	}
	if _, err = tx.Exec(ctx, historicalJobsSQL); err != nil {
		return false, err
	}
	return true, nil
}

// Only explicit installation may advance the exact previous catalog.
// Never repair an altered policy, constraint, grant or function.
func requirePreviousHistoricalJobCatalog(ctx context.Context, tx pgx.Tx, actual []byte, install bool) error {
	if !install {
		return errHistoricalArtifactEvidence
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.historical_jobs DROP COLUMN reader_protocol`); err != nil {
		return err
	}
	previous, err := historicalJobCatalog(ctx, tx, "pg_temp")
	if err != nil || !bytes.Equal(previous, actual) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func requireHistoricalJobLimits(ctx context.Context, tx pgx.Tx, limits *historicalJobLimits) error {
	var stored historicalJobLimits
	if err := tx.QueryRow(ctx, `SELECT max_jobs,max_bytes,org_jobs,org_bytes,actor_jobs,actor_bytes FROM public.historical_budget WHERE singleton`).Scan(&stored.Jobs, &stored.Bytes, &stored.OrganizationJobs, &stored.OrganizationBytes, &stored.ActorJobs, &stored.ActorBytes); err != nil || !stored.valid() || (limits != nil && stored != *limits) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func upgradeHistoricalJobCatalog(ctx context.Context, tx pgx.Tx, expected []byte) ([]byte, error) {
	if _, err := tx.Exec(ctx, `ALTER TABLE public.historical_jobs ADD COLUMN reader_protocol smallint NOT NULL DEFAULT 1 CHECK(reader_protocol=1)`); err != nil {
		return nil, err
	}
	actual, err := historicalJobCatalog(ctx, tx, "public")
	if err != nil || !bytes.Equal(expected, actual) {
		return nil, errHistoricalArtifactEvidence
	}
	return actual, nil
}

func historicalJobOwner(ctx context.Context, tx pgx.Tx) error {
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT current_user=session_user AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
 AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on' AND current_setting('synchronous_commit') IN('on','remote_apply')
 AND EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('public.organizations') AND relowner=r.oid)
 FROM pg_roles r WHERE r.rolname=current_user`).Scan(&safe); err != nil || !safe {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func historicalJobCatalog(ctx context.Context, tx pgx.Tx, schema string) ([]byte, error) {
	return historicalRelationCatalog(ctx, tx, schema, []string{"historical_budget", "historical_tenants", "historical_jobs", "historical_pages"})
}

func historicalRelationCatalog(ctx context.Context, tx pgx.Tx, schema string, names []string) ([]byte, error) {
	var result []byte
	err := tx.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_object('table',c.relname,'kind',c.relkind,'rls',c.relrowsecurity,'force',c.relforcerowsecurity,
 'columns',(SELECT jsonb_agg(jsonb_build_array(a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attgenerated,a.attidentity,a.attcollation,
 pg_get_expr(d.adbin,d.adrelid)) ORDER BY a.attnum) FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),
 'constraints',(SELECT jsonb_agg(jsonb_build_array(k.conname,k.contype,k.convalidated,k.condeferrable,k.condeferred,
 replace(replace(pg_get_constraintdef(k.oid),'public.',''),'pg_temp.','')) ORDER BY k.conname) FROM pg_constraint k WHERE k.conrelid=c.oid),
 'indexes',(SELECT jsonb_agg(jsonb_build_array(i.indisvalid,i.indisready,i.indisunique,i.indisprimary,
 replace(replace(pg_get_indexdef(i.indexrelid),'public.',''),'pg_temp.','')) ORDER BY ci.relname) FROM pg_index i JOIN pg_class ci ON ci.oid=i.indexrelid WHERE i.indrelid=c.oid),
 'policies',(SELECT jsonb_agg(jsonb_build_array(p.polname,p.polcmd,p.polpermissive,p.polroles,pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid)) ORDER BY p.polname) FROM pg_policy p WHERE p.polrelid=c.oid)) ORDER BY c.relname)
 FROM pg_class c WHERE c.relnamespace=CASE WHEN $1='pg_temp' THEN pg_my_temp_schema() ELSE 'public'::regnamespace END AND c.relname=ANY($2::text[])`, schema, names).Scan(&result)
	return result, err
}

func historicalJobPrivateCatalog(ctx context.Context, tx pgx.Tx) error {
	// The caller pins the four roots before this check. The only external
	// references we permit are the validated staging tables' NO ACTION FKs.
	if _, err := lockHistoricalInventoryWebParts(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalInventoryNativeParts(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationFacts(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationContextFacts(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationLinks(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationRawGroups(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationCounts(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationDLPEvents(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationSortRuns(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationAliases(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationCanonicalCounts(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationMembers(ctx, tx); err != nil {
		return err
	}
	if _, err := lockHistoricalConversationDeviceSelections(ctx, tx); err != nil {
		return err
	}
	var safe bool
	err := tx.QueryRow(ctx, `WITH roots AS(SELECT c.* FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relname IN('historical_budget','historical_tenants','historical_jobs','historical_pages'))
 SELECT count(*)=4 AND bool_and(c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite w WHERE w.ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid)
 AND NOT EXISTS(`+historicalIncomingForeignKeysSQL+` AND k.conrelid NOT IN(SELECT oid FROM roots)
 AND NOT coalesce(c.relname='historical_jobs' AND k.conrelid IN(to_regclass('public.historical_inventory_web_parts'),to_regclass('public.historical_inventory_native_parts'),to_regclass('public.historical_conversation_facts'),to_regclass('public.historical_conversation_context_facts'),to_regclass('public.historical_conversation_links'),to_regclass('public.historical_conversation_raw_groups'),to_regclass('public.historical_conversation_counts'),to_regclass('public.historical_conversation_dlp_events'),to_regclass('public.historical_conversation_sort_runs'),to_regclass('public.historical_conversation_aliases'),to_regclass('public.historical_conversation_canonical_counts'),to_regclass('public.historical_conversation_members'),to_regclass('public.historical_conversation_device_selections')),false))) FROM roots c`).Scan(&safe)
	if err != nil || !safe {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func lockHistoricalJobTables(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `LOCK TABLE ONLY public.historical_budget,ONLY public.historical_tenants,ONLY public.historical_jobs,ONLY public.historical_pages IN ROW EXCLUSIVE MODE NOWAIT`)
	return err
}

// Offline replay excludes ordinary writes and concurrent schema changes
// while checking the exact roots and any dependent staging contract.
func lockHistoricalRecoveryRoots(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `LOCK TABLE ONLY public.historical_budget,ONLY public.historical_tenants,ONLY public.historical_jobs,ONLY public.historical_pages IN SHARE ROW EXCLUSIVE MODE NOWAIT`)
	return err
}

func (s *historicalJobStore) begin(ctx context.Context, org string) (pgx.Tx, error) {
	if s == nil || s.pool == nil || len(s.catalog) == 0 || !historicalArtifactUUID(org) {
		return nil, errHistoricalArtifactEvidence
	}
	tx, err := beginDatabaseTx(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (pgx.Tx, error) { rollbackReadmodelWork(tx); return nil, e }
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return fail(err)
	}
	if err = historicalJobOwner(ctx, tx); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'`); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true),set_config('milvago.historical_reader_protocol','1',true)`, org); err != nil {
		return fail(err)
	}
	if err = s.validateTx(ctx, tx); err != nil {
		return fail(err)
	}
	return tx, nil
}

// Call with the guarded owner transaction and its tenant already set.
func (s *historicalJobStore) validateTx(ctx context.Context, tx pgx.Tx) error {
	if err := lockHistoricalJobTables(ctx, tx); err != nil {
		return err
	}
	actual, err := historicalJobCatalog(ctx, tx, "public")
	if err != nil || !bytes.Equal(actual, s.catalog) {
		return errHistoricalArtifactEvidence
	}
	if err = historicalJobPrivateCatalog(ctx, tx); err != nil {
		return err
	}
	return validateHistoricalJobAPI(ctx, tx)
}

// Reservations count ciphertext payload, not PostgreSQL indexes, WAL or backups.
// Every accepted job retains its reservation until bounded physical cleanup.
func (s *historicalJobStore) create(ctx context.Context, scope historicalArtifactContext, created time.Time, request []byte, reserved int64, query historicalQuery) error {
	if scope.Purpose != "request" || !created.Equal(time.UnixMicro(created.UnixMicro())) || scope.limit(created) != historicalRequestLimit || scope.ExpiresMicros != created.UnixMicro()+historicalArtifactLifetime.Microseconds() ||
		len(request) < 29 || len(request) > historicalRequestLimit+28 || reserved < int64(len(request)) || reserved > historicalMaximumReservation {
		return errHistoricalArtifactEvidence
	}
	if err := query.validate(created); err != nil {
		return err
	}
	summary := query.summary()
	tx, err := s.begin(ctx, scope.Organization)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	var l historicalJobLimits
	var jobs int
	var size int64
	if err = tx.QueryRow(ctx, `SELECT max_jobs,max_bytes,org_jobs,org_bytes,actor_jobs,actor_bytes,reserved_jobs,reserved_bytes FROM public.historical_budget WHERE singleton FOR UPDATE`).Scan(&l.Jobs, &l.Bytes, &l.OrganizationJobs, &l.OrganizationBytes, &l.ActorJobs, &l.ActorBytes, &jobs, &size); err != nil {
		return err
	}
	var actor, key, authority string
	var expires time.Time
	var ciphertext []byte
	var oldReserve int64
	var oldQuery historicalQuerySummary
	err = tx.QueryRow(ctx, `SELECT actor_id::text,key_id,authority,expires_at,request_cipher,reserved_bytes,family,query_from,query_until,include_content,include_identity FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, scope.Organization, scope.Job).Scan(&actor, &key, &authority, &expires, &ciphertext, &oldReserve, &oldQuery.Family, &oldQuery.From, &oldQuery.Until, &oldQuery.Content, &oldQuery.Identity)
	if err == nil {
		if actor != scope.Actor || key != scope.KeyID || authority != scope.Authority || expires.UnixMicro() != scope.ExpiresMicros || !bytes.Equal(ciphertext, request) || oldReserve != reserved || oldQuery.Family != summary.Family || !oldQuery.From.Equal(summary.From) || !oldQuery.Until.Equal(summary.Until) || oldQuery.Content != summary.Content || oldQuery.Identity != summary.Identity {
			return errHistoricalArtifactEvidence
		}
		return tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var orgJobs, actorJobs int
	var orgBytes, actorBytes int64
	if err = tx.QueryRow(ctx, `SELECT count(*),coalesce(sum(reserved_bytes),0),count(*) FILTER(WHERE actor_id=$2),coalesce(sum(reserved_bytes) FILTER(WHERE actor_id=$2),0) FROM public.historical_jobs WHERE organization_id=$1`, scope.Organization, scope.Actor).Scan(&orgJobs, &orgBytes, &actorJobs, &actorBytes); err != nil {
		return err
	}
	if jobs >= l.Jobs || size > l.Bytes-reserved || orgJobs >= l.OrganizationJobs || orgBytes > l.OrganizationBytes-reserved || actorJobs >= l.ActorJobs || actorBytes > l.ActorBytes-reserved {
		return errHistoricalJobQuota
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if scope.limit(now) == 0 || created.After(now.Add(2*time.Second)) || now.Sub(created) > time.Minute {
		return errHistoricalArtifactEvidence
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.historical_tenants VALUES($1) ON CONFLICT(organization_id) DO NOTHING`, scope.Organization); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.historical_jobs VALUES($1,$2,$3,$4,$5,$6,$7,$8,'queued',$9,$10,0,NULL,NULL,0,$11,$12,$13,$14,$15,0,NULL,NULL)`, scope.Organization, scope.Job, scope.Actor, scope.KeyID, scope.Authority, created, time.UnixMicro(scope.ExpiresMicros), request, reserved, len(request), summary.Family, summary.From, summary.Until, summary.Content, summary.Identity); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE public.historical_budget SET reserved_jobs=reserved_jobs+1,reserved_bytes=reserved_bytes+$1 WHERE singleton`, reserved); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *historicalJobStore) claim(ctx context.Context, org, lease string) (historicalJob, error) {
	return s.claimFamily(ctx, org, lease, "")
}

func (s *historicalJobStore) claimFamily(ctx context.Context, org, lease, family string) (historicalJob, error) {
	if family != "" && family != "audit" {
		return historicalJob{}, errHistoricalArtifactEvidence
	}
	if family == "" {
		return s.claimFiltered(ctx, org, lease, nil)
	}
	return s.claimFiltered(ctx, org, lease, []string{family})
}

func (s *historicalJobStore) claimForExecution(ctx context.Context, org, lease string, families historicalFamilies) (historicalJob, error) {
	return s.claimFiltered(ctx, org, lease, families.claimNames())
}

// The unrestricted NULL selection is used by storage tests; the executor
// always supplies its nonempty, explicit set of supported families.
func (s *historicalJobStore) claimFiltered(ctx context.Context, org, lease string, families []string) (historicalJob, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var job historicalJob
	var expires time.Time
	if !historicalArtifactUUID(lease) {
		return job, errHistoricalArtifactEvidence
	}
	tx, err := s.begin(ctx, org)
	if err != nil {
		return job, err
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `WITH candidate AS(SELECT organization_id,job_id FROM public.historical_jobs
 WHERE organization_id=$1 AND expires_at>clock_timestamp() AND attempts<32
	AND ($3::text[] IS NULL OR (family=ANY($3::text[]) AND (family IN('audit','events','conversations') OR (NOT include_identity AND NOT include_content))))
 AND (state='queued' OR (state='running' AND lease_until<=clock_timestamp()))
 ORDER BY created_at,job_id LIMIT 1 FOR UPDATE SKIP LOCKED)
 UPDATE public.historical_jobs j SET state='running',lease_id=$2,lease_until=least(j.expires_at,clock_timestamp()+interval '30 seconds'),attempts=j.attempts+1
 FROM candidate c WHERE j.organization_id=c.organization_id AND j.job_id=c.job_id
 RETURNING j.job_id::text,j.actor_id::text,j.key_id,j.authority,j.created_at,j.expires_at,j.reserved_bytes,j.used_bytes,j.page_count,j.attempts,j.lease_until,j.request_cipher,j.family,j.query_from,j.query_until,j.include_content,j.include_identity,j.checkpoint_index,j.cursor_cipher`, org, lease, families).
		Scan(&job.Scope.Job, &job.Scope.Actor, &job.Scope.KeyID, &job.Scope.Authority, &job.Created, &expires, &job.Reserved, &job.Used, &job.Pages, &job.Attempts, &job.LeaseUntil, &job.Request, &job.Query.Family, &job.Query.From, &job.Query.Until, &job.Query.Content, &job.Query.Identity, &job.Checkpoint, &job.Cursor)
	if err != nil {
		return historicalJob{}, err
	}
	job.Scope.Version = 1
	job.Scope.Organization = org
	job.Scope.Purpose = "request"
	job.Scope.ExpiresMicros = expires.UnixMicro()
	job.State = "running"
	job.Lease = lease
	if err = tx.Commit(ctx); err != nil {
		return historicalJob{}, err
	}
	return job, nil
}

func (s *historicalJobStore) renew(ctx context.Context, org, job, lease string) error {
	if !historicalArtifactUUID(job) || !historicalArtifactUUID(lease) {
		return errHistoricalArtifactEvidence
	}
	tx, err := s.begin(ctx, org)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	result, err := tx.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=least(expires_at,clock_timestamp()+interval '30 seconds')
 WHERE organization_id=$1 AND job_id=$2 AND state='running' AND lease_id=$3 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp()`, org, job, lease)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return errHistoricalArtifactEvidence
	}
	return tx.Commit(ctx)
}

func (s *historicalJobStore) appendPage(ctx context.Context, scope historicalArtifactContext, lease string, result, cursor []byte, complete bool) error {
	tx, err := s.begin(ctx, scope.Organization)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = s.appendPageTx(ctx, tx, scope, lease, result, cursor, complete); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// A worker keeps source reads, policy pins, lease validation and publication in
// one transaction. A separate transaction here would create a stale-policy gap
// and could deadlock a correctly bounded single-connection worker pool.
func (s *historicalJobStore) appendPageTx(ctx context.Context, tx pgx.Tx, scope historicalArtifactContext, lease string, result, cursor []byte, complete bool) error {
	if tx == nil || scope.Purpose != "result" || len(result) == 0 {
		return errHistoricalArtifactEvidence
	}
	// Compatibility wrapper for callers publishing one output page per batch.
	// Source scanners use publishBatchTx with their explicit checkpoint CAS.
	var checkpoint int64
	var pages int
	if err := tx.QueryRow(ctx, `SELECT checkpoint_index,page_count FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2 FOR UPDATE`, scope.Organization, scope.Job).Scan(&checkpoint, &pages); err != nil {
		return err
	}
	if int(scope.Index) == pages-1 {
		checkpoint--
	}
	if checkpoint < 0 || checkpoint >= 4294967295 {
		return errHistoricalArtifactEvidence
	}
	batch := historicalBatch{Checkpoint: uint32(checkpoint), Page: scope.Index, Complete: complete, Result: result, Cursor: cursor}
	scope.Purpose = "request"
	scope.Index = 0
	return s.publishBatchTx(ctx, tx, scope, lease, batch)
}

// At most32 pages and then at most32 counter parts are removed per commit.
// Cancellation keeps the reservation until all ciphertext is gone.
func (s *historicalJobStore) cleanup(ctx context.Context, org, job, actor string, cancel bool) (bool, error) {
	if !historicalArtifactUUID(job) || !historicalArtifactUUID(actor) {
		return false, errHistoricalArtifactEvidence
	}
	tx, err := s.begin(ctx, org)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	done, err := cleanupHistoricalJobTx(ctx, tx, org, job, actor, cancel, false)
	if err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return done, nil
}

func cleanupHistoricalJobTx(ctx context.Context, tx pgx.Tx, org, job, actor string, cancel, onlyCancelled bool) (bool, error) {
	if !historicalArtifactUUID(org) || !historicalArtifactUUID(job) || !historicalArtifactUUID(actor) {
		return false, errHistoricalArtifactEvidence
	}
	var singleton bool
	if err := tx.QueryRow(ctx, `SELECT singleton FROM ONLY public.historical_budget WHERE singleton FOR UPDATE`).Scan(&singleton); err != nil || !singleton {
		if err == nil {
			err = errHistoricalArtifactEvidence
		}
		return false, err
	}
	var reserved int64
	var eligible bool
	err := tx.QueryRow(ctx, `SELECT reserved_bytes,CASE WHEN $5 THEN state='cancelled' ELSE expires_at<=clock_timestamp() OR state IN('cancelled','failed') OR $4 END
 FROM ONLY public.historical_jobs WHERE organization_id=$1 AND job_id=$2 AND actor_id=$3 FOR UPDATE`, org, job, actor, cancel, onlyCancelled).Scan(&reserved, &eligible)
	if err != nil {
		return false, err
	}
	if !eligible {
		return false, errHistoricalArtifactEvidence
	}
	if _, err = tx.Exec(ctx, `UPDATE ONLY public.historical_jobs SET state='cancelled',lease_id=NULL,lease_until=NULL WHERE organization_id=$1 AND job_id=$2`, org, job); err != nil {
		return false, err
	}
	pages, err := tx.Exec(ctx, `WITH batch AS(SELECT page_index FROM ONLY public.historical_pages WHERE organization_id=$1 AND job_id=$2 ORDER BY page_index LIMIT 32)
 DELETE FROM ONLY public.historical_pages p USING batch b WHERE p.organization_id=$1 AND p.job_id=$2 AND p.page_index=b.page_index`, org, job)
	if err != nil {
		return false, err
	}
	if onlyCancelled && pages.RowsAffected() != 0 {
		// Offline recovery shares one cap across both artifact relations.
		// The next pass checks the parts and only then releases quota.
		return false, nil
	}
	var remaining bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.historical_pages WHERE organization_id=$1 AND job_id=$2)`, org, job).Scan(&remaining); err != nil {
		return false, err
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationDeviceSelectionsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationMembersTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationCanonicalCountsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationAliasesTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationSortRunsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationDLPEventsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationCountsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationRawGroupsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationLinksTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationContextFactsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		remaining = pending || removed > 0
	}
	if !remaining {
		pending, removed, e := cleanupHistoricalConversationFactsTx(ctx, tx, org, job)
		if e != nil {
			return false, e
		}
		// Defer other staging relations to the next bounded pass, including after
		// deleting the final conversation fact. The reservation stays pinned.
		remaining = pending || removed > 0
	}
	removedParts := 0
	if !remaining {
		if remaining, removedParts, err = cleanupHistoricalInventoryWebPartsTx(ctx, tx, org, job); err != nil {
			return false, err
		}
	}
	if !remaining {
		if remaining, err = cleanupHistoricalInventoryNativePartsTx(ctx, tx, org, job, 32-removedParts); err != nil {
			return false, err
		}
	}
	if !remaining {
		if _, err = tx.Exec(ctx, `DELETE FROM ONLY public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, org, job); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, `UPDATE ONLY public.historical_budget SET reserved_jobs=reserved_jobs-1,reserved_bytes=reserved_bytes-$1 WHERE singleton`, reserved); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, `DELETE FROM ONLY public.historical_tenants t WHERE t.organization_id=$1 AND NOT EXISTS(SELECT 1 FROM ONLY public.historical_jobs j WHERE j.organization_id=t.organization_id)`, org); err != nil {
			return false, err
		}
	}
	return !remaining, nil
}

func (s *historicalJobStore) maintenanceTenants(ctx context.Context, after string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if after != "" && !historicalArtifactUUID(after) {
		return nil, errHistoricalArtifactEvidence
	}
	// A valid synthetic organization scopes the private table checks. The directory
	// itself is owner-only and does not need a bypass role or a public SD function.
	tx, err := s.begin(ctx, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		return nil, err
	}
	defer rollbackReadmodelWork(tx)
	var cursor any
	if after != "" {
		cursor = after
	}
	rows, err := tx.Query(ctx, `SELECT organization_id::text FROM public.historical_tenants WHERE ($1::uuid IS NULL OR organization_id>$1) ORDER BY organization_id LIMIT 32`, cursor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var organizations []string
	for rows.Next() {
		var org string
		if err = rows.Scan(&org); err != nil {
			return nil, err
		}
		organizations = append(organizations, org)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return organizations, nil
}

type historicalCleanupCandidate struct{ Job, Actor string }

func (s *historicalJobStore) cleanupCandidates(ctx context.Context, org string) ([]historicalCleanupCandidate, error) {
	tx, err := s.begin(ctx, org)
	if err != nil {
		return nil, err
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT job_id::text,actor_id::text FROM public.historical_jobs WHERE organization_id=$1
 AND (expires_at<=clock_timestamp() OR state IN('cancelled','failed')) ORDER BY expires_at,job_id LIMIT 32`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var candidates []historicalCleanupCandidate
	for rows.Next() {
		var c historicalCleanupCandidate
		if err = rows.Scan(&c.Job, &c.Actor); err != nil {
			return nil, err
		}
		candidates = append(candidates, c)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return candidates, nil
}

// Ciphertext only: a current-policy API adapter must still hold its privacy and
// authorization barriers while decrypting and sending this page to the actor.
func (s *historicalJobStore) readPage(ctx context.Context, expected historicalArtifactContext) ([]byte, error) {
	if expected.Purpose != "result" || expected.limit(time.Now()) == 0 {
		return nil, errHistoricalArtifactEvidence
	}
	tx, err := s.begin(ctx, expected.Organization)
	if err != nil {
		return nil, err
	}
	defer rollbackReadmodelWork(tx)
	var result []byte
	err = tx.QueryRow(ctx, `SELECT p.result_cipher FROM public.historical_jobs j JOIN public.historical_pages p USING(organization_id,job_id)
 WHERE j.organization_id=$1 AND j.job_id=$2 AND j.actor_id=$3 AND j.key_id=$4 AND j.authority=$5 AND j.expires_at=$6
 AND j.state='complete' AND j.expires_at>clock_timestamp() AND p.page_index=$7`, expected.Organization, expected.Job, expected.Actor, expected.KeyID, expected.Authority, time.UnixMicro(expected.ExpiresMicros), expected.Index).Scan(&result)
	if err != nil {
		return nil, errHistoricalArtifactEvidence
	}
	return result, nil
}
