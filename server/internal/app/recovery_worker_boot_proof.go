package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const recoveryWorkerProofFunction = "public.recovery_worker_boot_proof(text,text)"
const recoveryWorkerProofBody = `SELECT * FROM public.recovery_journal_boot_proof(expected_instance,expected_boot)`

func recoveryOperationalRole(role string) bool {
	switch role {
	case RoleAPI, RoleMaintenance, RoleExports, RolePartitions, RoleProjector, RoleIdentityMaintenance, RoleHealthMaintenance, RoleHistoricalMaintenance, RoleHistoricalWorker:
		return true
	default:
		return false
	}
}

// The projector gets only this opaque proof reader. Its principal must not gain
// direct access to the owner-only journal, checkpoints or identity rows.
func requireRecoveryWorkerProofCatalog(ctx context.Context, db recoveryBootQueryer, runtimeRole, workerRole string) error {
	if workerRole == runtimeRole {
		return errRecoveryBootProof
	}
	if err := requireRecoveryBootProofCatalog(ctx, db, runtimeRole); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(recoveryWorkerProofBody))
	var valid bool
	err := db.QueryRow(ctx, `WITH owner AS(SELECT relowner FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('public.organizations'))
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p CROSS JOIN owner o
 WHERE p.oid=pg_catalog.to_regprocedure('public.recovery_worker_boot_proof(text,text)')
 AND p.proowner=o.relowner AND p.prosecdef AND p.proisstrict AND p.proretset AND NOT p.proleakproof
 AND p.prokind='f' AND p.proparallel='u' AND p.provolatile='s' AND p.pronargs=2
 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prorettype='record'::regtype
 AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='sql')
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2
 AND p.proallargtypes=ARRAY['text'::regtype,'text'::regtype,'bigint'::regtype,'bytea'::regtype,'bytea'::regtype,'timestamptz'::regtype]::oid[]
 AND p.proargmodes=ARRAY['i','i','t','t','t','t']::"char"[]
 AND p.proargnames=ARRAY['expected_instance','expected_boot','sequence','record_hash','head','released_at']
 AND has_function_privilege($1::text,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
 WHERE a.grantee<>p.proowner AND NOT(a.grantee=($1::text)::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 AND (SELECT count(*)=1 FROM pg_catalog.pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname='recovery_worker_boot_proof')
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles r CROSS JOIN owner o WHERE r.rolname=$1 AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND r.rolconnlimit BETWEEN 2 AND 4 AND r.oid<>o.relowner
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=r.oid))`, workerRole, hex.EncodeToString(digest[:])).Scan(&valid)
	if err != nil || !valid {
		return errRecoveryBootProof
	}
	return nil
}

// A readmodel upgrade must still reject every unknown definer entry. Permit
// the optional proof reader only after verifying its complete contract.
func recoveryWorkerProofInstalled(ctx context.Context, tx pgx.Tx, workerRole string) (bool, error) {
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace='public'::regnamespace AND proname='recovery_worker_boot_proof'`).Scan(&count); err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	role, err := recoveryBootAnchorRuntimeRole(ctx, tx)
	if err != nil {
		return false, err
	}
	if err = requireRecoveryWorkerProofCatalog(ctx, tx, role, workerRole); err != nil {
		return false, err
	}
	return true, nil
}

func initializeRecoveryWorkerProof(ctx context.Context, tx pgx.Tx, instance, runtimeRole, workerRole string) error {
	if !recoveryJournalHex(instance, 32) || runtimeRole == workerRole {
		return errRecoveryBootProof
	}
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if err := recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, recoveryActivationFenceExclusive); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('milvago.recovery_instance',$1,true)`, instance); err != nil {
		return err
	}
	if err := requireRecoveryBootProofCatalog(ctx, tx, runtimeRole); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('milvago/recovery/worker-proof/v1',0))`); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace='public'::regnamespace AND proname='recovery_worker_boot_proof'`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		var safe bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.recovery_journal_checkpoint WHERE singleton AND instance=$2 AND blocked)
  AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=$1 AND r.rolcanlogin
  AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
  AND r.rolconnlimit BETWEEN 2 AND 4 AND r.oid<>current_user::regrole
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=r.oid))`, workerRole, instance).Scan(&safe); err != nil || !safe {
			return errRecoveryBootProof
		}
		if _, err := tx.Exec(ctx, `CREATE FUNCTION public.recovery_worker_boot_proof(expected_instance text,expected_boot text)
  RETURNS TABLE(sequence bigint,record_hash bytea,head bytea,released_at timestamptz)
  LANGUAGE sql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp AS $workerproof$`+recoveryWorkerProofBody+`$workerproof$;
  REVOKE ALL ON FUNCTION `+recoveryWorkerProofFunction+` FROM PUBLIC;
  GRANT EXECUTE ON FUNCTION `+recoveryWorkerProofFunction+` TO `+pgx.Identifier{workerRole}.Sanitize()); err != nil {
			return err
		}
	}
	return requireRecoveryWorkerProofCatalog(ctx, tx, runtimeRole, workerRole)
}

// This factory is only for ordinary operational processes. Recovery senders and
// migration controllers have separate protocols that must work while blocked.
func openRecoveryOperationalPool(ctx context.Context, c Config, cfg *pgxpool.Config) (*pgxpool.Pool, error) {
	if validateProcessRole(c.Role) != nil || !recoveryOperationalRole(c.ProcessRole()) || cfg == nil || cfg.ConnConfig == nil {
		return nil, errRecoveryBootProof
	}
	// Bound direct preflight and pooled constructors. pgx may finish a
	// constructor after an Acquire cancellation; Close must not wait minutes.
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	connectLimit := 5 * time.Second
	if deadline, ok := startup.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, errRecoveryBootProof
		}
		connectLimit = min(connectLimit, remaining)
	}
	if cfg.ConnConfig.ConnectTimeout <= 0 || cfg.ConnConfig.ConnectTimeout > connectLimit {
		cfg.ConnConfig.ConnectTimeout = connectLimit
	}
	ctx = startup
	if c.recoveryBoot == nil {
		if err := preflightRecoveryAuthorityAbsent(ctx, cfg); err != nil {
			return nil, errRecoveryBootProof
		}
		attachRecoveryAuthorityAbsenceGuard(cfg)
	} else {
		if !c.recoveryBoot.valid() {
			return nil, errRecoveryBootProof
		}
		role := c.RuntimeRole
		if role == "" {
			role = "milvago_runtime"
		}
		if c.ProcessRole() == RoleProjector {
			if c.ProjectorRole == "" {
				return nil, errRecoveryBootProof
			}
			attachRecoveryWorkerBootProof(cfg, role, c.ProjectorRole, *c.recoveryBoot)
		} else {
			attachRecoveryBootProof(cfg, role, *c.recoveryBoot)
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errRecoveryBootProof
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errRecoveryBootProof
	}
	return pool, nil
}

func attachRecoveryWorkerBootProof(cfg *pgxpool.Config, runtimeRole, workerRole string, proof recoveryBootProof) {
	previous := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if err := checkRecoveryBootProofScope(ctx, conn, runtimeRole, workerRole, proof, true); err != nil {
			return errRecoveryBootProof
		}
		if previous != nil {
			return previous(ctx, conn)
		}
		return nil
	}
	attachRecoveryProofFence(cfg, proof.Instance, func(ctx context.Context, conn *pgx.Conn) error {
		return checkRecoveryBootProofScope(ctx, conn, runtimeRole, workerRole, proof, false)
	})
}
