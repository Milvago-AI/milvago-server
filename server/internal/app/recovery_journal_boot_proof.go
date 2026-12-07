package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errRecoveryBootProof = errors.New("restored database has no verified current boot proof")

const recoveryBootProofFunction = "public.recovery_journal_boot_proof(text,text)"
const recoveryBootProofFile = "MILVAGO_RECOVERY_BOOT_FILE"
const recoveryBootProofLegacyBody = `
BEGIN
 IF pg_is_in_recovery() OR current_setting('transaction_read_only')::boolean
 OR expected_instance !~ '^[0-9a-f]{32}$' OR expected_boot !~ '^[0-9a-f]{32}$'
 OR expected_instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'')
 OR expected_boot=repeat('0',32) THEN RETURN; END IF;
 RETURN QUERY SELECT c.sequence,c.record_hash,c.head,c.updated_at
 FROM public.recovery_journal_checkpoint c
 WHERE c.singleton AND c.instance=expected_instance AND c.boot=expected_boot AND NOT c.blocked
 AND c.identity_verified_at IS NOT NULL AND c.identity_verified_at<=c.updated_at
 AND c.identity_verified_at>=c.updated_at-interval '5 seconds'
 AND octet_length(c.head) BETWEEN 2 AND 4096 AND octet_length(c.record_hash)=32;
END;
`

const recoveryBootProofBody = `
BEGIN
 IF pg_is_in_recovery() OR current_setting('transaction_read_only')::boolean
 OR expected_instance !~ '^[0-9a-f]{32}$' OR expected_boot !~ '^[0-9a-f]{32}$'
 OR expected_instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'')
 OR expected_boot=repeat('0',32) THEN RETURN; END IF;
 IF pg_catalog.to_regclass('public.recovery_journal_boot_anchors') IS NOT NULL THEN
 RETURN QUERY SELECT a.sequence,a.record_hash,a.head,a.released_at
 FROM public.recovery_journal_boot_anchors a JOIN public.recovery_journal_checkpoint c ON c.instance=a.instance AND c.boot=a.boot
 WHERE c.singleton AND a.instance=expected_instance AND a.boot=expected_boot AND NOT c.blocked AND c.pending_erasure_hash IS NULL
 AND c.identity_verified_at=a.identity_verified_at AND c.head=a.head AND c.updated_at>=a.released_at
 AND c.sequence>=a.sequence AND (c.sequence<>a.sequence OR c.record_hash=a.record_hash);
 ELSE
 RETURN QUERY SELECT c.sequence,c.record_hash,c.head,c.updated_at
 FROM public.recovery_journal_checkpoint c
 WHERE c.singleton AND c.instance=expected_instance AND c.boot=expected_boot AND NOT c.blocked
 AND c.identity_verified_at IS NOT NULL AND c.identity_verified_at<=c.updated_at
 AND c.identity_verified_at>=c.updated_at-interval '5 seconds'
 AND octet_length(c.head) BETWEEN 2 AND 4096 AND octet_length(c.record_hash)=32;
 END IF;
END;
`

// This file is provisioned outside restored PostgreSQL data for each actual
// restore. An ordinary installation without the file has no restore contract.
type recoveryBootProof struct {
	Instance  string `json:"instance"`
	Boot      string `json:"boot"`
	Signing   string `json:"signing_key"`
	PublicHex string `json:"public_key"`
}

func (proof recoveryBootProof) valid() bool {
	return recoveryJournalHex(proof.Instance, 32) && recoveryJournalHex(proof.Boot, 32) &&
		proof.Boot != strings.Repeat("0", 32) && recoveryJournalHex(proof.Signing, 32) &&
		recoveryJournalHex(proof.PublicHex, 64) && proof.PublicHex != recoveryJournalRootHash
}

func loadRecoveryBootProof(c *Config) error {
	if _, configured := os.LookupEnv(recoveryBootProofFile); !configured {
		return nil
	}
	// Operational work requires a released boot. Controllers and the combined
	// migration role have separate admission and must not reuse a serving proof.
	if !recoveryOperationalRole(c.ProcessRole()) {
		return errRecoveryBootProof
	}
	wire, err := readRecoveryJournalConfigFile(recoveryBootProofFile)
	if err != nil || len(wire) > 1024 {
		return errRecoveryBootProof
	}
	var proof recoveryBootProof
	if decodeRecoveryJournalJSON(bytes.TrimSpace(wire), &proof) != nil || !proof.valid() {
		return errRecoveryBootProof
	}
	c.recoveryBoot = &proof
	return nil
}

type recoveryBootQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func requireRecoveryBootProofCatalog(ctx context.Context, conn recoveryBootQueryer, role string) error {
	return requireRecoveryBootProofCatalogBody(ctx, conn, role, recoveryBootProofBody)
}
func requireRecoveryBootProofCatalogBody(ctx context.Context, conn recoveryBootQueryer, role, body string) error {
	present, err := recoveryBootAnchorPresent(ctx, conn)
	if err != nil {
		return errRecoveryBootProof
	}
	if present {
		if err = validateRecoveryBootAnchorCatalog(ctx, conn); err != nil {
			return errRecoveryBootProof
		}
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(body, "\r\n", "\n")))
	var ready bool
	err = conn.QueryRow(ctx, `WITH owner AS(SELECT relowner FROM pg_class WHERE oid=to_regclass('public.organizations')),
 checkpoint AS(SELECT c.* FROM pg_class c JOIN owner o ON c.relowner=o.relowner
 WHERE c.oid=to_regclass('public.recovery_journal_checkpoint') AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid))
 SELECT EXISTS(SELECT 1 FROM checkpoint)
 AND EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN owner
 WHERE p.oid=to_regprocedure('public.recovery_journal_boot_proof(text,text)')
 AND p.proowner=owner.relowner AND p.prosecdef AND p.proisstrict AND p.proretset AND NOT p.proleakproof
 AND p.prokind='f' AND p.proparallel='u' AND p.provolatile='s' AND p.pronargs=2
 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prorettype='record'::regtype
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2
 AND p.proallargtypes=ARRAY['text'::regtype,'text'::regtype,'bigint'::regtype,'bytea'::regtype,'bytea'::regtype,'timestamptz'::regtype]::oid[]
 AND p.proargmodes=ARRAY['i','i','t','t','t','t']::"char"[]
 AND p.proargnames=ARRAY['expected_instance','expected_boot','sequence','record_hash','head','released_at']
 AND has_function_privilege($1::text,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=($1::text)::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 AND (SELECT count(*)=1 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname='recovery_journal_boot_proof')`,
		role, hex.EncodeToString(digest[:])).Scan(&ready)
	if err != nil || !ready {
		return errRecoveryBootProof
	}
	return nil
}

func initializeRecoveryBootProof(ctx context.Context, tx pgx.Tx, role string) error {
	if err := recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	if err := historicalJobRuntimePrincipal(ctx, tx, role); err != nil {
		return errRecoveryBootProof
	}
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp;
 SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/boot-proof',0));
 LOCK TABLE ONLY public.recovery_journal_checkpoint IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if err := validateRecoveryJournalCheckpoint(ctx, tx); err != nil {
		return errRecoveryBootProof
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname='recovery_journal_boot_proof'`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, err := tx.Exec(ctx, `CREATE FUNCTION public.recovery_journal_boot_proof(expected_instance text,expected_boot text)
 RETURNS TABLE(sequence bigint,record_hash bytea,head bytea,released_at timestamptz)
 LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE
 SET search_path=pg_catalog,pg_temp AS $bootproof$`+recoveryBootProofBody+`$bootproof$;
 REVOKE ALL ON FUNCTION `+recoveryBootProofFunction+` FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION `+recoveryBootProofFunction+` TO `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	if count > 0 {
		if err := requireRecoveryBootProofCatalog(ctx, tx, role); err != nil {
			if err = requireRecoveryBootProofCatalogBody(ctx, tx, role, recoveryBootProofLegacyBody); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `CREATE OR REPLACE FUNCTION public.recovery_journal_boot_proof(expected_instance text,expected_boot text)
 RETURNS TABLE(sequence bigint,record_hash bytea,head bytea,released_at timestamptz)
 LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER PARALLEL UNSAFE SET search_path=pg_catalog,pg_temp AS $bootproof$`+recoveryBootProofBody+`$bootproof$`); err != nil {
				return err
			}
		}
	}
	return requireRecoveryBootProofCatalog(ctx, tx, role)
}

const recoveryConnectionBootKey = "milvago.recovery.connection-boot"

type recoveryConnectionBoot struct {
	sequence             uint64
	recordHash, headHash [32]byte
	released             time.Time
}

func checkRecoveryBootProof(ctx context.Context, conn *pgx.Conn, role string, proof recoveryBootProof) error {
	return checkRecoveryBootProofMode(ctx, conn, role, proof, true)
}

func checkRecoveryBootProofMode(ctx context.Context, conn *pgx.Conn, role string, proof recoveryBootProof, durable bool) error {
	return checkRecoveryBootProofScope(ctx, conn, role, "", proof, durable)
}

func checkRecoveryBootProofScope(ctx context.Context, conn *pgx.Conn, role, workerRole string, proof recoveryBootProof, durable bool) error {
	if conn == nil || !proof.valid() {
		return errRecoveryBootProof
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	state := connectionDurability(conn.PgConn())
	if state.uncertain.Load() {
		return errRecoveryBootProof
	}
	raw, err := conn.Begin(ctx)
	if err != nil {
		return errRecoveryBootProof
	}
	tx := &databaseDurableTx{Tx: raw, state: state}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp`); err != nil {
		return errRecoveryBootProof
	}
	if workerRole == "" {
		err = requireRecoveryBootProofCatalog(ctx, tx, role)
	} else {
		err = requireRecoveryWorkerProofCatalog(ctx, tx, role, workerRole)
	}
	if err != nil {
		return err
	}
	// A transaction-local selector is only RLS context. The definer still
	// requires the exact out-of-band boot, and no role receives a new grant.
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, proof.Instance); err != nil {
		return errRecoveryBootProof
	}
	var sequence uint64
	var hash, wire []byte
	var released time.Time
	query := `SELECT sequence,record_hash,head,released_at FROM public.recovery_journal_boot_proof($1,$2)`
	if workerRole != "" {
		query = `SELECT sequence,record_hash,head,released_at FROM public.recovery_worker_boot_proof($1,$2)`
	}
	if err := tx.QueryRow(ctx, query,
		proof.Instance, proof.Boot).Scan(&sequence, &hash, &wire, &released); err != nil || len(hash) != 32 ||
		len(wire) > 4096 || released.IsZero() || released.After(time.Now().Add(2*time.Second)) {
		return errRecoveryBootProof
	}
	var head recoveryJournalHead
	if decodeRecoveryJournalJSON(wire, &head) != nil || head.Sequence != sequence {
		return errRecoveryBootProof
	}
	key, err := hex.DecodeString(proof.PublicHex)
	if err != nil {
		return errRecoveryBootProof
	}
	if err = verifyRecoveryJournalHead(ed25519.PublicKey(key), proof.Signing, proof.Instance,
		head.Challenge, sequence, hex.EncodeToString(hash), head, released); err != nil {
		return errRecoveryBootProof
	}
	identity := recoveryConnectionBoot{sequence: sequence, recordHash: [32]byte(hash), headHash: sha256.Sum256(wire), released: released.UTC()}
	if !durable {
		original, ok := conn.PgConn().CustomData()[recoveryConnectionBootKey].(recoveryConnectionBoot)
		if !ok || original != identity {
			return errRecoveryBootProof
		}
	}
	// Confirm durability once when the connection joins. Later borrows must
	// still prove this exact immutable release under the serving lock, but
	// pure reads must not manufacture another WAL record and fsync.
	if durable {
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return errRecoveryBootProof
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return errRecoveryBootProof
	}
	if durable {
		conn.PgConn().CustomData()[recoveryConnectionBootKey] = identity
	}
	return nil
}

// The control pool config is copied to the console and ingestion pools.
// Every borrowed connection holds a serving fence until release, including
// direct pool queries and transactions. Physical and non-API fencing is separate.
func attachRecoveryBootProof(cfg *pgxpool.Config, role string, proof recoveryBootProof) {
	previous := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if err := checkRecoveryBootProof(ctx, conn, role, proof); err != nil {
			return errRecoveryBootProof
		}
		if previous != nil {
			return previous(ctx, conn)
		}
		return nil
	}
	attachRecoveryServingFence(cfg, role, proof)
}
