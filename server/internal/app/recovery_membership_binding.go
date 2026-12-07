package app

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_membership_binding.sql
var recoveryMembershipBindingSQL string

func initializeRecoveryMembershipBinding(ctx context.Context, tx pgx.Tx) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.recovery_membership_binding') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(ctx, recoveryMembershipBindingSQL); err != nil {
			return err
		}
	}
	if err := validateRecoveryMembershipBinding(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_membership_binding_contract (LIKE public.recovery_membership_binding) ON COMMIT DROP`); err != nil {
		return err
	}
	for _, check := range []string{`instance ~ '^[0-9a-f]{32}$'`, `epoch<>'00000000-0000-0000-0000-000000000000'::uuid`, `sequence>0`, `octet_length(record_hash)=32`} {
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_membership_binding_contract ADD CHECK (`+check+`)`); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `WITH expected AS(SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint
 WHERE conrelid='pg_temp.milvago_membership_binding_contract'::regclass AND contype='c'), actual AS(
 SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint WHERE conrelid='public.recovery_membership_binding'::regclass AND contype='c' AND convalidated)
 SELECT NOT EXISTS(SELECT expr FROM expected EXCEPT SELECT expr FROM actual)
 AND NOT EXISTS(SELECT expr FROM actual EXCEPT SELECT expr FROM expected)`).Scan(&valid); err != nil || !valid {
		return errors.New("recovery membership binding has incompatible constraints")
	}
	_, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_membership_binding_contract`)
	return err
}

func validateRecoveryMembershipBinding(ctx context.Context, tx pgx.Tx) error {
	body, err := membershipRecoveryFunctionBody(recoveryMembershipBindingSQL, "$binding$")
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND c.relowner=current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['instance','epoch','sequence','record_hash']
 AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['text','uuid','bigint','bytea']
 AND bool_and(attnotnull AND attgenerated='' AND attidentity='' AND NOT atthasdef)
 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND (SELECT count(*)=1 AND bool_and(p.polname='instance_scope' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$1) FROM pg_policy p WHERE p.polrelid=c.oid)
 AND (SELECT count(*)=4 AND bool_and(convalidated AND conenforced) FROM pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND (SELECT count(*)=1 AND bool_and(k.convalidated AND NOT k.condeferrable AND k.conkey=ARRAY[1::smallint]
 AND i.indisvalid AND i.indisready AND i.indisunique AND i.indisprimary AND i.indnkeyatts=1 AND i.indnatts=1
 AND i.indexprs IS NULL AND i.indpred IS NULL) FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p')
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE (conrelid=c.oid AND contype IN('f','u','x')) OR (confrelid=c.oid AND contype='f'))
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=2 AND bool_and(t.tgenabled='A' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.refuse_recovery_membership_binding_change()')
 AND ((t.tgname='recovery_membership_binding_no_rewrite' AND t.tgtype=27) OR(t.tgname='recovery_membership_binding_no_truncate' AND t.tgtype=34)))
 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.refuse_recovery_membership_binding_change()')
 AND p.proowner=c.relowner AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND p.prorettype='trigger'::regtype
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosrc=$2
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_class c WHERE c.oid=to_regclass('public.recovery_membership_binding')`,
		`instance=NULLIFcurrent_setting'milvago.recovery_instance'::text,true,''::text`, body).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("recovery membership binding has incompatible storage authority")
	}
	return nil
}

func validateRecoveryMembershipEpoch(ctx context.Context, tx pgx.Tx, epoch string) error {
	if !recoveryJournalUUID(epoch) {
		return errRecoveryJournalEvidence
	}
	if err := validateMembershipRecoveryProfile(ctx, tx); err != nil {
		return err
	}
	if err := validateMembershipRecoveryGenerationGuard(ctx, tx); err != nil {
		return err
	}
	var current string
	if err := tx.QueryRow(ctx, `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`).Scan(&current); err != nil || current != epoch {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (target *recoveryJournalPostgresTarget) applyMembershipProfile(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact, hash []byte) error {
	if record.Envelope.Kind != "membership_profile" || !fact.valid(record.Envelope.Kind) {
		return errRecoveryJournalEvidence
	}
	if err := validateRecoveryMembershipEpoch(ctx, tx, fact.Profile); err != nil {
		return err
	}
	var organization bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.organizations WHERE id=$1)`, fact.Organization).Scan(&organization); err != nil || !organization {
		return errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.recovery_membership_binding(instance,epoch,sequence,record_hash)
 VALUES($1,$2,$3,$4) ON CONFLICT(instance) DO NOTHING`, target.instance, fact.Profile, record.Sequence, hash); err != nil {
		return err
	}
	var epoch string
	var sequence uint64
	var saved []byte
	if err := tx.QueryRow(ctx, `SELECT epoch::text,sequence,record_hash FROM public.recovery_membership_binding WHERE instance=$1`, target.instance).Scan(&epoch, &sequence, &saved); err != nil || epoch != fact.Profile || sequence != record.Sequence || !bytes.Equal(saved, hash) {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (target *recoveryJournalPostgresTarget) checkMembershipProfile(ctx context.Context, tx pgx.Tx, head *recoveryJournalHead) error {
	var epoch string
	var sequence uint64
	var hash []byte
	err := tx.QueryRow(ctx, `SELECT epoch::text,sequence,record_hash FROM public.recovery_membership_binding WHERE instance=$1`, target.instance).Scan(&epoch, &sequence, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		if head != nil && head.ProfileSequence != 0 {
			return errRecoveryJournalEvidence
		}
		return nil
	}
	if err != nil {
		return err
	}
	if head != nil && (head.ProfileSequence != sequence || head.ProfileHash != hex.EncodeToString(hash) || sequence > head.Sequence) {
		return errRecoveryJournalEvidence
	}
	return validateRecoveryMembershipEpoch(ctx, tx, epoch)
}

func (target *recoveryJournalPostgresTarget) verifyRecoveryMembershipProfile(ctx context.Context, head recoveryJournalHead) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, err := target.cursor(ctx, tx)
	if err != nil || cursor.Sequence != head.Sequence || cursor.Hash != head.Hash {
		return errRecoveryJournalEvidence
	}
	if err := verifyRecoveryJournalHead(target.publicKeys[target.signingKey], target.signingKey, target.instance, head.Challenge, cursor.Sequence, cursor.Hash, head, time.Unix(head.Issued, 0)); err != nil {
		return err
	}
	return target.checkMembershipProfile(ctx, tx, &head)
}
