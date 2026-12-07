package app

import (
	"context"
	"time"
)

// A suffix scan is progress, never an authorization to reopen. The ordinary
// genesis application must still check the complete active scope. Restarting at
// the beginning is safe because committed tombstones cannot be reactivated.
func (target *recoveryHumanPostgresTarget) retireHumanPrincipals(ctx context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, fact recoveryJournalFact, after string, maximum int) (string, int, int, error) {
	fail := func(err error) (string, int, int, error) { return after, 0, 0, err }
	if maximum < 1 || maximum > 128 || (after != "" && !recoveryJournalUUID(after)) || target == nil || target.recoveryJournalPostgresTarget == nil || target.applyFact == nil || !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) || !fact.valid("human_genesis") || record.Envelope.Kind != "human_genesis" {
		return fail(errRecoveryJournalEvidence)
	}
	actual, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, expected.Sequence+1, expected.Hash, record)
	if err != nil || actual != digest {
		return fail(errRecoveryJournalEvidence)
	}
	opened, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || opened != fact {
		return fail(errRecoveryJournalEvidence)
	}
	manifest, err := recoveryHumanGenesisFromFact(opened)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return fail(err)
	}
	defer rollbackReadmodelWork(tx)
	cursor, pending, err := target.lockedState(ctx, tx)
	if err != nil || cursor != expected || pending != nil {
		return fail(errRecoveryJournalEvidence)
	}
	_, savedHash, err := target.cachedHumanRecord(ctx, tx, -1)
	if err != nil || savedHash != digest {
		return fail(errRecoveryJournalEvidence)
	}
	var bound bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.recovery_human_genesis_binding WHERE instance=$1)`, target.instance).Scan(&bound); err != nil || bound {
		return fail(errRecoveryJournalEvidence)
	}
	if err = validateRecoveryMembershipEpoch(ctx, tx, manifest.Profile); err != nil {
		return fail(err)
	}
	graph, err := target.assembleHumanGenesis(ctx, tx, record, fact, manifest, expected)
	if err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.app_config,ONLY public.organizations,ONLY public.users,ONLY public.memberships,
 ONLY public.roles,ONLY public.settings,ONLY public.ldap_directories,ONLY public.sso_domains IN ACCESS EXCLUSIVE MODE NOWAIT;
 SET LOCAL search_path=pg_catalog,public,pg_temp; SET LOCAL row_security=on`); err != nil {
		return fail(err)
	}
	if err = validateRecoveryHumanRestoreRelations(ctx, tx); err != nil {
		return fail(err)
	}
	legacy, scoped, err := validateHumanPrincipalNamespace(ctx, tx, true)
	if err != nil || legacy || !scoped {
		return fail(errRecoveryJournalEvidence)
	}
	if err = validateHumanPrincipalRetirement(ctx, tx); err != nil {
		return fail(err)
	}
	var root string
	if err = tx.QueryRow(ctx, `SELECT organization_id::text FROM public.app_config WHERE singleton`).Scan(&root); err != nil || root != manifest.Root {
		return fail(errRecoveryJournalEvidence)
	}
	if _, err = recoveryHumanRestoreOrganizationOrder(graph); err != nil {
		return fail(err)
	}
	orgs, err := checkRecoveryHumanRestoredOrganizations(ctx, tx, graph)
	if err != nil {
		return fail(err)
	}
	principals := make(map[string]bool, len(graph.Principals))
	for _, v := range graph.Principals {
		principals[v.ID] = true
	}
	// Separate shapes keep the seek predicate available to the partial B-tree;
	// there is no OFFSET or nullable-parameter OR across accumulated tombstones.
	sql := `SELECT id::text FROM ONLY public.users WHERE NOT recovery_retired ORDER BY id LIMIT $1`
	args := []any{maximum}
	if after != "" {
		sql = `SELECT id::text FROM ONLY public.users WHERE NOT recovery_retired AND id>$2::uuid ORDER BY id LIMIT $1`
		args = append(args, after)
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return fail(err)
	}
	scanned := 0
	next := after
	extras := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return fail(err)
		}
		scanned++
		next = id
		if !principals[id] {
			extras = append(extras, id)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return fail(err)
	}
	if len(extras) > 0 {
		// Forced RLS remains active. Each local organization was checked against the
		// authenticated graph before removing every membership of these exact IDs.
		for org := range orgs {
			if _, err = tx.Exec(ctx, `SELECT pg_catalog.set_config('milvago.organization_id',$1,true)`, org); err != nil {
				return fail(err)
			}

			var before int64
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=ANY($2::uuid[])`, org, extras).Scan(&before); err != nil {
				return fail(err)
			}
			deleted, err := tx.Exec(ctx, `DELETE FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=ANY($2::uuid[])`, org, extras)
			if err != nil {
				return fail(err)
			}
			if deleted.RowsAffected() != before {
				return fail(errRecoveryJournalEvidence)
			}
			var remaining bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=ANY($2::uuid[]))`, org, extras).Scan(&remaining); err != nil {
				return fail(err)
			}
			if remaining {
				return fail(errRecoveryJournalEvidence)
			}
		}
		// A session variable would be forgeable by runtime SQL. Only this private
		// storage owner may temporarily disable the named guard, inside this TX.
		if _, err = tx.Exec(ctx, `ALTER TABLE public.users DISABLE TRIGGER human_principal_retirement`); err != nil {
			return fail(err)
		}
		tag, err := tx.Exec(ctx, `UPDATE ONLY public.users SET recovery_retired=true,subject='retired:'||pg_catalog.gen_random_uuid()::text,
 realm='',email='',display_name='',username='',language='',identity_type='local',pending_invitation_until=NULL
 WHERE id=ANY($1::uuid[]) AND NOT recovery_retired`, extras)
		if err != nil {
			return fail(err)
		}
		if tag.RowsAffected() != int64(len(extras)) {
			return fail(errRecoveryJournalEvidence)
		}

		var exact bool
		if err = tx.QueryRow(ctx, `SELECT count(*)=$2 AND bool_and(recovery_retired AND length(subject)=44 AND subject LIKE 'retired:%'
 AND realm='' AND email='' AND display_name='' AND username='' AND language='' AND identity_type='local' AND pending_invitation_until IS NULL)
 FROM ONLY public.users WHERE id=ANY($1::uuid[])`, extras, len(extras)).Scan(&exact); err != nil {
			return fail(err)
		}
		if !exact {
			return fail(errRecoveryJournalEvidence)
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.users ENABLE ALWAYS TRIGGER human_principal_retirement`); err != nil {
			return fail(err)
		}
		if err = validateHumanPrincipalRetirement(ctx, tx); err != nil {
			return fail(err)
		}
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return fail(err)
	}
	if err = tx.Commit(ctx); err != nil {
		return fail(err)
	}
	return next, scanned, len(extras), nil
}
