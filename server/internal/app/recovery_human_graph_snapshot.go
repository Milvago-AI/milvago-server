package app

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// This captures application data, not current identity or permission to serve.
// The caller must independently fence all serving processes and revalidate the
// boot and journal predecessor before publishing a genesis from this snapshot.
func (store *recoveryJournalIntentStore) snapshotHumanGraph(ctx context.Context, boot string) (recoveryHumanGraph, error) {
	if store == nil || store.pool == nil || store.sender || !recoveryJournalHex(store.instance, 32) || !recoveryJournalHex(boot, 32) {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := beginDatabaseTxOptions(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	defer rollbackReadmodelWork(tx)

	// REPEATABLE READ fixes its view at the first SELECT, including GUC reads.
	// Lock the known relations first so policy/catalog reads use one schema.
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.app_config,ONLY public.organizations,ONLY public.users,ONLY public.memberships,
 ONLY public.roles,ONLY public.settings,ONLY public.ldap_directories,ONLY public.sso_domains,
 ONLY public.membership_recovery_profile,ONLY public.recovery_journal_checkpoint IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return recoveryHumanGraph{}, err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'; SET LOCAL row_security=on`); err != nil {
		return recoveryHumanGraph{}, err
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, store.instance); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := recoveryHumanSnapshotOwner(ctx, tx); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := validateRecoveryJournalCheckpoint(ctx, tx); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := validateMembershipRecoveryProfile(ctx, tx); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := validateMembershipRecoveryGenerationGuard(ctx, tx); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := validateHumanPrincipalRetirement(ctx, tx); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := validateHumanAuthorityPolicies(ctx, tx); err != nil {
		return recoveryHumanGraph{}, err
	}
	var fenced bool
	if err := tx.QueryRow(ctx, `SELECT boot=$2 AND blocked AND identity_verified_at IS NULL AND head IS NULL
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.recovery_journal_checkpoint'::regclass AND NOT(convalidated AND conenforced))
 FROM public.recovery_journal_checkpoint WHERE singleton AND instance=$1`, store.instance, boot).Scan(&fenced); err != nil || !fenced {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	return readRecoveryHumanGraph(ctx, tx)
}

// Both callers establish owner authority, a closed boot and a stable schema.
// Keeping one bounded reader also verifies the writes before genesis commits.
func readRecoveryHumanGraph(ctx context.Context, tx pgx.Tx) (recoveryHumanGraph, error) {
	var err error
	graph := recoveryHumanGraph{Version: 1, Edition: Edition}
	if err := tx.QueryRow(ctx, `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`).Scan(&graph.Profile); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT organization_id::text,CASE WHEN octet_length(bootstrap_email)<=16384 THEN bootstrap_email END,bootstrap_consumed
 FROM public.app_config WHERE singleton`).Scan(&graph.Root, &graph.Bootstrap.Email, &graph.Bootstrap.Consumed); err != nil {
		return recoveryHumanGraph{}, err
	}
	budget := recoveryHumanSnapshotBudget{bytes: 1024 + len(graph.Bootstrap.Email)}
	if err := recoveryHumanSnapshotRows(ctx, tx, &budget, &graph.Organizations,
		`SELECT id::text,coalesce(parent_id::text,''),CASE WHEN octet_length(name)<=16384 THEN name END FROM public.organizations LIMIT $1`,
		func(row pgx.Row, v *recoveryHumanOrganization) error { return row.Scan(&v.ID, &v.Parent, &v.Name) }); err != nil {
		return recoveryHumanGraph{}, err
	}
	if err := recoveryHumanSnapshotRows(ctx, tx, &budget, &graph.Principals,
		`SELECT id::text,CASE WHEN octet_length(realm)<=16384 THEN realm END,CASE WHEN octet_length(subject)<=16384 THEN subject END,
 CASE WHEN octet_length(email)<=16384 THEN email END,CASE WHEN octet_length(display_name)<=16384 THEN display_name END,
 CASE WHEN octet_length(identity_type)<=16384 THEN identity_type END,CASE WHEN octet_length(language)<=16384 THEN language END,
 CASE WHEN octet_length(username)<=16384 THEN username END,pending_invitation_until FROM public.users WHERE NOT recovery_retired ORDER BY id LIMIT $1`,
		func(row pgx.Row, v *recoveryHumanPrincipal) error {
			var pending pgtype.Timestamptz
			if err := row.Scan(&v.ID, &v.Realm, &v.Subject, &v.Email, &v.DisplayName, &v.IdentityType, &v.Language, &v.Username, &pending); err != nil {
				return err
			}
			v.PendingInvitationUntil, err = recoveryHumanSnapshotTimestamp(pending, true)
			return err
		}); err != nil {
		return recoveryHumanGraph{}, err
	}
	for i := range graph.Organizations {
		org := &graph.Organizations[i]
		if _, err := tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org.ID); err != nil {
			return recoveryHumanGraph{}, err
		}
		if err := tx.QueryRow(ctx, `SELECT require_mfa FROM public.settings WHERE organization_id=$1`, org.ID).Scan(&org.RequireMFA); err != nil {
			return recoveryHumanGraph{}, err
		}
		// A NULL permission slice could look like a valid empty role. Refuse
		// its required boolean too when the stored set cannot be exported.
		if err := recoveryHumanSnapshotRows(ctx, tx, &budget, &graph.Roles,
			`SELECT organization_id::text,CASE WHEN octet_length(name)<=16384 THEN name END,
 CASE WHEN cardinality(permissions)<=1024 AND permissions<@$3::text[] THEN builtin END,
 CASE WHEN cardinality(permissions)<=1024 AND permissions<@$3::text[] THEN permissions END
 FROM public.roles WHERE organization_id=$2 LIMIT $1`,
			func(row pgx.Row, v *recoveryHumanRole) error {
				return row.Scan(&v.Organization, &v.Name, &v.Builtin, &v.Permissions)
			}, org.ID, permissionCatalog); err != nil {
			return recoveryHumanGraph{}, err
		}
		if err := recoveryHumanSnapshotRows(ctx, tx, &budget, &graph.Memberships,
			`SELECT organization_id::text,user_id::text,CASE WHEN octet_length(role)<=16384 THEN role END,recovery_generation::text
 FROM public.memberships WHERE organization_id=$2 LIMIT $1`,
			func(row pgx.Row, v *recoveryHumanMembership) error {
				return row.Scan(&v.Organization, &v.Principal, &v.Role, &v.Generation)
			}, org.ID); err != nil {
			return recoveryHumanGraph{}, err
		}
		if err := recoveryHumanSnapshotRows(ctx, tx, &budget, &graph.Directories,
			`SELECT organization_id::text,CASE WHEN octet_length(component_id)<=16384 THEN component_id END,
 CASE WHEN octet_length(name)<=16384 THEN name END,CASE WHEN octet_length(vendor)<=16384 THEN vendor END,
 CASE WHEN octet_length(connection_url)<=16384 THEN connection_url END,
 CASE WHEN octet_length(bind_dn)<=16384 THEN bind_dn END,CASE WHEN octet_length(users_dn)<=16384 THEN users_dn END,
 CASE WHEN octet_length(username_attribute)<=16384 THEN username_attribute END,CASE WHEN octet_length(rdn_attribute)<=16384 THEN rdn_attribute END,
 CASE WHEN octet_length(uuid_attribute)<=16384 THEN uuid_attribute END,CASE WHEN octet_length(user_object_classes)<=16384 THEN user_object_classes END,
 CASE WHEN octet_length(custom_filter)<=16384 THEN custom_filter END,search_scope,
 CASE WHEN octet_length(auth_type)<=16384 THEN auth_type END,start_tls,CASE WHEN octet_length(use_truststore)<=16384 THEN use_truststore END,
 connection_timeout_ms,read_timeout_ms,pagination
 FROM public.ldap_directories WHERE organization_id=$2 LIMIT $1`,
			func(row pgx.Row, v *recoveryHumanDirectory) error {
				d := &v.Configuration
				return row.Scan(&v.Organization, &v.Component, &d.Name, &d.Vendor, &d.ConnectionURL, &d.BindDN, &d.UsersDN, &d.UsernameAttribute,
					&d.RDNAttribute, &d.UUIDAttribute, &d.UserObjectClasses, &d.CustomFilter, &d.SearchScope, &d.AuthType, &d.StartTLS,
					&d.UseTruststore, &d.ConnectionTimeout, &d.ReadTimeout, &d.Pagination)
			}, org.ID); err != nil {
			return recoveryHumanGraph{}, err
		}
		if err := recoveryHumanSnapshotRows(ctx, tx, &budget, &graph.Domains,
			`SELECT organization_id::text,CASE WHEN octet_length(domain)<=16384 THEN domain END,
 CASE WHEN octet_length(challenge)<=16384 THEN challenge END,verified_at,created_at FROM public.sso_domains WHERE organization_id=$2 LIMIT $1`,
			func(row pgx.Row, v *recoveryHumanDomain) error {
				var verified, created pgtype.Timestamptz
				if err := row.Scan(&v.Organization, &v.Domain, &v.Challenge, &verified, &created); err != nil {
					return err
				}
				var err error
				if v.VerifiedAt, err = recoveryHumanSnapshotTimestamp(verified, true); err != nil {
					return err
				}
				instant, err := recoveryHumanSnapshotTimestamp(created, false)
				if err == nil {
					v.CreatedAt = *instant
				}
				return err
			}, org.ID); err != nil {
			return recoveryHumanGraph{}, err
		}
	}
	canonical, err := canonicalRecoveryHumanGraph(graph)
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	wire, err := encodeRecoveryHumanGraph(canonical)
	clear(wire)
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	return canonical, nil
}

func recoveryHumanSnapshotOwner(ctx context.Context, tx pgx.Tx) error {
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT current_user=session_user AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT pg_is_in_recovery() AND current_setting('transaction_isolation')='repeatable read' AND current_setting('transaction_read_only')::boolean
 AND current_setting('row_security')='on' AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
 AND current_setting('synchronous_commit') IN('on','remote_apply')
 AND (SELECT count(*)=10 AND bool_and(c.relowner=r.oid AND c.relkind='r' AND c.relpersistence='p'
 AND CASE WHEN c.relname IN('memberships','roles','settings','ldap_directories','sso_domains','membership_recovery_profile','recovery_journal_checkpoint')
 THEN c.relrowsecurity AND c.relforcerowsecurity ELSE NOT c.relrowsecurity END)
 FROM pg_class c WHERE c.oid=ANY(ARRAY['public.organizations'::regclass,'public.app_config'::regclass,'public.users'::regclass,
 'public.memberships'::regclass,'public.roles'::regclass,'public.settings'::regclass,'public.ldap_directories'::regclass,
 'public.sso_domains'::regclass,'public.membership_recovery_profile'::regclass,'public.recovery_journal_checkpoint'::regclass]))
 AND to_regclass('public.recovery_journal_records') IS NULL AND to_regclass('public.recovery_journal_identity') IS NULL
 AND to_regclass('public.recovery_journal_membership_profile') IS NULL
 AND to_regclass('public.recovery_journal_human_genesis') IS NULL FROM pg_roles r WHERE r.rolname=current_user`).Scan(&safe); err != nil || !safe {
		return errRecoveryJournalEvidence
	}
	return nil
}

type recoveryHumanSnapshotBudget struct {
	rows, bytes int
}

func recoveryHumanSnapshotRows[T any](ctx context.Context, tx pgx.Tx, budget *recoveryHumanSnapshotBudget, destination *[]T,
	query string, scan func(pgx.Row, *T) error, args ...any) error {
	parameters := append([]any{recoveryHumanGraphRows - budget.rows + 1}, args...)
	rows, err := tx.Query(ctx, query, parameters...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if budget.rows >= recoveryHumanGraphRows {
			return errRecoveryJournalEvidence
		}
		var value T
		if err := scan(rows, &value); err != nil {
			return err
		}
		wire, err := json.Marshal(value)
		if err != nil || len(wire)+1 > recoveryHumanGraphWireLimit-budget.bytes {
			clear(wire)
			return errRecoveryJournalEvidence
		}
		budget.rows++
		budget.bytes += len(wire) + 1
		clear(wire)
		*destination = append(*destination, value)
	}
	return rows.Err()
}

func recoveryHumanSnapshotTimestamp(value pgtype.Timestamptz, optional bool) (*int64, error) {
	if !value.Valid {
		if optional {
			return nil, nil
		}
		return nil, errRecoveryJournalEvidence
	}
	instant := value.Time.UTC()
	if value.InfinityModifier != pgtype.Finite || instant.Year() < 1 || instant.Year() > 9999 {
		return nil, errRecoveryJournalEvidence
	}
	micros := instant.UnixMicro()
	if !recoveryHumanInstant(micros) {
		return nil, errRecoveryJournalEvidence
	}
	return &micros, nil
}
