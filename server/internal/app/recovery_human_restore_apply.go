package app

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var errRecoveryHumanRetirementPending = errors.New("human recovery needs retirement of restored state absent from the accepted graph")

// This transaction replaces human authority only. Business data, audit rows and
// their principal IDs are preserved. Older rows outside the accepted graph need
// a separate retirement protocol; silently retaining their authority is unsafe.
func restoreRecoveryHumanGraph(ctx context.Context, tx pgx.Tx, graph recoveryHumanGraph) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.app_config,ONLY public.organizations,ONLY public.users,ONLY public.memberships,
 ONLY public.roles,ONLY public.settings,ONLY public.ldap_directories,ONLY public.sso_domains IN ACCESS EXCLUSIVE MODE NOWAIT;
 SET LOCAL search_path=pg_catalog,public,pg_temp; SET LOCAL row_security=on`); err != nil {
		return err
	}
	if err := validateRecoveryHumanRestoreRelations(ctx, tx); err != nil {
		return err
	}
	legacy, scoped, err := validateHumanPrincipalNamespace(ctx, tx, true)
	if err != nil || legacy || !scoped {
		return errRecoveryJournalEvidence
	}
	if err := validateRecoveryMembershipEpoch(ctx, tx, graph.Profile); err != nil {
		return err
	}
	var root string
	if err := tx.QueryRow(ctx, `SELECT organization_id::text FROM public.app_config WHERE singleton`).Scan(&root); err != nil || root != graph.Root {
		return errRecoveryJournalEvidence
	}
	order, err := recoveryHumanRestoreOrganizationOrder(graph)
	if err != nil {
		return err
	}
	existing, err := checkRecoveryHumanRestoredScope(ctx, tx, graph)
	if err != nil {
		return err
	}
	for _, org := range order {
		if existing[org.ID] {
			if tag, err := tx.Exec(ctx, `UPDATE ONLY public.organizations SET name=$2 WHERE id=$1`, org.ID, org.Name); err != nil || tag.RowsAffected() != 1 {
				return errRecoveryJournalEvidence
			}
		} else {
			if _, err := tx.Exec(ctx, `INSERT INTO public.organizations(id,name,parent_id) VALUES($1,$2,$3)`, org.ID, org.Name, org.Parent); err != nil {
				return err
			}
		}
	}
	// All four complete authority collections are named explicitly. RESTRICT
	// refuses unknown references; it never cascades into retained business data.
	if _, err := tx.Exec(ctx, `TRUNCATE TABLE ONLY public.memberships,ONLY public.roles,ONLY public.ldap_directories,ONLY public.sso_domains CONTINUE IDENTITY RESTRICT`); err != nil {
		return err
	}
	if err := recoveryHumanWriteRows(ctx, tx, graph.Principals, func(batch *pgx.Batch, v recoveryHumanPrincipal) {
		batch.Queue(`INSERT INTO public.users(id,realm,subject,email,display_name,identity_type,language,username,pending_invitation_until)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO UPDATE SET email=excluded.email,display_name=excluded.display_name,
 identity_type=excluded.identity_type,language=excluded.language,username=excluded.username,pending_invitation_until=excluded.pending_invitation_until
 WHERE users.realm=excluded.realm AND users.subject=excluded.subject`, v.ID, v.Realm, v.Subject, v.Email, v.DisplayName, v.IdentityType, v.Language, v.Username, recoveryHumanRestoreInstant(v.PendingInvitationUntil))
	}); err != nil {
		return err
	}
	roles := map[string][]recoveryHumanRole{}
	members := map[string][]recoveryHumanMembership{}
	directories := map[string][]recoveryHumanDirectory{}
	domains := map[string][]recoveryHumanDomain{}
	for _, v := range graph.Roles {
		roles[v.Organization] = append(roles[v.Organization], v)
	}
	for _, v := range graph.Memberships {
		members[v.Organization] = append(members[v.Organization], v)
	}
	for _, v := range graph.Directories {
		directories[v.Organization] = append(directories[v.Organization], v)
	}
	for _, v := range graph.Domains {
		domains[v.Organization] = append(domains[v.Organization], v)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.memberships DISABLE TRIGGER membership_recovery_generation`); err != nil {
		return err
	}
	for _, org := range order {
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('milvago.organization_id',$1,true)`, org.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.settings(organization_id,require_mfa) VALUES($1,$2)
 ON CONFLICT(organization_id) DO UPDATE SET require_mfa=excluded.require_mfa`, org.ID, org.RequireMFA); err != nil {
			return err
		}
		if err := recoveryHumanWriteRows(ctx, tx, roles[org.ID], func(batch *pgx.Batch, v recoveryHumanRole) {
			batch.Queue(`INSERT INTO public.roles(organization_id,name,permissions,builtin) VALUES($1,$2,$3,$4)`, v.Organization, v.Name, v.Permissions, v.Builtin)
		}); err != nil {
			return err
		}
		if err := recoveryHumanWriteRows(ctx, tx, members[org.ID], func(batch *pgx.Batch, v recoveryHumanMembership) {
			batch.Queue(`INSERT INTO public.memberships(organization_id,user_id,role,recovery_generation) VALUES($1,$2,$3,$4)`, v.Organization, v.Principal, v.Role, v.Generation)
		}); err != nil {
			return err
		}
		for _, v := range directories[org.ID] {
			if err := saveDirectory(ctx, tx, v.Organization, v.Component, v.Configuration); err != nil {
				return err
			}
		}
		if err := recoveryHumanWriteRows(ctx, tx, domains[org.ID], func(batch *pgx.Batch, v recoveryHumanDomain) {
			batch.Queue(`INSERT INTO public.sso_domains(organization_id,domain,challenge,verified_at,created_at) VALUES($1,$2,$3,$4,$5)`, v.Organization, v.Domain, v.Challenge, recoveryHumanRestoreInstant(v.VerifiedAt), time.UnixMicro(v.CreatedAt).UTC())
		}); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_recovery_generation`); err != nil {
		return err
	}
	if err := validateMembershipRecoveryGenerationGuard(ctx, tx); err != nil {
		return err
	}
	if tag, err := tx.Exec(ctx, `UPDATE ONLY public.app_config SET bootstrap_email=$1,bootstrap_consumed=$2 WHERE singleton`, graph.Bootstrap.Email, graph.Bootstrap.Consumed); err != nil || tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	restored, err := readRecoveryHumanGraph(ctx, tx)
	if err != nil {
		return err
	}
	expected, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		return err
	}
	defer clear(expected)
	actual, err := encodeRecoveryHumanGraph(restored)
	if err != nil {
		return err
	}
	defer clear(actual)
	if !bytes.Equal(actual, expected) {
		return errRecoveryJournalEvidence
	}
	return nil
}

func validateRecoveryHumanRestoreRelations(ctx context.Context, tx pgx.Tx) error {
	return validateRecoveryHumanDeltaRelations(ctx, tx, false)
}

// Allow the pending write guard only after its complete private contract and
// idle state were validated under the same human-table locks.
func validateRecoveryHumanDeltaRelations(ctx context.Context, tx pgx.Tx, pendingGuard bool) error {
	legacy, scoped, err := validateHumanPrincipalNamespace(ctx, tx, true)
	if err != nil || legacy || !scoped {
		return errRecoveryJournalEvidence
	}
	seedTriggers, err := recoveryOrganizationSeedTriggers(ctx, tx)
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `WITH roots AS(SELECT c.* FROM pg_class c WHERE c.oid=ANY(ARRAY['public.app_config'::regclass,'public.organizations'::regclass,
 'public.users'::regclass,'public.memberships'::regclass,'public.roles'::regclass,'public.settings'::regclass,'public.ldap_directories'::regclass,'public.sso_domains'::regclass]))
 SELECT count(*)=8 AND bool_and(c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND CASE WHEN c.relname IN('app_config','organizations','users') THEN NOT c.relrowsecurity AND NOT c.relforcerowsecurity ELSE c.relrowsecurity AND c.relforcerowsecurity END
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal AND NOT(
 (c.relname='memberships' AND t.tgname IN('membership_role_valid','membership_recovery_generation','membership_active_principal') AND t.tgenabled IN('O','A') AND (t.tgtype&32)=0)
 OR(c.relname='users' AND t.tgname='human_principal_retirement' AND t.tgenabled='A')
 OR(c.relname='organizations' AND $1 AND t.tgname='organization_ancestry' AND t.tgenabled IN('O','A') AND (t.tgtype&32)=0)
 OR(c.relname='organizations' AND t.oid=ANY($3::oid[]))
 OR($2 AND t.tgname='recovery_human_authority_write' AND t.tgenabled='A' AND t.tgtype=62 AND t.tgfoid=to_regprocedure('public.require_recovery_human_authority_write()'))
 OR(c.relname='settings' AND t.tgenabled IN('O','A') AND (t.tgtype&60)=16 AND cardinality(t.tgattr)>0
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='require_mfa' AND a.attnum=ANY(t.tgattr)))))) FROM roots c`, Edition == "commercial", pendingGuard, seedTriggers).Scan(&valid)
	if err != nil || !valid {
		return errRecoveryJournalEvidence
	}
	if err := validateHumanPrincipalRetirement(ctx, tx); err != nil {
		return err
	}
	return validateHumanAuthorityPolicies(ctx, tx)
}

func checkRecoveryHumanRestoredOrganizations(ctx context.Context, tx pgx.Tx, graph recoveryHumanGraph) (map[string]bool, error) {
	orgs := make(map[string]recoveryHumanOrganization, len(graph.Organizations))
	for _, v := range graph.Organizations {
		orgs[v.ID] = v
	}
	existing := map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT id::text,coalesce(parent_id::text,'') FROM ONLY public.organizations LIMIT $1`, recoveryHumanGraphRows+1)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, parent string
		if err := rows.Scan(&id, &parent); err != nil {
			rows.Close()
			return nil, err
		}
		v, ok := orgs[id]
		if !ok {
			rows.Close()
			return nil, errRecoveryHumanRetirementPending
		}
		if v.Parent != parent || len(existing) >= recoveryHumanGraphRows {
			rows.Close()
			return nil, errRecoveryJournalEvidence
		}
		existing[id] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	return existing, nil
}

func checkRecoveryHumanRestoredScope(ctx context.Context, tx pgx.Tx, graph recoveryHumanGraph) (map[string]bool, error) {
	existing, err := checkRecoveryHumanRestoredOrganizations(ctx, tx, graph)
	if err != nil {
		return nil, err
	}
	principals := make(map[string]recoveryHumanPrincipal, len(graph.Principals))
	for _, v := range graph.Principals {
		principals[v.ID] = v
	}
	rows, err := tx.Query(ctx, `SELECT id::text,CASE WHEN octet_length(realm)<=16384 THEN realm END,CASE WHEN octet_length(subject)<=16384 THEN subject END
 FROM ONLY public.users WHERE NOT recovery_retired ORDER BY id LIMIT $1`, recoveryHumanGraphRows-len(existing)+1)
	if err != nil {
		return nil, err
	}
	count := len(existing)
	for rows.Next() {
		var id, realm, subject string
		if err := rows.Scan(&id, &realm, &subject); err != nil {
			rows.Close()
			return nil, err
		}
		v, ok := principals[id]
		if !ok {
			rows.Close()
			return nil, errRecoveryHumanRetirementPending
		}
		if v.Realm != realm || v.Subject != subject || count >= recoveryHumanGraphRows {
			rows.Close()
			return nil, errRecoveryJournalEvidence
		}
		count++
	}
	err = rows.Err()
	rows.Close()
	return existing, err
}

func recoveryHumanRestoreOrganizationOrder(graph recoveryHumanGraph) ([]recoveryHumanOrganization, error) {
	children := map[string][]recoveryHumanOrganization{}
	parents := map[string]string{}
	homes := map[string]string{"": graph.Root}
	principals := map[string]string{}
	var root recoveryHumanOrganization
	for _, v := range graph.Organizations {
		parents[v.ID] = v.Parent
		children[v.Parent] = append(children[v.Parent], v)
		if v.ID == graph.Root {
			root = v
		} else {
			homes[childRealm(v.ID)] = v.ID
		}
	}
	for _, v := range graph.Principals {
		principals[v.ID] = v.Realm
	}
	for _, v := range graph.Memberships {
		home, known := homes[principals[v.Principal]]
		if !known {
			return nil, errRecoveryJournalEvidence
		}
		current := v.Organization
		allowed := false
		for depth := 0; current != "" && depth < 20; depth++ {
			if current == home {
				allowed = true
				break
			}
			current = parents[current]
		}
		if !allowed {
			return nil, errRecoveryJournalEvidence
		}
	}
	order := []recoveryHumanOrganization{root}
	depths := map[string]int{root.ID: 1}
	for i := 0; i < len(order); i++ {
		for _, v := range children[order[i].ID] {
			if depths[order[i].ID] >= 20 {
				return nil, errRecoveryJournalEvidence
			}
			depths[v.ID] = depths[order[i].ID] + 1
			order = append(order, v)
		}
	}
	if len(order) != len(graph.Organizations) {
		return nil, errRecoveryJournalEvidence
	}
	return order, nil
}

func recoveryHumanRestoreInstant(value *int64) any {
	if value == nil {
		return nil
	}
	return time.UnixMicro(*value).UTC()
}

func recoveryHumanWriteRows[T any](ctx context.Context, tx pgx.Tx, values []T, queue func(*pgx.Batch, T)) error {
	for start := 0; start < len(values); start += 128 {
		batch := &pgx.Batch{}
		for _, v := range values[start:min(start+128, len(values))] {
			queue(batch, v)
		}
		results := tx.SendBatch(ctx, batch)
		for n := 0; n < batch.Len(); n++ {
			tag, err := results.Exec()
			if err != nil {
				_ = results.Close()
				return err
			}
			if tag.RowsAffected() != 1 {
				_ = results.Close()
				return errRecoveryJournalEvidence
			}
		}
		if err := results.Close(); err != nil {
			return err
		}
	}
	return nil
}
