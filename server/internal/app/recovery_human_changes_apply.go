package app

import (
	"context"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
)

func recoveryHumanDeltaPriorRows(graph recoveryHumanGraph) map[string]any {
	rows := map[string]any{"bootstrap\x00" + graph.Root + "\x00": graph.Bootstrap}
	for _, v := range graph.Organizations {
		rows["organization\x00"+v.ID+"\x00"+v.ID] = v
	}
	for _, v := range graph.Principals {
		rows["principal\x00\x00"+v.ID] = v
	}
	for _, v := range graph.Roles {
		rows["role\x00"+v.Organization+"\x00"+v.Name] = v
	}
	for _, v := range graph.Memberships {
		rows["membership\x00"+v.Organization+"\x00"+v.Principal] = v
	}
	for _, v := range graph.Directories {
		rows["directory\x00"+v.Organization+"\x00"] = v
	}
	for _, v := range graph.Domains {
		rows["domain\x00"+v.Organization+"\x00"+v.Domain] = v
	}
	return rows
}

func recoveryHumanDeltaPayload(change recoveryHumanChange) any {
	switch change.Kind {
	case "bootstrap":
		return *change.Bootstrap
	case "organization":
		return *change.OrganizationValue
	case "principal":
		return *change.Principal
	case "role":
		return *change.Role
	case "membership":
		return *change.Membership
	case "directory":
		return *change.Directory
	case "domain":
		return *change.Domain
	}
	return nil
}

// The complete graphs have already been validated under the checkpoint and
// human-table fences. Write at most the supplied 64 rows, never rebuild a whole
// collection. Retained business foreign keys continue to reference the same IDs.
func applyRecoveryHumanChanges(ctx context.Context, tx pgx.Tx, before, after recoveryHumanGraph, delta recoveryHumanDelta, instance string, sequence uint64) error {
	// The pre-existing membership-role trigger uses unqualified application
	// tables, as in genesis restoration. Catalog functions still resolve first.
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,public,pg_temp; SET LOCAL row_security=on`); err != nil {
		return err
	}
	prior := recoveryHumanDeltaPriorRows(before)
	changes := make([]recoveryHumanChange, 0, len(delta.Changes))
	for _, change := range delta.Changes {
		if !change.Remove && reflect.DeepEqual(prior[humanChangeKey(change)], recoveryHumanDeltaPayload(change)) {
			continue
		}
		changes = append(changes, change)
	}
	scoped := func(org string) error {
		_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('milvago.organization_id',$1,true)`, org)
		return err
	}
	execOne := func(sql string, args ...any) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errRecoveryJournalEvidence
		}
		return nil
	}
	organizationChanges := map[string]recoveryHumanOrganization{}
	for _, c := range changes {
		if c.Kind == "organization" {
			if c.Remove {
				return errRecoveryHumanRetirementPending
			}
			if old, exists := prior[humanChangeKey(c)].(recoveryHumanOrganization); exists && old.Parent != c.OrganizationValue.Parent {
				return errRecoveryJournalFactPending
			}
			organizationChanges[c.Key] = *c.OrganizationValue
		}
	}
	order, err := recoveryHumanRestoreOrganizationOrder(after)
	if err != nil {
		return err
	}
	for _, v := range order {
		if _, ok := organizationChanges[v.ID]; !ok {
			continue
		}
		old, exists := prior["organization\x00"+v.ID+"\x00"+v.ID].(recoveryHumanOrganization)
		if exists {
			// Existing identity and ancestry stay immutable; an UPSERT would run
			// insertion guards before discovering this existing row.
			err = execOne(`UPDATE ONLY public.organizations SET name=$2 WHERE id=$1`, v.ID, v.Name)
		} else {
			err = execOne(`INSERT INTO public.organizations(id,name,parent_id) VALUES($1,$2,nullif($3,'')::uuid)`, v.ID, v.Name, v.Parent)
		}
		if err != nil {
			return err
		}
		if err = scoped(v.ID); err != nil {
			return err
		}
		if !exists || old.RequireMFA != v.RequireMFA {
			if err = execOne(`INSERT INTO public.settings(organization_id,require_mfa) VALUES($1,$2) ON CONFLICT(organization_id) DO UPDATE SET require_mfa=excluded.require_mfa`, v.ID, v.RequireMFA); err != nil {
				return err
			}
		}
	}
	// Remove exact membership incarnations before retiring principals or roles.
	for _, c := range changes {
		if c.Kind != "membership" || !c.Remove {
			continue
		}
		old, ok := prior[humanChangeKey(c)].(recoveryHumanMembership)
		if !ok {
			return errRecoveryJournalEvidence
		}
		if err = scoped(c.Organization); err != nil {
			return err
		}
		if err = execOne(`DELETE FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=$2 AND recovery_generation=$3`, c.Organization, c.Key, old.Generation); err != nil {
			return err
		}
		if err = invalidateMemberSubtreeSessions(ctx, tx, c.Organization, c.Key); err != nil {
			return err
		}
	}
	retiring := false
	for _, c := range changes {
		if c.Kind == "principal" && c.Remove {
			retiring = true
		}
	}
	if retiring {
		if _, err = tx.Exec(ctx, `ALTER TABLE public.users DISABLE TRIGGER human_principal_retirement`); err != nil {
			return err
		}
		for _, c := range changes {
			if c.Kind != "principal" || !c.Remove {
				continue
			}
			if err = execOne(`UPDATE ONLY public.users SET recovery_retired=true,subject='retired:'||pg_catalog.gen_random_uuid()::text,
 realm='',email='',display_name='',username='',language='',identity_type='local',pending_invitation_until=NULL WHERE id=$1 AND NOT recovery_retired`, c.Key); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.users ENABLE ALWAYS TRIGGER human_principal_retirement`); err != nil {
			return err
		}
		if err = validateHumanPrincipalRetirement(ctx, tx); err != nil {
			return err
		}
	}
	for _, c := range changes {
		if c.Remove {
			continue
		}
		switch c.Kind {
		case "principal":
			v := *c.Principal
			if err = execOne(`INSERT INTO public.users(id,realm,subject,email,display_name,identity_type,language,username,pending_invitation_until)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO UPDATE SET email=excluded.email,display_name=excluded.display_name,
 identity_type=excluded.identity_type,language=excluded.language,username=excluded.username,pending_invitation_until=excluded.pending_invitation_until
 WHERE NOT users.recovery_retired AND users.realm=excluded.realm AND users.subject=excluded.subject`, v.ID, v.Realm, v.Subject, v.Email, v.DisplayName, v.IdentityType, v.Language, v.Username, recoveryHumanRestoreInstant(v.PendingInvitationUntil)); err != nil {
				return err
			}
		case "role":
			v := *c.Role
			if err = scoped(v.Organization); err != nil {
				return err
			}
			if err = execOne(`INSERT INTO public.roles(organization_id,name,permissions,builtin) VALUES($1,$2,$3,$4)
 ON CONFLICT(organization_id,name) DO UPDATE SET permissions=excluded.permissions,builtin=excluded.builtin`, v.Organization, v.Name, v.Permissions, v.Builtin); err != nil {
				return err
			}
		}
	}
	inserting := false
	for _, c := range changes {
		if c.Kind == "membership" && !c.Remove {
			if _, exists := prior[humanChangeKey(c)]; !exists {
				inserting = true
			}
		}
	}
	if inserting {
		if _, err = tx.Exec(ctx, `ALTER TABLE public.memberships DISABLE TRIGGER membership_recovery_generation`); err != nil {
			return err
		}
	}
	for _, c := range changes {
		if c.Kind != "membership" || c.Remove {
			continue
		}
		v := *c.Membership
		if err = scoped(v.Organization); err != nil {
			return err
		}
		if old, exists := prior[humanChangeKey(c)].(recoveryHumanMembership); exists {
			var known bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.recovery_human_membership_generations WHERE instance=$1 AND generation=$2 AND organization=$3 AND principal=$4)`, instance, old.Generation, old.Organization, old.Principal).Scan(&known); err != nil || !known {
				return errRecoveryJournalEvidence
			}
			if err = execOne(`UPDATE ONLY public.memberships SET role=$4 WHERE organization_id=$1 AND user_id=$2 AND recovery_generation=$3`, v.Organization, v.Principal, old.Generation, v.Role); err != nil {
				return err
			}
		} else {
			if err = recordRecoveryHumanGeneration(ctx, tx, instance, v, sequence, false); err != nil {
				return err
			}
			if err = execOne(`INSERT INTO public.memberships(organization_id,user_id,role,recovery_generation) VALUES($1,$2,$3,$4)`, v.Organization, v.Principal, v.Role, v.Generation); err != nil {
				return err
			}
		}
		if err = invalidateMemberSubtreeSessions(ctx, tx, v.Organization, v.Principal); err != nil {
			return err
		}
	}
	if inserting {
		if _, err = tx.Exec(ctx, `ALTER TABLE public.memberships ENABLE ALWAYS TRIGGER membership_recovery_generation`); err != nil {
			return err
		}
		if err = validateMembershipRecoveryGenerationGuard(ctx, tx); err != nil {
			return err
		}
	}
	for _, c := range changes {
		switch c.Kind {
		case "directory":
			if err = scoped(c.Organization); err != nil {
				return err
			}
			if c.Remove {
				err = execOne(`DELETE FROM ONLY public.ldap_directories WHERE organization_id=$1`, c.Organization)
			} else {
				v := *c.Directory
				err = saveDirectory(ctx, tx, v.Organization, v.Component, v.Configuration)
			}
		case "domain":
			if err = scoped(c.Organization); err != nil {
				return err
			}
			if c.Remove {
				err = execOne(`DELETE FROM ONLY public.sso_domains WHERE organization_id=$1 AND domain=$2`, c.Organization, c.Key)
			} else {
				v := *c.Domain
				err = execOne(`INSERT INTO public.sso_domains(organization_id,domain,challenge,verified_at,created_at) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(organization_id,domain) DO UPDATE SET challenge=excluded.challenge,verified_at=excluded.verified_at,created_at=excluded.created_at`, v.Organization, v.Domain, v.Challenge, recoveryHumanRestoreInstant(v.VerifiedAt), time.UnixMicro(v.CreatedAt).UTC())
			}
		case "role":
			if c.Remove {
				if err = scoped(c.Organization); err != nil {
					return err
				}
				err = execOne(`DELETE FROM ONLY public.roles WHERE organization_id=$1 AND name=$2 AND NOT builtin`, c.Organization, c.Key)
			}
		case "bootstrap":
			v := *c.Bootstrap
			err = execOne(`UPDATE ONLY public.app_config SET bootstrap_email=$1,bootstrap_consumed=$2 WHERE singleton`, v.Email, v.Consumed)
		}
		if err != nil {
			return err
		}
	}
	actual, err := readRecoveryHumanGraph(ctx, tx)
	if err != nil {
		return err
	}
	want, err := after.humanDeltaStateHash()
	if err != nil {
		return err
	}
	got, err := actual.humanDeltaStateHash()
	if err != nil || got != want {
		return errRecoveryJournalEvidence
	}
	return nil
}
