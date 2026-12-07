package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

func recoveryJournalMembershipRevocationID(org, actor, user, profile, generation string) string {
	sum := sha256.Sum256([]byte("milvago/recovery/membership-revocation/v1\x00" + org + "\x00" + actor + "\x00" + user + "\x00" + profile + "\x00" + generation))
	return hex.EncodeToString(sum[:16])
}

func memberVersionConflict() error {
	return apiError{409, "membership_changed", "This member's access changed. Refresh the list and try again."}
}
func membershipJournalUnavailable() error {
	return apiError{503, "recovery_journal_unavailable", "The membership change could not be confirmed. Retry shortly."}
}

// Deleting a nearer membership can reveal broader inherited authority. Until
// the permissive-decision protocol covers that case, it cannot use this locally
// committed restrictive path, even if an ancestor manager authorized the HTTP call.
func membershipRemovalRevealsAncestor(ctx context.Context, tx pgx.Tx, org, user string) (bool, error) {
	var above bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.user_organizations($1) u JOIN public.organizations o ON o.parent_id=u.id WHERE o.id=$2)`, user, org).Scan(&above)
	return above, err
}

func invalidateMemberSubtreeSessions(ctx context.Context, tx pgx.Tx, org, user string) error {
	_, err := tx.Exec(ctx, `WITH RECURSIVE down(org) AS (SELECT $2::uuid UNION ALL SELECT o.id FROM public.organizations o JOIN down ON o.parent_id=down.org)
 DELETE FROM public.sessions WHERE user_id=$1 AND organization_id IN(SELECT org FROM down)`, user, org)
	return err
}

// The caller has authorized members.manage, rejected self-modification and
// locked the organization. A retry reuses its first incarnation and ciphertext,
// never a newly invited membership with the same user UUID.
func (a *App) removeMemberWithRecoveryJournal(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session, id, generation string) error {
	authority := a.recoveryJournal
	if authority == nil || !authority.creator.valid() || authority.client == nil || authority.client.instance != authority.creator.instance {
		return membershipJournalUnavailable()
	}
	if !recoveryJournalUUID(generation) {
		return memberVersionConflict()
	}
	if _, err := tx.Exec(r.Context(), `SELECT pg_catalog.set_config('milvago.recovery_instance',$1,true)`, authority.creator.instance); err != nil {
		return membershipJournalUnavailable()
	}
	var profile string
	if err := tx.QueryRow(r.Context(), `SELECT public.recovery_journal_membership_epoch($1,$2)::text`, s.OrganizationID, authority.creator.instance).Scan(&profile); err != nil || !recoveryJournalUUID(profile) {
		return membershipJournalUnavailable()
	}
	fact := recoveryJournalFact{Version: 1, Organization: s.OrganizationID, TargetType: "membership", Target: id, Profile: profile, MembershipGeneration: generation}
	eventID := recoveryJournalMembershipRevocationID(s.OrganizationID, s.UserID, id, profile, generation)
	event, _, found, err := authority.creator.status(r.Context(), tx, s.OrganizationID, eventID)
	if err != nil {
		return membershipJournalUnavailable()
	}
	if found {
		original, err := openRecoveryJournalFact(authority.creator.keys[event.KeyID], event)
		if err != nil || event.Kind != "revoke_identity" || original != fact {
			return membershipJournalUnavailable()
		}
	} else {
		var previous, current string
		err := tx.QueryRow(r.Context(), `SELECT role,recovery_generation::text FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=$2 FOR UPDATE`, s.OrganizationID, id).Scan(&previous, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return apiError{404, "member_not_found", "This member does not belong to the organization."}
		}
		if err != nil {
			return err
		}
		if current != generation {
			return memberVersionConflict()
		}
		if err = checkMemberAuthority(r, tx, s, id, previous, ""); err != nil {
			return err
		}
		if err = checkLastMemberOwner(r, tx, previous, ""); err != nil {
			return err
		}
		inherited, err := membershipRemovalRevealsAncestor(r.Context(), tx, s.OrganizationID, id)
		if err != nil {
			return err
		}
		if inherited {
			return membershipJournalUnavailable()
		}
		deleted, err := tx.Exec(r.Context(), `DELETE FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=$2 AND recovery_generation=$3`, s.OrganizationID, id, generation)
		if err != nil {
			return err
		}
		if deleted.RowsAffected() != 1 {
			return memberVersionConflict()
		}
		if err = invalidateMemberSubtreeSessions(r.Context(), tx, s.OrganizationID, id); err != nil {
			return err
		}
		if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "member.remove", id); err != nil {
			return err
		}
	}
	accepted, err := commitAuthorizedRecoveryIntent(r.Context(), tx, authority.creator, authority.client, s.OrganizationID, eventID, "revoke_identity", fact)
	if err != nil || accepted.Record.Sequence == 0 {
		w.Header().Set("Retry-After", "2")
		return membershipJournalUnavailable()
	}
	reply(w, http.StatusOK, map[string]string{"id": id, "role": ""})
	return nil
}

func applyRecoveryJournalMembershipRevocation(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact) error {
	if record.Envelope.Kind != "revoke_identity" || fact.TargetType != "membership" || !fact.valid("revoke_identity") {
		return errRecoveryJournalFactPending
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.app_config,ONLY public.organizations,ONLY public.users,ONLY public.memberships,
 ONLY public.roles,ONLY public.settings,ONLY public.ldap_directories,ONLY public.sso_domains IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if err := validateHumanPrincipalRetirement(ctx, tx); err != nil {
		return err
	}
	if err := validateHumanAuthorityPolicies(ctx, tx); err != nil {
		return err
	}
	if err := validateRecoveryMembershipEpoch(ctx, tx, fact.Profile); err != nil {
		return err
	}
	var bound bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.recovery_membership_binding WHERE instance=nullif(current_setting('milvago.recovery_instance',true),'') AND epoch=$1 AND sequence<$2)`, fact.Profile, record.Sequence).Scan(&bound); err != nil || !bound {
		return errRecoveryJournalEvidence
	}
	var current string
	err := tx.QueryRow(ctx, `SELECT recovery_generation::text FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=$2 FOR UPDATE`, fact.Organization, fact.Target).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if current != fact.MembershipGeneration {
		return nil
	}
	inherited, err := membershipRemovalRevealsAncestor(ctx, tx, fact.Organization, fact.Target)
	if err != nil {
		return err
	}
	if inherited {
		return errRecoveryJournalFactPending
	}
	deleted, err := tx.Exec(ctx, `DELETE FROM ONLY public.memberships WHERE organization_id=$1 AND user_id=$2 AND recovery_generation=$3`, fact.Organization, fact.Target, fact.MembershipGeneration)
	if err != nil {
		return err
	}
	if deleted.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	return invalidateMemberSubtreeSessions(ctx, tx, fact.Organization, fact.Target)
}

// The returned generation is an optimistic incarnation token, never a right.
// Admission refuses an older view shape before the JSON query can fail at run time.
func validateMembershipVersionView(ctx context.Context, tx pgx.Tx) error {
	_, source, ok := strings.Cut(migration, "CREATE OR REPLACE FUNCTION subtree_members(identity_id uuid, root_org uuid)")
	if !ok {
		return errRecoveryJournalEvidence
	}
	body, err := membershipRecoveryFunctionBody(source, "$$")
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT p.proowner='milvago_lookup'::regrole AND p.prosecdef AND p.proretset AND p.prorettype='record'::regtype
 AND p.prokind='f' AND p.provolatile='v' AND p.pronargs=2 AND p.provariadic=0 AND p.pronargdefaults=0
 AND p.proargnames=ARRAY['identity_id','root_org','organization_id','organization_name','member_id','email','display_name','role','identity_type','language','membership_generation']
 AND p.proallargtypes=ARRAY['uuid'::regtype::oid,'uuid'::regtype::oid,'uuid'::regtype::oid,'text'::regtype::oid,'uuid'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'uuid'::regtype::oid]
 AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=public, pg_temp'] AND p.prosrc=$1
 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('public.subtree_members(uuid,uuid)')`, body).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("membership version view is unavailable; resume schema migration")
	}
	return nil
}
