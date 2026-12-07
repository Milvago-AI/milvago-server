package app

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed identity_erasure_api.sql
var identityErasureAPISQL string

// Activation remains explicit until the complete erasure/restore protocol is
// installed. These entries never certify completion from source exhaustion.
func initializeIdentityErasureAPI(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	ready, err := identityBindingProtocolAvailable(ctx, tx)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("identity erasure API requires its binding protocol")
	}
	if err = validateConversationGlobalIndexContract(ctx, tx, "subject_views", conversationGlobalIndex{
		identitySubjectViewIndex, []string{"organization_id", "subject"}, nil, "",
	}); err != nil {
		return err
	}
	if err = validateConversationGlobalIndexContract(ctx, tx, "identity_reveals", conversationGlobalIndex{"identity_reveals_subject_lookup", []string{"organization_id", "collaborator_id"}, nil, ""}); err != nil {
		return err
	}
	if err = initializeBoundedReadMigration(ctx, tx, identityErasureAPISQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	if err = restrictConversationGlobalRelation(ctx, tx, "public.identity_subject_gc_cursor", roles); err != nil {
		return err
	}
	if err = validateConversationGlobalRelation(ctx, tx, conversationGlobalRelation{
		name: "identity_subject_gc_cursor", columns: []string{"organization_id", "subject_id", "cursor_set", "updated_at"}, keys: []string{"organization_id"},
		checks:  []string{`isfinite(updated_at)`},
		foreign: []conversationGlobalForeignKey{{"organizations", []string{"organization_id"}, []string{"id"}}},
	}, roles); err != nil {
		return err
	}
	for _, function := range []struct{ signature, result, volatility string }{
		{"request_identity_erasure(uuid,uuid)", "uuid", "v"},
		{"identity_erasure_status(uuid,uuid)", "jsonb", "s"},
		{"identity_erasure_pending(uuid,uuid)", "boolean", "s"},
		{"purge_expired_identity_bindings(uuid,integer)", "bigint", "v"},
		{"purge_unreferenced_identity_subjects(uuid,integer,integer)", "bigint", "v"},
	} {
		for _, role := range []string{runtimeRole, projectorRole} {
			if _, err = tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+function.signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+function.signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
			return err
		}
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile=$4::"char" AND p.proparallel='u'
 AND p.prokind='f' AND p.pronargdefaults=0 AND p.provariadic=0 AND NOT p.proretset AND p.prorettype=to_regtype($3)
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND has_function_privilege($1,p.oid,'EXECUTE') AND NOT has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))) IS TRUE
 FROM pg_proc p WHERE p.oid=to_regprocedure($5)`, runtimeRole, projectorRole, function.result, function.volatility, "public."+function.signature).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("identity erasure API has incompatible function privileges or settings")
		}
	}
	// Old serving processes must fail before changing a binding or running the
	// synchronous eraser. New handlers use the checked definer entries instead.
	if _, err = tx.Exec(ctx, `REVOKE INSERT,UPDATE,DELETE ON public.device_collaborators FROM `+pgx.Identifier{runtimeRole}.Sanitize()+`;
 REVOKE DELETE ON public.collaborators FROM `+pgx.Identifier{runtimeRole}.Sanitize()+`;
 REVOKE ALL ON FUNCTION public.erase_subject_facts_with_readmodels(uuid,uuid) FROM `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	var fenced bool
	if err = tx.QueryRow(ctx, `SELECT NOT has_table_privilege($1,'public.device_collaborators','INSERT,UPDATE,DELETE')
 AND NOT has_table_privilege($1,'public.collaborators','DELETE')
 AND NOT has_any_column_privilege($1,'public.device_collaborators','INSERT,UPDATE')
 AND NOT has_function_privilege($1,'public.erase_subject_facts_with_readmodels(uuid,uuid)','EXECUTE')`, runtimeRole).Scan(&fenced); err != nil {
		return err
	}
	if !fenced {
		return errors.New("identity erasure activation retains legacy writer authority")
	}
	return nil
}

func requireIdentityErasureAPI(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.identity_subject_gc_cursor') IS NOT NULL
 AND to_regprocedure('public.request_identity_erasure(uuid,uuid)') IS NOT NULL
 AND to_regprocedure('public.identity_erasure_status(uuid,uuid)') IS NOT NULL
 AND to_regprocedure('public.identity_erasure_pending(uuid,uuid)') IS NOT NULL
 AND to_regprocedure('public.purge_expired_identity_bindings(uuid,integer)') IS NOT NULL
 AND to_regprocedure('public.purge_unreferenced_identity_subjects(uuid,integer,integer)') IS NOT NULL`).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return apiError{503, "identity_binding_not_ready", "Identity erasure is temporarily unavailable. Retry shortly."}
	}
	return requireHistoricalErasureInvalidation(ctx, tx)
}

func (a *App) requestIdentityErasure(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session, subject string) error {
	if err := requireIdentityErasureAPI(r.Context(), tx); err != nil {
		return err
	}
	var job string
	if err := tx.QueryRow(r.Context(), `SELECT public.request_identity_erasure($1,$2)::text`, s.OrganizationID, subject).Scan(&job); err != nil {
		return identityBindingProtocolError(err)
	}
	if err := privacyAudit(r, tx, s, "identity.erasure.requested", subject, map[string]any{"job_id": job}); err != nil {
		return err
	}
	if a.recoveryJournal != nil {
		authority := a.recoveryJournal
		canonicalSubject := strings.ToLower(subject)
		fact := recoveryJournalFact{Version: 1, Organization: s.OrganizationID, TargetType: "subject", Target: canonicalSubject}
		accepted, err := commitAuthorizedRecoveryIntent(r.Context(), tx, authority.creator, authority.client, s.OrganizationID, recoveryJournalSubjectErasureID(s.OrganizationID, canonicalSubject), "erase_subject", fact)
		if err != nil || accepted.Record.Sequence == 0 {
			w.Header().Set("Retry-After", "2")
			return apiError{503, "recovery_journal_unavailable", "Erasure request could not be confirmed. Retry shortly."}
		}
	} else if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	w.Header().Set("Location", "/api/subjects/"+subject+"/erasure")
	reply(w, http.StatusAccepted, map[string]string{"job_id": job, "status": "pending"})
	return nil
}

func (a *App) getIdentityErasureStatus(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		return bad(msgInvalidSubject)
	}
	if err := requireIdentityErasureAPI(r.Context(), tx); err != nil {
		return err
	}
	var raw []byte
	if err := tx.QueryRow(r.Context(), `SELECT public.identity_erasure_status($1,$2)`, s.OrganizationID, id).Scan(&raw); err != nil {
		return identityBindingProtocolError(err)
	}
	if len(raw) == 0 {
		return apiError{404, "not_found", "Erasure job not found."}
	}
	if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
	return nil
}
