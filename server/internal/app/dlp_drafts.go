package app

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"net/http"
)

func initializeDrafts(ctx context.Context, tx pgx.Tx, role string) error {
	_, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS dlp_drafts(
 organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 domain text NOT NULL,kind text NOT NULL,scope_id uuid NOT NULL,
 version uuid NOT NULL DEFAULT gen_random_uuid(), body jsonb NOT NULL,
 PRIMARY KEY(organization_id,domain,kind,scope_id));
 ALTER TABLE dlp_drafts ENABLE ROW LEVEL SECURITY;
 ALTER TABLE dlp_drafts FORCE ROW LEVEL SECURITY;
 DROP POLICY IF EXISTS tenant ON dlp_drafts;
 CREATE POLICY tenant ON dlp_drafts USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
 GRANT SELECT,INSERT,UPDATE,DELETE ON dlp_drafts TO `+role)
	return err
}
func (a *App) registerDraftRoutes() {
	for _, base := range []string{"/api/dlp/draft", "/api/devices/{id}/dlp/draft", "/api/groups/{id}/dlp/draft"} {
		a.console("GET "+base, permDLPRead, a.draft)
		a.console("PUT "+base, permDLPManage, a.draft)
		a.console("POST "+base+"/publish", "dlp.publish", a.draft)
	}
}

var errDLPDraftConflict = apiError{409, "revision_conflict", "Reload the policy and draft."}

func (a *App) draft(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	domain, kind, id, err := dlpScope(r, s)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if !hasPermission(s.Permissions, permDLPRead) {
		return forbidden()
	}
	var version string
	var raw []byte
	if r.Method != http.MethodGet {

		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,72))", s.OrganizationID); err != nil {
			return err
		}
	}
	active, err := a.readDLP(ctx, tx, s.OrganizationID, domain, kind, id, 0)
	if err != nil {
		return err
	}
	err = tx.QueryRow(ctx, "SELECT version::text,body FROM dlp_drafts WHERE organization_id=$1 AND domain=$2 AND kind=$3 AND scope_id=$4", s.OrganizationID, domain, kind, id).Scan(&version, &raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if r.Method == http.MethodGet {
		reply(w, 200, map[string]any{"version": version, "draft": json.RawMessage(raw)})
		return nil
	}
	if r.Method == http.MethodPost {
		return a.publishDraft(w, r, tx, s, dlpScopeKey{domain, kind, id}, version, raw)
	}
	var input struct {
		Version string    `json:"version"`
		Draft   dlpUpdate `json:"draft"`
	}
	if err = decode(w, r, &input); err != nil {
		return err
	}
	if version != input.Version {
		return errDLPDraftConflict
	}
	body := input.Draft
	if body.Revision != active.Revision {
		return errDLPDraftConflict
	}
	if body.Policy.Domain != domain {
		return bad("Invalid policy domain.")
	}
	if err = validateDLPEdition(body.Policy); err != nil {
		return err
	}
	if err = dlpEngine(ctx, map[string]any{"op": "validate", "policy": body.Policy}, nil); err != nil {
		return err
	}
	raw, err = json.Marshal(body)
	if err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `INSERT INTO dlp_drafts(organization_id,domain,kind,scope_id,body)VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(organization_id,domain,kind,scope_id) DO UPDATE SET body=excluded.body,version=gen_random_uuid()
 WHERE dlp_drafts.version::text=$6 RETURNING version::text`, s.OrganizationID, domain, kind, id, raw, version).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return errDLPDraftConflict
	}
	if err != nil {
		return err
	}
	if err = audit(ctx, tx, s.OrganizationID, s.UserID, "dlp.draft", id); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	reply(w, 200, map[string]any{"version": version, "draft": body})
	return nil
}

func (a *App) publishDraft(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session, scope dlpScopeKey, version string, raw []byte) error {
	var input struct {
		Version string `json:"version"`
	}
	if err := decode(w, r, &input); err != nil {
		return err
	}
	if version == "" || version != input.Version {
		return errDLPDraftConflict
	}
	var body dlpUpdate
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	tag, err := tx.Exec(r.Context(), "DELETE FROM dlp_drafts WHERE organization_id=$1 AND domain=$2 AND kind=$3 AND scope_id=$4 AND version=$5", s.OrganizationID, scope.domain, scope.kind, scope.id, version)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errDLPDraftConflict
	}
	if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "dlp.publish", scope.id); err != nil {
		return err
	}
	return a.applyDLPUpdate(w, r, tx, s, body)
}

type dlpUpdate struct {
	Revision  int64     `json:"revision"`
	Policy    DLPPolicy `json:"policy"`
	Inherited bool      `json:"inherited"`
}
