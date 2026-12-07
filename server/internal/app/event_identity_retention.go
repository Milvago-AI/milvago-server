package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const purgeIdentityLinksSQL = `WITH due AS MATERIALIZED (
 SELECT organization_id,device_id,id,occurred_at FROM public.shadow_events
 WHERE occurred_at<$1 AND (collaborator_id IS NOT NULL OR "user"<>'' OR user_key<>'')
 ORDER BY occurred_at,device_id,id LIMIT 5000 FOR UPDATE SKIP LOCKED
) UPDATE public.shadow_events e SET collaborator_id=NULL,"user"='',user_key=''
 FROM due d WHERE (e.organization_id,e.device_id,e.id,e.occurred_at)=(d.organization_id,d.device_id,d.id,d.occurred_at)`

// The caller's transaction-local cutoff applies to every identity predicate,
// not just to the final JSON projection. Missing context withholds all links.
func initializeEventIdentityRetention(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, `CREATE INDEX IF NOT EXISTS shadow_events_identity_expiry ON public.shadow_events(organization_id,occurred_at,device_id,id)
 WHERE collaborator_id IS NOT NULL OR "user"<>'' OR user_key<>''`); err != nil {
		return err
	}
	return initializeEventIdentityMetadataView(ctx, tx, role)
}

// Floor activation changes only the view. Existing large-table indexes must
// already have been prepared; do not rebuild one while publishing this guard.
func initializeEventIdentityMetadataView(ctx context.Context, tx pgx.Tx, role string) error {
	rows, err := tx.Query(ctx, `SELECT attname FROM pg_attribute WHERE attrelid='public.shadow_events'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum`)
	if err != nil {
		return err
	}
	columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	cutoff := `(SELECT coalesce(nullif(current_setting('milvago.identity_retained_after',true),''),'infinity')::timestamptz)`
	floorReady, err := identityReadFloorAvailable(ctx, tx)
	if err != nil {
		return err
	}
	if floorReady {
		// An old caller's wider GUC cannot undo a committed policy floor. Both
		// values remain uncorrelated initplans rather than per-fact function calls.
		cutoff = `greatest(` + cutoff + `,(SELECT public.identity_retained_after(nullif(current_setting('milvago.organization_id',true),'')::uuid)))`
	}
	// Keep locator columns first so future fact columns can be appended without
	// changing an existing view column's name or ordinal position.
	projection := []string{"e.ctid AS _storage_tid", "e.tableoid AS _storage_table"}
	for _, name := range columns {
		column := pgx.Identifier{name}.Sanitize()
		expression := "e." + column
		switch name {
		case "collaborator_id":
			expression = "CASE WHEN e.occurred_at>=" + cutoff + " THEN " + expression + " ELSE NULL::uuid END"
		case "user", "user_key":
			expression = "CASE WHEN e.occurred_at>=" + cutoff + " THEN " + expression + " ELSE ''::text END"
		}
		projection = append(projection, expression+" AS "+column)
	}
	// Base-table FORCE RLS remains authoritative. Invoker privileges prevent the
	// view owner's rights from replacing tenant checks on the underlying facts.
	ddl := `CREATE OR REPLACE VIEW public.shadow_event_metadata WITH (security_invoker=true) AS SELECT ` + strings.Join(projection, ",") + ` FROM public.shadow_events e;
REVOKE ALL ON public.shadow_event_metadata FROM PUBLIC; REVOKE ALL ON public.shadow_event_metadata FROM ` + role + `; GRANT SELECT ON public.shadow_event_metadata TO ` + role
	return initializeBoundedReadMigration(ctx, tx, ddl)
}

func (a *App) purgeExpiredIdentityLinks(ctx context.Context, org string) error {
	for {
		keys, err := a.purgeReadmodelIdentityKeyBatch(ctx, org)
		if err != nil {
			return err
		}
		count, err := a.purgeIdentityLinkBatch(ctx, org)
		if err != nil || (count < 5000 && keys < 5000) {
			return err
		}
	}
}

func (a *App) purgeIdentityLinkBatch(ctx context.Context, org string) (int64, error) {
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return 0, err
	}
	if err = pinConversationGlobalSourceScope(ctx, tx, org); err != nil {
		return 0, err
	}
	privacy, err := a.readPrivacy(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	if err = setIdentityRetentionContext(ctx, tx, privacy.Config.IdentityDays, now); err != nil {
		return 0, err
	}
	var cutoff time.Time
	if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.identity_retained_after')::timestamptz`).Scan(&cutoff); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, purgeIdentityLinksSQL, cutoff)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',jsonb_build_object('identity_links',$2::bigint))`, org, tag.RowsAffected()); err != nil {
			return 0, err
		}
	}
	return tag.RowsAffected(), tx.Commit(ctx)
}

func setIdentityRetentionContext(ctx context.Context, tx pgx.Tx, days int, now time.Time) error {
	if days < 7 || days > maxDataRetentionDays {
		return errors.New("invalid identity retention horizon")
	}
	cutoff, err := identityReadCutoff(ctx, tx, now.UTC().Add(-time.Duration(days)*24*time.Hour), days)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after',$1,true)`, cutoff.Format(time.RFC3339Nano))
	return err
}
