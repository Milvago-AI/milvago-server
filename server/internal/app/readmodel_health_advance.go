package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Both prefixes select at most32 typed rows before report-key deduplication.
// They never expand retained source JSON or sort the entire hot history.
const healthProviderAdvanceKeysSQL = `WITH page AS MATERIALIZED(
 (SELECT device_id,report_id,received_at FROM public.health_provider_observations
 WHERE organization_id=$1 AND $2::boolean AND generation<(
 SELECT generation FROM public.health_provider_epochs WHERE organization_id=$1)
 ORDER BY generation,device_id,report_id,received_at,provider LIMIT 32)
 UNION ALL
 (SELECT device_id,report_id,received_at FROM public.health_provider_observations
 WHERE organization_id=$1 AND NOT $2::boolean AND transition_at<=statement_timestamp()
 ORDER BY transition_at,device_id,report_id,received_at,provider LIMIT 32)), keys AS(
 SELECT DISTINCT device_id,report_id,received_at FROM page)
 SELECT count(*)::integer,coalesce(jsonb_agg(jsonb_build_object('device',device_id,'id',report_id,'at',received_at)
 ORDER BY device_id,received_at,report_id),'[]'::jsonb) FROM keys`

type healthProviderAdvancePass struct {
	Reports             int
	Classified, Removed int64
	Waiting             bool
}

// The owner maintenance connection alternates policy-generation repair and
// clock transitions. An empty page is not a source-bootstrap coverage proof.
func advanceHealthProviderReports(ctx context.Context, pool *pgxpool.Pool, org string, policyRefresh bool) (pass healthProviderAdvancePass, resultErr error) {
	if !readmodelUUIDPattern.MatchString(org) {
		return pass, errors.New("invalid health transition organization")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if resultErr != nil {
			pass = healthProviderAdvancePass{}
			if conversationRetirementLockBusy(resultErr) {
				pass, resultErr = healthProviderAdvancePass{Waiting: true}, nil
			}
		}
	}()
	tx, err := beginReadmodelWork(ctx, pool, org)
	if err != nil {
		return pass, err
	}
	defer rollbackReadmodelWork(tx)
	active, err := requireHealthProviderObservationWriters(ctx, tx, org)
	if err != nil {
		return pass, err
	}
	if !active {
		return pass, errors.New("health transition protocol unavailable")
	}
	// These fixed sixteen-way hash prefixes prune by the bound tenant and keep
	// their index order in either plan mode. Replanning every idle sweep costs
	// more than executing its bounded seek.
	if _, err = tx.Exec(ctx, `SET LOCAL plan_cache_mode=force_generic_plan`); err != nil {
		return pass, err
	}
	var keys []byte
	if err = tx.QueryRow(ctx, healthProviderAdvanceKeysSQL, org, policyRefresh).Scan(&pass.Reports, &keys); err != nil {
		return pass, err
	}
	if pass.Reports < 0 || pass.Reports > 32 || len(keys) > 16384 {
		return pass, errors.New("health transition keys exceeded their bound")
	}
	if pass.Reports > 0 {
		// Classification pins native devices before derived tuples and emits the
		// old/new counter delta. Expired roots are then collected in that same TX.
		if err = tx.QueryRow(ctx, `SELECT public.classify_health_provider_reports($1,$2::jsonb)`, org, keys).Scan(&pass.Classified); err != nil {
			return pass, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.health_provider_observations h USING jsonb_to_recordset($2::jsonb)k(device uuid,id uuid,at timestamptz)
 WHERE h.organization_id=$1 AND h.device_id=k.device AND h.report_id=k.id AND h.received_at=k.at
 AND (h.until_at<=statement_timestamp() OR h.received_at<(SELECT public.conversation_retained_after()))`, org, keys)
		if err != nil {
			return pass, err
		}
		pass.Removed = tag.RowsAffected()
		if pass.Classified < 0 || pass.Classified > int64(pass.Reports*128) || pass.Removed > int64(pass.Reports*128) {
			return healthProviderAdvancePass{}, errors.New("health transition exceeded its report fanout")
		}
		if pass.Removed > 0 {
			if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details)
 VALUES($1,'system','retention.purge','organization',jsonb_build_object('health_provider_observations',$2::bigint))`, org, pass.Removed); err != nil {
				return pass, err
			}
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return healthProviderAdvancePass{}, err
	}
	return pass, nil
}
