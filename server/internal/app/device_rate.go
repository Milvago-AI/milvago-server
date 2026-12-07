package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed device_rate.sql
var deviceRateSQL string

func initializeDeviceRates(ctx context.Context, tx pgx.Tx, role string) error {
	if _, err := tx.Exec(ctx, strings.ReplaceAll(deviceRateSQL, "\r\n", "\n")); err != nil {
		return err
	}
	routes, budgets := []string{}, []int32{}
	for route, budget := range deviceBudget {
		if route == "/v1/policy" || route == "/v2/policy" || route == "/v1/events" || route == "/v2/install" {
			continue
		}
		routes, budgets = append(routes, route), append(budgets, int32(budget))
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.device_rate_routes(route,budget)
 SELECT * FROM unnest($1::text[],$2::integer[]) ON CONFLICT(route) DO UPDATE SET budget=excluded.budget`, routes, budgets); err != nil {
		return err
	}
	// Existing admissions remain charged when upgrading. A new schema is
	// migrated with old API processes drained, as for the temporal cutover.
	if _, err := tx.Exec(ctx, deviceRateUpgradeSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, strings.ReplaceAll(deviceRateBatchSQL, "\r\n", "\n")); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `REVOKE ALL ON public.device_rate_routes,public.device_rate_counters FROM `+role+`;
 GRANT EXECUTE ON FUNCTION public.consume_device_rate_budget(uuid,uuid,bytea,text),public.consume_device_rate_batch(uuid,uuid[],bytea[],text[]) TO `+role)
	if err != nil {
		return err
	}
	return initializeDeviceRateReadiness(ctx, tx, role)
}

//go:embed device_rate_upgrade.sql
var deviceRateUpgradeSQL string

// Admission commits independently, before the device row is locked by its
// business transaction. A rollback or another API replica cannot refund it.
func (a *App) checkDeviceRate(ctx context.Context, org, device string, digest []byte, route string) error {
	if a.db == nil {
		return rateUnavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var result int16
	var err error
	if a.deviceRates != nil {
		result, err = a.deviceRates.submit(ctx, org, device, digest, route)
	} else {
		err = guardedDatabaseQueryRow(ctx, a.eventDatabase(), `SELECT public.consume_device_rate_budget($1,$2,$3,$4)`, org, device, digest, route).Scan(&result)
	}
	if err != nil {
		return rateUnavailable()
	}
	switch result {
	case 1:
		return nil
	case 0:
		return rateLimited()
	case -1:
		a.deviceRouting.forget(digest)
		return apiError{401, "device_unauthorized", msgDeviceCredentialRequired}
	default:
		return errors.New("invalid device admission result")
	}
}
