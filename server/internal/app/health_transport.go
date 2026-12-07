package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Limit each device's receipt probe before counting the fleet. Empty provider
// arrays still prove transport, and a later expired report must not hide an
// earlier report whose frozen expiry remains valid.
// Any valid receipt is sufficient: ordering across native daily partitions can
// introduce a sort of the complete matching history before the outer LIMIT.
const healthTransportSQL = `SELECT count(*) FILTER(WHERE receipt.present),count(*)
 FROM public.devices d
 LEFT JOIN LATERAL (
  SELECT true AS present FROM public.detector_health h
  WHERE h.organization_id=d.organization_id AND h.device_id=d.id
   AND h.received_at>now()-$1::interval
   AND h.received_at>=(SELECT public.conversation_retained_after())
   AND h.received_at<=statement_timestamp()
   AND coalesce(h.expires_at,h.received_at+interval '30 days')>statement_timestamp()
  LIMIT 1
 ) receipt ON true
 WHERE d.status='approved'`

func readHealthTransport(ctx context.Context, tx pgx.Tx, window time.Duration) (reporting, approved int64, err error) {
	err = tx.QueryRow(ctx, healthTransportSQL, window).Scan(&reporting, &approved)
	return
}
