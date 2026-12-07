package app

// The update actor is a fixed prefix and an authenticated device UUID. Keep
// legacy unbounded actor text outside this narrow index and stop at the budget;
// counting additional rows cannot change the admission decision.
const recentUpdateAuditCountSQL = `SELECT count(*) FROM (
 SELECT 1 FROM public.audit WHERE organization_id=$1 AND actor=$2
 AND action='update.report' AND octet_length(actor)<=800
 AND occurred_at>now()-interval '1 hour' LIMIT 6
) recent`
