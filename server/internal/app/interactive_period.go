package app

import (
	"net/url"
	"time"
)

// Date-selected inventory is a historical observation query, whereas the
// inventory list describes current state. Never ignore supplied dates or turn
// a long storage policy into an interactive scan of that policy's whole history.
func requireCurrentInventoryPeriod(q url.Values) error {
	if err := requireInteractivePeriod(q); err != nil {
		return err
	}
	if q.Has("from") || q.Has("to") {
		return apiError{409, "async_required", "Use a historical inventory task to select an observation period. The current inventory uses at most 31 days."}
	}
	return nil
}

// This HTTP-boundary check deliberately leaves the shared historical filter
// parser unchanged. Identified detail routes also retain their full history.
func requireInteractivePeriod(q url.Values) error {
	now := time.Now().UTC()
	from, to := now.Add(-24*time.Hour), now
	for _, key := range []string{"from", "to"} {
		if !q.Has(key) {
			continue
		}
		if len(q[key]) != 1 || len(q[key][0]) > 64 || q[key][0] == "" {
			return bad("Dates must have one RFC3339 value.")
		}
		date, err := time.Parse(time.RFC3339Nano, q[key][0])
		if err != nil {
			return bad("Dates must be RFC3339.")
		}
		if key == "from" {
			from = date
		} else {
			to = date
		}
	}
	if !from.Before(to) || to.Sub(from) > time.Duration(maxDataRetentionDays)*24*time.Hour {
		return bad("Choose a valid period of at most 1095 days.")
	}
	if to.Sub(from) > 31*24*time.Hour {
		return apiError{409, "async_required", "Use a historical task for a period longer than 31 days."}
	}
	return nil
}
