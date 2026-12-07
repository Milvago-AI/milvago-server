package app

import (
	"errors"
	"net/url"
	"testing"
	"time"
)

func TestInteractivePeriodRoutesHistoryAndRejectsMalformedDates(t *testing.T) {
	until := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	period := func(days int) url.Values {
		return url.Values{"from": {until.Add(-time.Duration(days) * 24 * time.Hour).Format(time.RFC3339Nano)}, "to": {until.Format(time.RFC3339Nano)}}
	}
	for _, test := range []struct {
		name string
		q    url.Values
		code string
	}{
		{"default", url.Values{}, ""},
		{"one-day", period(1), ""},
		{"interactive-boundary", period(31), ""},
		{"historical-boundary", period(32), "async_required"},
		{"full-retention", period(1095), "async_required"},
		{"too-wide", period(1096), "invalid_request"},
		{"equal", period(0), "invalid_request"},
		{"backwards", period(-1), "invalid_request"},
		{"image", url.Values{"from": {"image/png"}}, "invalid_request"},
		{"empty", url.Values{"from": {""}}, "invalid_request"},
		{"duplicates", url.Values{"to": {until.Format(time.RFC3339Nano), until.Format(time.RFC3339Nano)}}, "invalid_request"},
		{"oversized", url.Values{"from": {string(make([]byte, 65))}}, "invalid_request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := requireInteractivePeriod(test.q)
			var api apiError
			if test.code == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.As(err, &api) || api.code != test.code {
				t.Fatal("wrong period decision", err)
			}
		})
	}
	if err := requireCurrentInventoryPeriod(url.Values{}); err != nil {
		t.Fatal(err)
	}
	var api apiError
	if err := requireCurrentInventoryPeriod(period(1)); !errors.As(err, &api) || api.code != "async_required" {
		t.Fatal("current inventory silently accepted a historical date selection", err)
	}
}
