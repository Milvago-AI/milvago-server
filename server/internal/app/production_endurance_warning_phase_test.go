package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type productionEnduranceWarnings struct {
	mu                     sync.Mutex
	preparationLockRetries int64
	preparationOther       int64
	measured               int64
	measurementStarted     bool
	onMeasuredWarning      context.CancelFunc
}

type productionEnduranceWarningCounts struct {
	Total                  int64
	PreparationLockRetries int64
	PreparationOther       int64
	Measured               int64
}

type productionEnduranceProjectionWarnings struct {
	projectors    *productionProjectors
	opaqueContext bool
}

func (h productionEnduranceProjectionWarnings) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

func (h productionEnduranceProjectionWarnings) Handle(_ context.Context, record slog.Record) error {
	h.projectors.recordRuntimeWarning(!h.opaqueContext && productionPreparationLockRetry(record))
	return nil
}

func (h productionEnduranceProjectionWarnings) WithAttrs(attrs []slog.Attr) slog.Handler {
	// Context supplied by another logger must not override direct classification.
	h.opaqueContext = h.opaqueContext || len(attrs) != 0
	return h
}

func (h productionEnduranceProjectionWarnings) WithGroup(name string) slog.Handler {
	h.opaqueContext = h.opaqueContext || name != ""
	return h
}

// The runtime overlay emits these closed categories without retaining database
// error messages, SQL, parameters or customer identifiers. Missing, duplicated
// or mistyped metadata must never turn an arbitrary warning into an allowed retry.
func productionPreparationLockRetry(record slog.Record) bool {
	if record.Level != slog.LevelWarn || record.Message != "projection work deferred; durable markers will be retried" || record.NumAttrs() > 64 {
		return false
	}
	values := map[string]string{}
	valid := true
	record.Attrs(func(attr slog.Attr) bool {
		var expected string
		switch attr.Key {
		case "fixture_projection_class":
			expected = "postgres"
		case "fixture_projection_sqlstate":
			expected = "55P03"
		case "fixture_projection_message_kind":
			expected = "lock_timeout"
		default:
			return true
		}
		if _, duplicate := values[attr.Key]; duplicate || attr.Value.Kind() != slog.KindString || attr.Value.String() != expected {
			valid = false
			return false
		}
		values[attr.Key] = expected
		return true
	})
	return valid && len(values) == 3
}

func (p *productionProjectors) recordRuntimeWarning(preparationLockRetry bool) {
	p.warnings.mu.Lock()
	p.failed.Add(1)
	var cancel context.CancelFunc
	if p.warnings.measurementStarted {
		p.warnings.measured++
		cancel = p.warnings.onMeasuredWarning
	} else if preparationLockRetry {
		p.warnings.preparationLockRetries++
	} else {
		p.warnings.preparationOther++
	}
	p.warnings.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Call only after the physical preload, all producer censuses, queue drain and
// exact HTTP/model preflights. The mutex gives concurrent warnings a single phase
// boundary; cancellation also catches warnings before the parent reads its log.
func (p *productionProjectors) beginEnduranceMeasurement(cancel context.CancelFunc) (int64, error) {
	p.warnings.mu.Lock()
	defer p.warnings.mu.Unlock()
	if p.warnings.measurementStarted || cancel == nil {
		return 0, errors.New("endurance warning phase cannot start twice or without cancellation")
	}
	if p.warnings.preparationOther != 0 || p.failed.Load() != p.warnings.preparationLockRetries {
		return 0, errors.New("preparation contains an unclassified projector warning or runtime failure")
	}
	p.warnings.measurementStarted = true
	p.warnings.onMeasuredWarning = cancel
	return p.warnings.preparationLockRetries, nil
}

func (p *productionProjectors) runtimeWarningCounts() productionEnduranceWarningCounts {
	p.warnings.mu.Lock()
	defer p.warnings.mu.Unlock()
	return productionEnduranceWarningCounts{p.failed.Load(), p.warnings.preparationLockRetries, p.warnings.preparationOther, p.warnings.measured}
}

func productionLockRetryRecord() slog.Record {
	record := slog.NewRecord(time.Time{}, slog.LevelWarn, "projection work deferred; durable markers will be retried", 0)
	record.AddAttrs(slog.String("fixture_projection_class", "postgres"), slog.String("fixture_projection_sqlstate", "55P03"), slog.String("fixture_projection_message_kind", "lock_timeout"))
	return record
}

func TestProductionEnduranceWarningsSeparateRecoveredPreparationFromMeasuredFailures(t *testing.T) {
	p := &productionProjectors{}
	h := productionEnduranceProjectionWarnings{projectors: p}
	for range 3 {
		if err := h.Handle(context.Background(), productionLockRetryRecord()); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	retries, err := p.beginEnduranceMeasurement(cancel)
	if err != nil || retries != 3 {
		t.Fatal("recovered preparation lock retries incorrectly prevented measurement", retries, err)
	}
	if ctx.Err() != nil || p.runtimeWarningCounts() != (productionEnduranceWarningCounts{Total: 3, PreparationLockRetries: 3}) {
		t.Fatal("preparation warnings were lost or cancelled measurement", p.runtimeWarningCounts(), ctx.Err())
	}
	if _, err := p.beginEnduranceMeasurement(cancel); err == nil {
		t.Fatal("phase boundary could be reset")
	}
	if err := h.Handle(context.Background(), productionLockRetryRecord()); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != context.Canceled || p.runtimeWarningCounts() != (productionEnduranceWarningCounts{Total: 4, PreparationLockRetries: 3, Measured: 1}) {
		t.Fatal("measured warning did not preserve totals and cancel immediately", p.runtimeWarningCounts(), ctx.Err())
	}
	p.recordRuntimeWarning(false)
	if p.runtimeWarningCounts().Measured != 2 {
		t.Fatal("runtime failure after measurement was not fatal")
	}
}

func TestProductionEnduranceWarningsRejectUnclassifiedPreparation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*slog.Record)
	}{
		{"wrong-message", func(r *slog.Record) { r.Message = "private fixture message" }},
		{"error-level", func(r *slog.Record) { r.Level = slog.LevelError }},
		{"missing", func(r *slog.Record) { *r = slog.NewRecord(time.Time{}, slog.LevelWarn, r.Message, 0) }},
		{"duplicate", func(r *slog.Record) { r.AddAttrs(slog.String("fixture_projection_sqlstate", "55P03")) }},
		{"wrong-code", func(r *slog.Record) {
			*r = slog.NewRecord(time.Time{}, slog.LevelWarn, r.Message, 0)
			r.AddAttrs(slog.String("fixture_projection_class", "postgres"), slog.String("fixture_projection_sqlstate", "40P01"), slog.String("fixture_projection_message_kind", "lock_timeout"))
		}},
		{"image-instead-of-text", func(r *slog.Record) { r.AddAttrs(slog.Any("fixture_projection_class", []byte{0x89, 'P', 'N', 'G'})) }},
		{"group-instead-of-text", func(r *slog.Record) {
			r.AddAttrs(slog.Group("fixture_projection_class", slog.String("value", "postgres")))
		}},
		{"bounded-attributes", func(r *slog.Record) {
			for range 65 {
				r.AddAttrs(slog.String("ignored", "synthetic"))
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &productionProjectors{}
			record := productionLockRetryRecord()
			tc.mutate(&record)
			h := productionEnduranceProjectionWarnings{projectors: p}
			if err := h.Handle(context.Background(), record); err != nil {
				t.Fatal(err)
			}
			if _, err := p.beginEnduranceMeasurement(func() {}); err == nil {
				t.Fatal("unclassified preparation was accepted")
			}
			if p.runtimeWarningCounts() != (productionEnduranceWarningCounts{Total: 1, PreparationOther: 1}) {
				t.Fatal("unknown warning escaped accounting", p.runtimeWarningCounts())
			}
		})
	}
	for _, h := range []slog.Handler{
		(productionEnduranceProjectionWarnings{projectors: &productionProjectors{}}).WithAttrs([]slog.Attr{slog.String("private", "fixture")}),
		(productionEnduranceProjectionWarnings{projectors: &productionProjectors{}}).WithGroup("fixture"),
	} {
		if err := h.Handle(context.Background(), productionLockRetryRecord()); err != nil {
			t.Fatal(err)
		}
		p := h.(productionEnduranceProjectionWarnings).projectors
		if _, err := p.beginEnduranceMeasurement(func() {}); err == nil {
			t.Fatal("opaque logger context could override direct classification")
		}
	}
	p := &productionProjectors{}
	p.recordRuntimeWarning(false)
	if _, err := p.beginEnduranceMeasurement(func() {}); err == nil {
		t.Fatal("runtime exit during preparation was accepted")
	}
}

func TestProductionEnduranceWarningsConcurrentPhaseAccounting(t *testing.T) {
	p := &productionProjectors{}
	h := productionEnduranceProjectionWarnings{projectors: p}
	if err := h.Handle(context.Background(), productionLockRetryRecord()); err != nil {
		t.Fatal(err)
	}
	var cancelled atomic.Int64
	var writers sync.WaitGroup
	start := make(chan struct{})
	for range 32 {
		writers.Go(func() {
			<-start
			for range 16 {
				_ = h.Handle(context.Background(), productionLockRetryRecord())
			}
		})
	}
	close(start)
	if _, err := p.beginEnduranceMeasurement(func() { cancelled.Add(1); _ = p.runtimeWarningCounts() }); err != nil {
		t.Fatal(err)
	}
	writers.Wait()
	_ = h.Handle(context.Background(), productionLockRetryRecord())
	counts := p.runtimeWarningCounts()
	if counts.Total != 514 || counts.PreparationOther != 0 || counts.Measured < 1 || counts.Total != counts.PreparationLockRetries+counts.Measured || cancelled.Load() != counts.Measured {
		t.Fatal("concurrent phase boundary lost, hid or double-counted warnings", counts, cancelled.Load())
	}
}
