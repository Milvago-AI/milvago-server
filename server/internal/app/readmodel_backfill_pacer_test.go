package app

import (
	"fmt"
	"testing"
	"time"
)

func TestReadmodelWorkerBackfillPacingDoesNotStarveLaterOrganizations(t *testing.T) {
	var pacer readmodelBackfillPacer
	now := time.Now()
	for n := 0; n < 50; n++ {
		org := fmt.Sprintf("synthetic-tenant-%d", n)
		if !pacer.allow(org, now) {
			t.Fatal("earlier tenant consumed another tenant's scheduling opportunity", n)
		}
		if pacer.allow(org, now.Add(999*time.Millisecond)) {
			t.Fatal("same tenant bypassed its backfill interval", n)
		}
	}
	for n := 0; n < 50; n++ {
		if !pacer.allow(fmt.Sprintf("synthetic-tenant-%d", n), now.Add(time.Second)) {
			t.Fatal("tenant did not resume after its own interval", n)
		}
	}
	// A large tenant catalogue cannot grow the memo indefinitely or turn a
	// missing admission timestamp into permanent starvation.
	for n := 50; n < 2000; n++ {
		if !pacer.allow(fmt.Sprintf("synthetic-tenant-%d", n), now.Add(time.Second)) {
			t.Fatal("bounded pacing starved a new tenant", n)
		}
		if len(pacer.recent) > readmodelBackfillPacerEntries {
			t.Fatal("unbounded scheduler timestamps")
		}
	}
	if !pacer.allow("synthetic-new-round", now.Add(2*time.Second)) {
		t.Fatal("expired pacing entries prevented further progress")
	}
}
