package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func recoveryJournalRetentionFixtureFact(t *testing.T, p *projectionFixture, creator *recoveryJournalIntentCreator, family string, floor time.Time) recoveryJournalFact {
	t.Helper()
	digest := sha256.Sum256([]byte("milvago/recovery/retention-floor/v1\x00" + p.org + "\x00" + family + "\x00" + strconv.FormatInt(floor.UnixMicro(), 10)))
	tx := recoveryJournalProducerTx(t, p)
	defer rollbackReadmodelWork(tx)
	event, record, found, err := creator.status(context.Background(), tx, p.org, hex.EncodeToString(digest[:16]))
	if err != nil || !found || record.Sequence == 0 {
		t.Fatal("committed exact retention floor has no verified external receipt", found, err)
	}
	fact, err := openRecoveryJournalFact(creator.keys[event.KeyID], event)
	if err != nil || event.Kind != "retention_floor" || fact.TargetType != family || fact.FloorMicros != floor.UnixMicro() || fact.Organization != p.org {
		t.Fatal("journal floor differs from exact durable trigger result", err)
	}
	return fact
}

func TestRecoveryJournalRetentionBusinessHTTPResponseLossPreservesExactCommittedFloor(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t, true)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	var name string
	if err := p.admin.QueryRow(context.Background(), `SELECT name FROM public.organizations WHERE id=$1`, p.org).Scan(&name); err != nil {
		t.Fatal(err)
	}
	w := p.as("owner", http.MethodPut, "/api/settings", map[string]any{"name": name, "event_retention_days": 7, "public_url": p.a.config.AppURL, "default_language": "en"})
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "2" {
		t.Fatal("lost business floor receipt was acknowledged", w.Code, w.Body.String())
	}
	var floor time.Time
	var days int
	if err := p.admin.QueryRow(context.Background(), `SELECT s.retention_days,f.retained_after FROM public.settings s JOIN public.conversation_read_floors f USING(organization_id) WHERE s.organization_id=$1`, p.org).Scan(&days, &floor); err != nil || days != 7 {
		t.Fatal("external response loss lost local restrictive policy/floor", days, err)
	}
	if progress, err := store.deliverOldest(context.Background()); err != nil || !progress {
		t.Fatal("sender could not recover retention receipt", err)
	}
	recoveryJournalRetentionFixtureFact(t, p, creator, "business", floor)
}

func TestRecoveryJournalRetentionIdentityHTTPRecordsExactMonotoneFloorAcrossPolicyIncrease(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	_, _, _, fact, _, _ := recoveryJournalCheckpointOnFixture(t, p)
	_, store, _, fact := recoveryJournalIntentOnFixture(t, p, fact, false)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	var previous time.Time
	for _, days := range []int{7, 90} {
		putFixtureIdentityFloorPolicy(t, p, days)
		var floor time.Time
		if err := p.admin.QueryRow(context.Background(), `SELECT retained_after FROM public.identity_read_floors WHERE organization_id=$1`, p.org).Scan(&floor); err != nil || floor.Before(previous) {
			t.Fatal("identity policy increase moved durable floor backwards", err)
		}
		if progress, err := store.deliverOldest(context.Background()); err != nil || !progress {
			t.Fatal("sender did not attach identity floor receipt", err)
		}
		recoveryJournalRetentionFixtureFact(t, p, creator, "identity", floor)
		previous = floor
	}
}

func TestRecoveryJournalRetentionDisabledFloorTriggerCannotCommitSettingsOrIntent(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	ctx := context.Background()
	var name string
	var before int
	if err := p.admin.QueryRow(ctx, `SELECT o.name,s.retention_days FROM public.organizations o JOIN public.settings s ON s.organization_id=o.id WHERE o.id=$1`, p.org).Scan(&name, &before); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.settings DISABLE TRIGGER conversation_read_floor`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER TABLE public.settings ENABLE TRIGGER conversation_read_floor`); err != nil {
			t.Error(err)
		}
	})
	w := p.as("owner", http.MethodPut, "/api/settings", map[string]any{"name": name, "event_retention_days": 7, "public_url": p.a.config.AppURL, "default_language": "en"})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("disabled floor trigger produced success", w.Code, w.Body.String())
	}
	var after int
	if err := p.admin.QueryRow(ctx, `SELECT retention_days FROM public.settings WHERE organization_id=$1`, p.org).Scan(&after); err != nil || after != before {
		t.Fatal("failed floor capture committed policy change", before, after, err)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || progress {
		t.Fatal("failed floor capture published an intent", err)
	}
}

func TestRecoveryJournalRetentionFloorReaderRejectsForeignContextAndUnknownFamily(t *testing.T) {
	p, _, creator, _ := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	for _, spec := range []struct{ org, family string }{
		{p.org, "audit"}, {p.org, `{"image":"synthetic"}`}, {p.org, ""},
		{"99999999-9999-4999-8999-999999999999", "business"},
	} {
		tx := recoveryJournalProducerTx(t, p)
		if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, creator.instance); err != nil {
			t.Fatal(err)
		}
		var floor int64
		err := tx.QueryRow(ctx, `SELECT public.recovery_journal_retention_floor($1,$2,$3)`, spec.org, creator.instance, spec.family).Scan(&floor)
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("floor reader accepted a foreign or unsupported scope", spec.family)
		}
	}
}
