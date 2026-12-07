package app

import (
	"context"
	"testing"
)

func TestRecoveryHumanApplicationExistingReplayResolvesPendingWithoutOpeningHumanTraffic(t *testing.T) {
	f, _ := newHumanApplicationFixture(t)
	record, digest, _ := stageHumanApplication(t, f)
	f.base.setCurrentJournalSource(nil)
	replay := &recoveryJournalReplay{source: f.store.client, target: f.target, instance: f.base.instance, signingKey: f.base.signingKey, publicKeys: f.base.publicKeys, decryptionKeys: f.base.erasureKeys}
	pass, _ := replay.batch(context.Background(), 1)
	if pass.Applied != 1 || pass.Cursor.Sequence != record.Sequence || pass.Cursor.Hash != digest || pass.Ready {
		t.Fatal("existing replay did not atomically consume its accepted pending decision or opened unfinished human traffic", pass)
	}
	if f.base.currentSource != nil {
		t.Fatal("replay mutated the controller's configured client")
	}
	var outcome string
	var pending string
	if err := f.p.admin.QueryRow(context.Background(), `SELECT o.outcome,coalesce(s.pending_event,'') FROM public.recovery_human_authority_outcomes o CROSS JOIN public.recovery_human_authority_state s WHERE o.event_id=$1 AND s.singleton`, record.Envelope.EventID).Scan(&outcome, &pending); err != nil || outcome != "applied" || pending != "" {
		t.Fatal("replay cursor advanced without consuming the pending outcome", err)
	}
}
