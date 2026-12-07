package app

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

// Duplicate senders are safe: the immutable event/ciphertext pair has one signed
// journal receipt. The ordinary deployment uses one sender and never holds a SQL
// transaction across TLS. Failed decisions remain pending. A proposal with
// a verified durable disposition is excluded; general dispositions require the owner;
// its immutable envelope remains, without an acceptance receipt.
func (store *recoveryJournalIntentStore) deliverOldest(ctx context.Context) (bool, error) {
	read, cancel := context.WithTimeout(ctx, 6*time.Second)
	tx, err := store.begin(read)
	if err != nil {
		cancel()
		return false, err
	}
	var eventID string
	err = tx.QueryRow(read, `SELECT i.event_id FROM public.recovery_journal_intents i WHERE i.instance=$1 AND i.record IS NULL
 AND NOT EXISTS(SELECT 1 FROM public.recovery_journal_profile_rejections r WHERE r.instance=i.instance AND r.event_id=i.event_id)
 ORDER BY i.created_at,i.event_id LIMIT 1`, store.instance).Scan(&eventID)
	rollbackReadmodelWork(tx)
	cancel()
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	delivery, err := store.send(ctx, eventID)
	return delivery.Saved || delivery.Rejected, err
}

func runRecoveryJournalIntentSender(ctx context.Context, store *recoveryJournalIntentStore, logger *slog.Logger) error {
	if store == nil || store.client == nil {
		return errRecoveryJournalEvidence
	}
	if logger == nil {
		logger = slog.Default()
	}
	lastWarning := time.Time{}
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, 20*time.Second)
		progress, err := store.deliverOldest(work)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err == nil && progress {
			continue
		}
		delay := 250 * time.Millisecond
		if err != nil {
			delay = time.Second
			if time.Since(lastWarning) >= 30*time.Second {
				logger.Warn("Recovery journal delivery deferred; durable intent remains pending")
				lastWarning = time.Now()
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}
