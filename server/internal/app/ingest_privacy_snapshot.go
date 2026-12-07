package app

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

func cloneIngestPrivacy(view PrivacyView) PrivacyView {
	view.Config.IgnoredDomains = slices.Clone(view.Config.IgnoredDomains)
	return view
}

// Ingestion installed this context only after taking the organization-chain
// privacy barriers and the device/policy locks. Its policy is pinned to commit.
func rememberIngestPrivacy(ctx context.Context, tx pgx.Tx, org string, view PrivacyView) {
	if snapshot := transactionCatalogSnapshot(ctx, tx); snapshot != nil {
		copy := cloneIngestPrivacy(view)
		snapshot.privacyOrg, snapshot.privacy = org, &copy
	}
}

// Used only after effectiveShadow and readIngestDeviceMetadata in v2 ingestion:
// both leave the transaction's RLS context on this same organization. General
// privacy readers keep their live reads and unconditional context restoration.
func (a *App) readIngestPrivacy(ctx context.Context, tx pgx.Tx, org string) (PrivacyView, error) {
	if err := ctx.Err(); err != nil {
		return PrivacyView{}, err
	}
	if snapshot := transactionCatalogSnapshot(ctx, tx); snapshot != nil && snapshot.privacyOrg == org && snapshot.privacy != nil {
		return cloneIngestPrivacy(*snapshot.privacy), nil
	}
	return a.readPrivacy(ctx, tx, org)
}
