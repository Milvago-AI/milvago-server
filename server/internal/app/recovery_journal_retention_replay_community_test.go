package app

import (
	"context"
	"testing"
)

func seedRecoveryJournalCyclicAncestryFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.organizations SET parent_id=id WHERE id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `UPDATE public.organizations SET parent_id=NULL WHERE id=$1`, p.org); err != nil {
			t.Error(err)
		}
	})
}
