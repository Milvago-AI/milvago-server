package app

import (
	"os"
	"testing"
)

func productionMixedHeartbeatBody(t *testing.T) []byte {
	t.Helper()
	if os.Getenv("MILVAGO_PRODUCTION_COLLECTOR_STATUS") != "" {
		t.Fatal("unsupported metadata qualification payload")
	}
	return []byte(`{"version":"0.7.0","dlp_engine":3,"discovery_engine":1,"os_user":"Synthetic mixed account","browsers":[]}`)
}
