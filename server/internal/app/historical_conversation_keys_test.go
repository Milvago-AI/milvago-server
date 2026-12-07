package app

import (
	"strings"
	"testing"
)

func TestHistoricalConversationKeysPreserveMigratedSourceUUIDs(t *testing.T) {
	for _, id := range []string{
		"00000000-0000-0000-0000-000000000000",
		"00000000-0000-0000-0000-000000000001",
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
	} {
		if !historicalSourceUUID(id) || !historicalConversationKeyValid("event:"+id) {
			t.Fatal("a valid migrated source ID cannot complete the historical pipeline", id)
		}
		if _, _, _, valid := splitConversationKey("event:" + id); valid {
			t.Fatal("private artifact compatibility changed console request admission", id)
		}
	}
	for _, key := range []string{"event:" + historicalTestID(32902), "conv:synthetic", "corr:synthetic"} {
		if !historicalConversationKeyValid(key) {
			t.Fatal("existing valid conversation key changed", key)
		}
	}
	for _, key := range []string{"", "event:", "conv:", "corr:", "image/png", "event:data:image/png", "event:{}", "event:[]",
		"event:00000000000000000000000000000000", "event:00000000-0000-0000-0000-00000000000g",
		"event:00000000-0000-0000-0000-000000000000\n", "event:00000000-0000-0000-0000-000000000000\x00",
		"unknown:00000000-0000-0000-0000-000000000000", "event:" + strings.Repeat("0", 1024)} {
		if historicalConversationKeyValid(key) {
			t.Fatal("malformed private conversation key was admitted", key)
		}
	}
}
