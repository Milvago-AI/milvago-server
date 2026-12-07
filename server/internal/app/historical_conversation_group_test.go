package app

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func historicalGroupFixture(n int, key string, messages bool) historicalConversationRawGroup {
	return historicalConversationRawGroup{
		Scope:      historicalConversationScope{Device: "00000000-0000-0000-0000-000000000001", Source: "browser", Tool: "synthetic", Provider: "chatgpt.com"},
		ScopeToken: [32]byte{1}, Key: key, FirstAt: time.Date(2026, 1, 1, 0, 0, n, 0, time.UTC), HasMessages: messages,
	}
}

func TestHistoricalConversationGroupingSurvivesEveryPageBoundaryAndSerializedCheckpoint(t *testing.T) {
	groups := []historicalConversationRawGroup{
		historicalGroupFixture(0, "corr:first", true), historicalGroupFixture(1, "corr:second", true),
		historicalGroupFixture(2, "conv:navigation-only", false), historicalGroupFixture(3, "conv:named", true),
		historicalGroupFixture(4, "corr:trailing", true),
	}
	want := map[string]string{"corr:first": "corr:first", "corr:second": "conv:named", "conv:navigation-only": "conv:navigation-only", "conv:named": "conv:named", "corr:trailing": "corr:trailing"}
	for width := 1; width <= len(groups); width++ {
		var cursor historicalConversationGroupCursor
		got := map[string]string{}
		for offset := 0; offset < len(groups); offset += width {
			end := min(offset+width, len(groups))
			aliases, next, err := reduceHistoricalConversationGroups(cursor, groups[offset:end], end == len(groups))
			if err != nil {
				t.Fatal(width, err)
			}
			for _, alias := range aliases {
				if _, exists := got[alias.Initial]; exists {
					t.Fatal("group emitted twice")
				}
				got[alias.Initial] = alias.Canonical
			}
			wire, _ := json.Marshal(next)
			if err = json.Unmarshal(wire, &cursor); err != nil {
				t.Fatal(err)
			}
		}
		if !cursor.Done || !reflect.DeepEqual(got, want) {
			t.Fatal("page boundary changed conversation membership", width, got)
		}
	}
}

func TestHistoricalConversationGroupingKeepsDeviceProviderAndNativeScopesSeparate(t *testing.T) {
	for _, field := range []string{"device", "provider", "source", "tool"} {
		first := historicalGroupFixture(0, "corr:opening", true)
		second := historicalGroupFixture(1, "conv:other-scope", true)
		second.ScopeToken = [32]byte{2}
		switch field {
		case "device":
			second.Scope.Device = "00000000-0000-0000-0000-000000000002"
		case "provider":
			second.Scope.Provider = "synthetic.invalid"
		case "source":
			second.Scope.Source = "native"
		case "tool":
			second.Scope.Tool = "another"
		}
		aliases, c, err := reduceHistoricalConversationGroups(historicalConversationGroupCursor{}, []historicalConversationRawGroup{first, second}, true)
		if err != nil || !c.Done || len(aliases) != 2 || aliases[0].Canonical != first.Key || aliases[1].Canonical != second.Key {
			t.Fatal("cross-scope conversation merge", field, aliases, err)
		}
	}
	for _, scope := range []historicalConversationScope{
		{Device: "00000000-0000-0000-0000-000000000001", Source: "native", Tool: "synthetic", Provider: "chatgpt.com"},
		{Device: "00000000-0000-0000-0000-000000000001", Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid"},
	} {
		a := historicalGroupFixture(0, "corr:opening", true)
		b := historicalGroupFixture(1, "conv:named", true)
		a.Scope = scope
		b.Scope = scope
		aliases, _, err := reduceHistoricalConversationGroups(historicalConversationGroupCursor{}, []historicalConversationRawGroup{a, b}, true)
		if err != nil || len(aliases) != 2 || aliases[0].Canonical != a.Key {
			t.Fatal("ChatGPT recovery leaked into another source", err)
		}
	}
}

func TestHistoricalConversationGroupingRejectsBadOrderScopeCollisionAndOversizedFramesAtomically(t *testing.T) {
	a := historicalGroupFixture(0, "corr:opening", true)
	_, cursor, err := reduceHistoricalConversationGroups(historicalConversationGroupCursor{}, []historicalConversationRawGroup{a}, false)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(cursor)
	bad := historicalGroupFixture(1, "conv:named", true)
	bad.Scope.Tool = "collision"
	oversized := make([]historicalConversationRawGroup, 129)
	for _, groups := range [][]historicalConversationRawGroup{{a}, {historicalGroupFixture(-1, "conv:earlier", true)}, {bad}, {historicalGroupFixture(1, "invalid", true)}, {historicalGroupFixture(1, "conv:"+string([]byte{0xff}), true)}, oversized} {
		aliases, next, err := reduceHistoricalConversationGroups(cursor, groups, false)
		if err == nil || len(aliases) != 0 || next.Last != nil {
			t.Fatal("invalid frame changed progress", err)
		}
		after, _ := json.Marshal(cursor)
		if string(before) != string(after) {
			t.Fatal("failed frame mutated retry cursor")
		}
	}
	aliases, next, err := reduceHistoricalConversationGroups(cursor, []historicalConversationRawGroup{historicalGroupFixture(1, "conv:named", true)}, true)
	if err != nil || len(aliases) != 2 || aliases[0].Canonical != "conv:named" || !next.Done {
		t.Fatal("retry lost pending opening", err)
	}
}

func TestHistoricalConversationGroupingFlushesEmptyEndAndCannotReplayAfterCompletion(t *testing.T) {
	last := historicalGroupFixture(0, "corr:last", true)
	_, c, err := reduceHistoricalConversationGroups(historicalConversationGroupCursor{}, []historicalConversationRawGroup{last}, false)
	if err != nil {
		t.Fatal(err)
	}
	aliases, done, err := reduceHistoricalConversationGroups(c, nil, true)
	if err != nil || !done.Done || len(aliases) != 1 || aliases[0].Canonical != last.Key {
		t.Fatal("empty end lost pending group", err)
	}
	if aliases, _, err = reduceHistoricalConversationGroups(done, nil, true); err != nil || len(aliases) != 0 {
		t.Fatal("completed cursor replayed output")
	}
	if _, _, err = reduceHistoricalConversationGroups(done, []historicalConversationRawGroup{last}, true); err == nil {
		t.Fatal("new source accepted after completion")
	}
}
