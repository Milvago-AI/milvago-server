package app

import (
	"bytes"
	"strings"
	"time"
)

type historicalConversationScope struct {
	Device   string `json:"device"`
	Source   string `json:"source"`
	Tool     string `json:"tool"`
	Provider string `json:"provider"`
}

func (s historicalConversationScope) valid() bool {
	return historicalSourceUUID(s.Device) && historicalQueryText(s.Source, 32) &&
		(s.Tool == "" || historicalQueryText(s.Tool, 1024)) && (s.Provider == "" || historicalQueryText(s.Provider, 253))
}

func (s historicalConversationScope) recoverOpening() bool {
	return s.Source == "browser" && (s.Provider == "chatgpt.com" || s.Provider == "chat.openai.com")
}

// Each row is one initial key, already normalized through the accepted
// snapshot's correlation map. FirstAt includes its retained context, not just
// the user's display interval. HasMessages excludes attachment-only records.
type historicalConversationRawGroup struct {
	Scope       historicalConversationScope `json:"scope"`
	ScopeToken  [32]byte                    `json:"scope_token"`
	Key         string                      `json:"key"`
	FirstAt     time.Time                   `json:"first_at"`
	HasMessages bool                        `json:"has_messages"`
}

type historicalConversationAlias struct {
	Scope       historicalConversationScope        `json:"scope"`
	ScopeToken  [32]byte                           `json:"scope_token"`
	Initial     string                             `json:"initial"`
	Canonical   string                             `json:"canonical"`
	MemberProof *historicalConversationMemberProof `json:"member_proof,omitempty"`
}

// The cursor, including the pending predecessor, belongs in the authenticated
// durable checkpoint. Returning a batch without its checkpoint is not progress.
type historicalConversationGroupCursor struct {
	Last    *historicalConversationRawGroup `json:"last,omitempty"`
	Pending *historicalConversationRawGroup `json:"pending,omitempty"`
	Done    bool                            `json:"done"`
}

func historicalConversationRawGroupValid(g historicalConversationRawGroup) bool {
	key := historicalConversationKeyValid(g.Key)
	return key && historicalQueryText(g.Key, conversationKeyMax) && g.Scope.valid() && g.ScopeToken != ([32]byte{}) && g.FirstAt.Year() >= 1970 &&
		g.FirstAt.Year() <= 9999 && g.FirstAt.Nanosecond()%1000 == 0
}

func historicalConversationRawGroupCompare(a, b historicalConversationRawGroup) int {
	if cmp := bytes.Compare(a.ScopeToken[:], b.ScopeToken[:]); cmp != 0 {
		return cmp
	}
	if a.FirstAt.Before(b.FirstAt) {
		return -1
	}
	if a.FirstAt.After(b.FirstAt) {
		return 1
	}
	return strings.Compare(a.Key, b.Key)
}

func historicalConversationGroupCursorValid(c historicalConversationGroupCursor) bool {
	if c.Done {
		return c.Last == nil && c.Pending == nil
	}
	if c.Last == nil {
		return c.Pending == nil
	}
	if !historicalConversationRawGroupValid(*c.Last) {
		return false
	}
	if c.Pending != nil {
		p := c.Pending
		if !historicalConversationRawGroupValid(*p) || !p.HasMessages || !p.Scope.recoverOpening() ||
			p.Scope != c.Last.Scope || p.ScopeToken != c.Last.ScopeToken || historicalConversationRawGroupCompare(*p, *c.Last) > 0 {
			return false
		}
	}
	return true
}

// Navigation-only groups do not interrupt the predecessor relation. Only the
// immediately preceding eligible unnamed group joins a named ChatGPT group;
// repeated unnamed groups must not collapse transitively into one conversation.
// Rows must follow (scope token, first timestamp, initial key COLLATE "C").
func reduceHistoricalConversationGroups(c historicalConversationGroupCursor, groups []historicalConversationRawGroup, finish bool) ([]historicalConversationAlias, historicalConversationGroupCursor, error) {
	if !historicalConversationGroupCursorValid(c) || len(groups) > 128 || (c.Done && (len(groups) > 0 || !finish)) {
		return nil, historicalConversationGroupCursor{}, errHistoricalArtifactEvidence
	}
	if c.Done {
		return nil, c, nil
	}
	// Never mutate the caller's cursor: a failed frame or failed transaction must
	// remain safely retryable from its last authenticated checkpoint.
	next := c
	if c.Last != nil {
		copy := *c.Last
		next.Last = &copy
	}
	if c.Pending != nil {
		copy := *c.Pending
		next.Pending = &copy
	}
	aliases := make([]historicalConversationAlias, 0, len(groups)+1)
	emit := func(g historicalConversationRawGroup, key string) {
		aliases = append(aliases, historicalConversationAlias{Scope: g.Scope, ScopeToken: g.ScopeToken, Initial: g.Key, Canonical: key})
	}
	for _, g := range groups {
		if !historicalConversationRawGroupValid(g) || next.Last != nil &&
			(historicalConversationRawGroupCompare(*next.Last, g) >= 0 || next.Last.ScopeToken == g.ScopeToken && next.Last.Scope != g.Scope) {
			return nil, historicalConversationGroupCursor{}, errHistoricalArtifactEvidence
		}
		if next.Pending != nil && next.Pending.ScopeToken != g.ScopeToken {
			emit(*next.Pending, next.Pending.Key)
			next.Pending = nil
		}
		last := g
		next.Last = &last
		if !g.Scope.recoverOpening() || !g.HasMessages {
			emit(g, g.Key)
			continue
		}
		if next.Pending != nil {
			key := next.Pending.Key
			if !strings.HasPrefix(key, "conv:") && strings.HasPrefix(g.Key, "conv:") {
				key = g.Key
			}
			emit(*next.Pending, key)
		}
		pending := g
		next.Pending = &pending
	}
	if finish {
		if next.Pending != nil {
			emit(*next.Pending, next.Pending.Key)
		}
		next = historicalConversationGroupCursor{Done: true}
	}
	return aliases, next, nil
}
