package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The persisted request is a typed query, never SQL, a callback URL, a file path
// or a serialized console request. Source adapters must bind each filter and
// preserve the family's normal privacy/projection semantics.
type historicalQuery struct {
	deviceNamesDigest string
	queryNamesDigest  string
	queryNameMatches  []string
	legacySearch      bool
	Version           int                    `json:"v"`
	Family            string                 `json:"family"`
	From              time.Time              `json:"from"`
	Until             time.Time              `json:"until"`
	Filters           historicalQueryFilters `json:"filters"`
	Content           bool                   `json:"include_content"`
	Identity          bool                   `json:"include_identity"`
}

type historicalQueryFilters struct {
	Providers    []string                       `json:"providers,omitempty"`
	Devices      []string                       `json:"devices,omitempty"`
	Subjects     []string                       `json:"subjects,omitempty"`
	Kinds        []string                       `json:"kinds,omitempty"`
	Search       string                         `json:"search,omitempty"`
	DLP          *historicalDLPFilters          `json:"dlp,omitempty"`
	Discovery    *historicalDiscoveryFilters    `json:"discovery,omitempty"`
	Conversation *historicalConversationFilters `json:"conversation,omitempty"`
}

// Only the authorization-relevant scope is stored in clear metadata. Search
// text and subject/device/provider filters remain inside the encrypted request.
type historicalQuerySummary struct {
	Family            string
	From, Until       time.Time
	Content, Identity bool
}

func (query historicalQuery) summary() historicalQuerySummary {
	return historicalQuerySummary{Family: query.Family, From: query.From.UTC(), Until: query.Until.UTC(), Content: query.Content, Identity: query.Identity}
}

var errHistoricalQuery = errors.New("invalid historical query")

func parseHistoricalQuery(wire []byte, now time.Time) (historicalQuery, []byte, error) {
	var query historicalQuery
	if len(wire) < 2 || len(wire) > 16*1024 || !utf8.Valid(wire) {
		return query, nil, errHistoricalQuery
	}
	// encoding/json permits duplicate and case-folded struct members. Reject that
	// ambiguity, explicit nulls and excessive nesting before typed decoding.
	scanner := json.NewDecoder(bytes.NewReader(wire))
	scanner.UseNumber()
	tokens := 2048
	if err := scanHistoricalJSON(scanner, 0, &tokens); err != nil {
		return query, nil, errHistoricalQuery
	}
	if _, err := scanner.Token(); !errors.Is(err, io.EOF) {
		return query, nil, errHistoricalQuery
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&query); err != nil {
		return historicalQuery{}, nil, errHistoricalQuery
	}
	if err := query.validate(now); err != nil {
		return historicalQuery{}, nil, err
	}
	query.From = query.From.UTC()
	query.Until = query.Until.UTC()
	query.Filters.Providers = historicalSortedStrings(query.Filters.Providers)
	query.Filters.Devices = historicalSortedStrings(query.Filters.Devices)
	query.Filters.Subjects = historicalSortedStrings(query.Filters.Subjects)
	query.Filters.Kinds = historicalSortedStrings(query.Filters.Kinds)
	query.Filters.Conversation = query.Filters.Conversation.normalized()
	if query.Filters.DLP != nil && *query.Filters.DLP == (historicalDLPFilters{}) {
		query.Filters.DLP = nil
	}
	if query.Filters.Discovery != nil && *query.Filters.Discovery == (historicalDiscoveryFilters{}) {
		query.Filters.Discovery = nil
	}
	canonical, err := json.Marshal(query)
	if err != nil || len(canonical) > 16*1024 {
		return historicalQuery{}, nil, errHistoricalQuery
	}
	return query, canonical, nil
}

func scanHistoricalJSON(decoder *json.Decoder, depth int, remaining *int) error {
	*remaining--
	if depth > 8 || *remaining < 0 {
		return errHistoricalQuery
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return errHistoricalQuery
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return errHistoricalQuery
			}
			key, ok := keyToken.(string)
			if !ok || len(seen) >= 32 {
				return errHistoricalQuery
			}
			normalized := strings.ToLower(key)
			// Wire names have one spelling; alternate casing cannot bypass duplicate
			// detection or acquire a different meaning in another decoder.
			if key != normalized || seen[normalized] {
				return errHistoricalQuery
			}
			seen[normalized] = true
			if err = scanHistoricalJSON(decoder, depth+1, remaining); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errHistoricalQuery
		}
	case '[':
		for decoder.More() {
			if err := scanHistoricalJSON(decoder, depth+1, remaining); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errHistoricalQuery
		}
	default:
		return errHistoricalQuery
	}
	return nil
}

func historicalSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}

func historicalQueryText(value string, maximum int) bool {
	return value != "" && len(value) <= maximum && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func (query historicalQuery) validate(now time.Time) error {
	if query.Version != 1 || now.Year() < 1970 || now.Year() > 9999 || query.From.Year() < 1970 || query.Until.Year() > 9999 ||
		!query.From.Before(query.Until) || query.Until.After(now) || query.Until.Sub(query.From) > 1095*24*time.Hour ||
		query.From.Nanosecond()%1000 != 0 || query.Until.Nanosecond()%1000 != 0 {
		return errHistoricalQuery
	}
	switch query.Family {
	case "events", "conversations", "inventory", "health", "discovery", "dlp", "audit":
	default:
		return errHistoricalQuery
	}
	if query.Content && query.Family != "events" && query.Family != "conversations" && query.Family != "dlp" {
		return errHistoricalQuery
	}
	if query.Identity && query.Family == "health" {
		return errHistoricalQuery
	}
	if len(query.Filters.Subjects) > 0 && !query.Identity {
		return errHistoricalQuery
	}
	if err := validateHistoricalDLPFilters(query.Family, query.Filters.DLP, query.Filters.Kinds); err != nil {
		return err
	}
	if err := validateHistoricalDiscoveryFilters(query.Family, query.Filters.Discovery); err != nil {
		return err
	}
	if err := validateHistoricalConversationFilters(query); err != nil {
		return err
	}
	if len(query.Filters.Search) > 0 && !historicalQueryText(query.Filters.Search, 512) {
		return errHistoricalQuery
	}
	deviceMaximum, kindMaximum := 36, 64
	deviceUUID := true
	if query.Family == "conversations" {
		if query.Filters.Conversation.regex("devices") {
			deviceMaximum, deviceUUID = 200, false
		}
		if query.Filters.Conversation.regex("kinds") {
			kindMaximum = 200
		}
	}
	for _, list := range []struct {
		values         []string
		maximum, count int
		uuid           bool
	}{
		{query.Filters.Providers, 253, 128, false}, {query.Filters.Devices, deviceMaximum, 128, deviceUUID},
		{query.Filters.Subjects, 36, 128, true}, {query.Filters.Kinds, kindMaximum, 32, false},
	} {
		if len(list.values) > list.count {
			return errHistoricalQuery
		}
		for _, value := range list.values {
			if !historicalQueryText(value, list.maximum) || (list.uuid && !historicalArtifactUUID(value)) {
				return errHistoricalQuery
			}
		}
	}
	return nil
}

func (query historicalQuery) requiredPermissions() []string {
	var base string
	switch query.Family {
	case "conversations":
		base = "conversations.read"
	case "events":
		base = permEventsRead
	case "discovery":
		base = permDiscoveryRead
	case "inventory", "health":
		base = permPolicyManage
	case "dlp":
		base = "dlp.decisions.read"
	case "audit":
		base = permAuditRead
	default:
		return nil
	}
	permissions := []string{base, "history.query"}
	if query.Family != "dlp" && (query.Filters.Conversation.hasDLP() || query.Filters.DLP != nil) {
		permissions = append(permissions, "dlp.decisions.read")
	}
	if query.Family == "inventory" && len(query.Filters.Providers) == 0 {
		permissions = append(permissions, permDiscoveryRead, "devices.read")
	}
	if query.Content {
		permissions = append(permissions, permContentRead)
	}
	if query.Identity {
		permissions = append(permissions, permIdentityReveal)
	}
	return permissions
}
