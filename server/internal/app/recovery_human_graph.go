package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	recoveryHumanGraphRows       = 1 << 18
	recoveryHumanGraphWireLimit  = 32 << 20
	recoveryHumanGraphChunkBytes = 16 << 10
)

// A canonical graph is data, not an authorization or a fresh boot proof. The
// complete journal genesis, its ordered changes and current identity must be
// verified before any restored graph can authorize traffic. Credentials and
// identity-provider bind secrets do not belong in this application graph.
type recoveryHumanGraph struct {
	Version       int                         `json:"v"`
	Edition       string                      `json:"edition"`
	Profile       string                      `json:"profile"`
	Root          string                      `json:"root"`
	Bootstrap     recoveryHumanBootstrap      `json:"bootstrap"`
	Organizations []recoveryHumanOrganization `json:"organizations"`
	Principals    []recoveryHumanPrincipal    `json:"principals"`
	Roles         []recoveryHumanRole         `json:"roles"`
	Memberships   []recoveryHumanMembership   `json:"memberships"`
	Directories   []recoveryHumanDirectory    `json:"directories"`
	Domains       []recoveryHumanDomain       `json:"domains"`
}

type recoveryHumanBootstrap struct {
	Email    string `json:"email"`
	Consumed bool   `json:"consumed"`
}

type recoveryHumanOrganization struct {
	ID         string `json:"id"`
	Parent     string `json:"parent,omitempty"`
	Name       string `json:"name"`
	RequireMFA bool   `json:"require_mfa"`
}

type recoveryHumanPrincipal struct {
	ID                     string `json:"id"`
	Realm                  string `json:"realm"`
	Subject                string `json:"subject"`
	Email                  string `json:"email"`
	DisplayName            string `json:"display_name"`
	IdentityType           string `json:"identity_type"`
	Language               string `json:"language"`
	Username               string `json:"username"`
	PendingInvitationUntil *int64 `json:"pending_invitation_until_us,omitempty"`
}

type recoveryHumanRole struct {
	Organization string   `json:"organization"`
	Name         string   `json:"name"`
	Builtin      bool     `json:"builtin"`
	Permissions  []string `json:"permissions"`
}

type recoveryHumanMembership struct {
	Organization string `json:"organization"`
	Principal    string `json:"principal"`
	Role         string `json:"role"`
	Generation   string `json:"generation"`
}

type recoveryHumanDirectory struct {
	Organization  string          `json:"organization"`
	Component     string          `json:"component"`
	Configuration directoryConfig `json:"configuration"`
}

type recoveryHumanDomain struct {
	Organization string `json:"organization"`
	Domain       string `json:"domain"`
	Challenge    string `json:"challenge"`
	VerifiedAt   *int64 `json:"verified_at_us,omitempty"`
	CreatedAt    int64  `json:"created_at_us"`
}

type recoveryHumanGraphChunk struct {
	Version int    `json:"v"`
	Profile string `json:"profile"`
	Hash    string `json:"hash"`
	Index   int    `json:"index"`
	Total   int    `json:"total"`
	Data    []byte `json:"data"`
}

func recoveryHumanUUID(value string) bool {
	return recoveryJournalUUID(value) && value != "00000000-0000-0000-0000-000000000000"
}

func recoveryHumanText(value string, maximum int, empty bool) bool {
	return (empty || value != "") && utf8.ValidString(value) && utf8.RuneCountInString(value) <= maximum && !strings.ContainsRune(value, '\x00')
}

func recoveryHumanInstant(value int64) bool {
	return value >= -62135596800000000 && value <= 253402300799999999
}

func recoveryHumanOptionalInstant(value *int64) bool {
	return value == nil || recoveryHumanInstant(*value)
}

// Bound a worst-case JSON expansion before Marshal allocates its buffer. The
// fixed allowance covers field names, punctuation, timestamps and booleans;
// escaping a valid UTF-8 string takes at most six bytes per input byte.
func recoveryHumanGraphBudget(graph recoveryHumanGraph) bool {
	rows := 0
	for _, n := range []int{len(graph.Organizations), len(graph.Principals), len(graph.Roles), len(graph.Memberships), len(graph.Directories), len(graph.Domains)} {
		if n > recoveryHumanGraphRows-rows {
			return false
		}
		rows += n
	}
	budget := 2 * recoveryHumanGraphWireLimit
	use := func(fixed int, values ...string) bool {
		if fixed > budget {
			return false
		}
		budget -= fixed
		for _, value := range values {
			if len(value) > budget/6 {
				return false
			}
			budget -= 6 * len(value)
		}
		return true
	}
	if !use(1024, graph.Edition, graph.Profile, graph.Root, graph.Bootstrap.Email) {
		return false
	}
	for _, v := range graph.Organizations {
		if !use(256, v.ID, v.Parent, v.Name) {
			return false
		}
	}
	for _, v := range graph.Principals {
		if !use(512, v.ID, v.Realm, v.Subject, v.Email, v.DisplayName, v.IdentityType, v.Language, v.Username) {
			return false
		}
	}
	for _, v := range graph.Roles {
		if len(v.Permissions) > recoveryHumanGraphRows || !use(256, v.Organization, v.Name) || !use(4*len(v.Permissions), v.Permissions...) {
			return false
		}
	}
	for _, v := range graph.Memberships {
		if !use(256, v.Organization, v.Principal, v.Role, v.Generation) {
			return false
		}
	}
	for _, v := range graph.Directories {
		d := v.Configuration
		if !use(1024, v.Organization, v.Component, d.Name, d.Vendor, d.ConnectionURL, d.BindDN, d.UsersDN, d.UsernameAttribute, d.RDNAttribute, d.UUIDAttribute, d.UserObjectClasses, d.CustomFilter, d.AuthType, d.UseTruststore) {
			return false
		}
	}
	for _, v := range graph.Domains {
		if !use(256, v.Organization, v.Domain, v.Challenge) {
			return false
		}
	}
	return true
}

func canonicalRecoveryHumanGraph(graph recoveryHumanGraph) (recoveryHumanGraph, error) {
	if !recoveryHumanGraphBudget(graph) {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	graph.Organizations = append([]recoveryHumanOrganization{}, graph.Organizations...)
	graph.Principals = append([]recoveryHumanPrincipal{}, graph.Principals...)
	graph.Roles = append([]recoveryHumanRole{}, graph.Roles...)
	graph.Memberships = append([]recoveryHumanMembership{}, graph.Memberships...)
	graph.Directories = append([]recoveryHumanDirectory{}, graph.Directories...)
	graph.Domains = append([]recoveryHumanDomain{}, graph.Domains...)
	slices.SortFunc(graph.Organizations, func(a, b recoveryHumanOrganization) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(graph.Principals, func(a, b recoveryHumanPrincipal) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(graph.Roles, func(a, b recoveryHumanRole) int {
		return strings.Compare(a.Organization+"\x00"+a.Name, b.Organization+"\x00"+b.Name)
	})
	slices.SortFunc(graph.Memberships, func(a, b recoveryHumanMembership) int {
		return strings.Compare(a.Organization+"\x00"+a.Principal, b.Organization+"\x00"+b.Principal)
	})
	slices.SortFunc(graph.Directories, func(a, b recoveryHumanDirectory) int { return strings.Compare(a.Organization, b.Organization) })
	slices.SortFunc(graph.Domains, func(a, b recoveryHumanDomain) int {
		return strings.Compare(a.Organization+"\x00"+a.Domain, b.Organization+"\x00"+b.Domain)
	})
	for i := range graph.Roles {
		graph.Roles[i].Permissions = append([]string{}, graph.Roles[i].Permissions...)
		slices.Sort(graph.Roles[i].Permissions)
		graph.Roles[i].Permissions = slices.Compact(graph.Roles[i].Permissions)
	}
	if !validRecoveryHumanGraph(graph) {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	return graph, nil
}

func validRecoveryHumanOrganizations(orgs []recoveryHumanOrganization, root string) bool {
	if len(orgs) == 0 || len(orgs) > recoveryHumanGraphRows || !recoveryHumanUUID(root) {
		return false
	}
	parents := make(map[string]string, len(orgs))
	for _, org := range orgs {
		if !recoveryHumanUUID(org.ID) || org.Parent != "" && !recoveryHumanUUID(org.Parent) || !recoveryHumanText(org.Name, 120, false) {
			return false
		}
		if _, exists := parents[org.ID]; exists {
			return false
		}
		parents[org.ID] = org.Parent
	}
	if parent, exists := parents[root]; !exists || parent != "" {
		return false
	}
	for _, org := range orgs {
		if org.Parent != "" {
			if _, exists := parents[org.Parent]; !exists {
				return false
			}
		}
	}
	// Iterative coloring visits each edge once and does not recurse with the
	// organization depth. A malformed hierarchy cannot exhaust the Go stack.
	colors := make(map[string]uint8, len(orgs))
	for _, org := range orgs {
		var path []string
		current := org.ID
		for current != "" && colors[current] == 0 {
			colors[current] = 1
			path = append(path, current)
			current = parents[current]
		}
		if current != "" && colors[current] == 1 {
			return false
		}
		for _, id := range path {
			colors[id] = 2
		}
	}
	return true
}

func validRecoveryHumanGraph(graph recoveryHumanGraph) bool {
	if graph.Version != 1 || graph.Edition != Edition || !recoveryHumanUUID(graph.Profile) ||
		Edition == "community" && len(graph.Organizations) != 1 || !validRecoveryHumanOrganizations(graph.Organizations, graph.Root) {
		return false
	}
	if graph.Bootstrap.Email != "" {
		if _, ok := plainAddress(graph.Bootstrap.Email); !ok {
			return false
		}
	}
	orgs := make(map[string]bool, len(graph.Organizations))
	for _, v := range graph.Organizations {
		orgs[v.ID] = true
	}
	principals, ok := recoveryHumanPrincipals(graph.Principals)
	if !ok {
		return false
	}
	roles, ok := recoveryHumanRoles(graph.Roles, orgs)
	if !ok {
		return false
	}
	rootOwner, ok := validRecoveryHumanMemberships(graph, orgs, principals, roles)
	if !ok || graph.Bootstrap.Consumed && !rootOwner {
		return false
	}
	return validRecoveryHumanDirectories(graph.Directories, orgs) && validRecoveryHumanDomains(graph.Domains, orgs)
}

func recoveryHumanPrincipals(values []recoveryHumanPrincipal) (map[string]bool, bool) {
	principals := make(map[string]bool, len(values))
	identities := make(map[string]bool, len(values))
	for _, v := range values {
		identity := v.Realm + "\x00" + v.Subject
		if !recoveryHumanUUID(v.ID) || principals[v.ID] || identities[identity] || !recoveryHumanText(v.Realm, 128, true) ||
			!ldapSubjectPattern.MatchString(v.Subject) || !recoveryHumanText(v.DisplayName, 4096, true) || !languageAllowed(v.Language) ||
			!recoveryHumanText(v.Username, 254, true) || !recoveryHumanOptionalInstant(v.PendingInvitationUntil) ||
			v.IdentityType != "local" && v.IdentityType != "sso" && v.IdentityType != "ldap" {
			return nil, false
		}
		if v.Email != "" {
			if _, ok := plainAddress(v.Email); !ok {
				return nil, false
			}
		}
		if v.Realm != "" && !ldapSubjectPattern.MatchString(v.Realm) {
			return nil, false
		}
		principals[v.ID] = true
		identities[identity] = true
	}
	return principals, true
}

func recoveryHumanRoles(values []recoveryHumanRole, orgs map[string]bool) (map[string]bool, bool) {
	roles := make(map[string]bool, len(values))
	for _, v := range values {
		key := v.Organization + "\x00" + v.Name
		_, builtinName := builtinRolePermissions[v.Name]
		if !orgs[v.Organization] || roles[key] || !recoveryHumanText(v.Name, 60, false) || !allHeld(append(slices.Clone(permissionCatalog), retiredPermissions...), v.Permissions) || builtinName != v.Builtin {
			return nil, false
		}
		roles[key] = true
	}
	return roles, true
}

// Reports whether the root organization has an owner, then whether every membership is valid.
func validRecoveryHumanMemberships(graph recoveryHumanGraph, orgs, principals, roles map[string]bool) (rootOwner, valid bool) {
	memberships := make(map[string]bool, len(graph.Memberships))
	for _, v := range graph.Memberships {
		key := v.Organization + "\x00" + v.Principal
		if !orgs[v.Organization] || !principals[v.Principal] || memberships[key] || !roles[v.Organization+"\x00"+v.Role] || !recoveryHumanUUID(v.Generation) {
			return false, false
		}
		memberships[key] = true
		if v.Organization == graph.Root && v.Role == "owner" {
			rootOwner = true
		}
	}
	return rootOwner, true
}

func validRecoveryHumanDirectories(values []recoveryHumanDirectory, orgs map[string]bool) bool {
	directories := make(map[string]bool, len(values))
	components := make(map[string]bool, len(values))
	for _, v := range values {
		if !orgs[v.Organization] || directories[v.Organization] || components[v.Component] || !validRecoveryHumanDirectory(v) {
			return false
		}
		directories[v.Organization] = true
		components[v.Component] = true
	}
	return true
}

func validRecoveryHumanDomains(values []recoveryHumanDomain, orgs map[string]bool) bool {
	domains := make(map[string]bool, len(values))
	proven := make(map[string]bool, len(values))
	for _, v := range values {
		key := v.Organization + "\x00" + v.Domain
		if !orgs[v.Organization] || domains[key] || v.Domain != strings.ToLower(v.Domain) || !emailDomain(v.Domain) ||
			utf8.RuneCountInString(v.Challenge) < 32 || !recoveryHumanText(v.Challenge, 64, false) || !recoveryHumanInstant(v.CreatedAt) || !recoveryHumanOptionalInstant(v.VerifiedAt) {
			return false
		}
		if v.VerifiedAt != nil {
			if proven[v.Domain] {
				return false
			}
			proven[v.Domain] = true
		}
		domains[key] = true
	}
	return true
}

func encodeRecoveryHumanGraph(graph recoveryHumanGraph) ([]byte, error) {
	canonical, err := canonicalRecoveryHumanGraph(graph)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(canonical)
	if err != nil || len(wire) > recoveryHumanGraphWireLimit {
		return nil, errRecoveryJournalEvidence
	}
	return wire, nil
}

// Count top-level collection elements before decoding typed slices. A dense
// array of null/empty records must not allocate millions of wide Go structs.
func boundedRecoveryHumanGraphJSON(wire []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.UseNumber()
	stack := make([]json.Delim, 0, 8)
	rows, tokens := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return len(stack) == 0 && tokens > 0
		}
		if err != nil {
			return false
		}
		tokens++
		if tokens > 8*recoveryHumanGraphRows {
			return false
		}
		delimiter, isDelimiter := token.(json.Delim)
		if len(stack) == 2 && stack[1] == '[' && (!isDelimiter || delimiter == '{' || delimiter == '[') {
			rows++
			if rows > recoveryHumanGraphRows {
				return false
			}
		}
		if isDelimiter {
			switch delimiter {
			case '{', '[':
				stack = append(stack, delimiter)
				if len(stack) > 8 {
					return false
				}
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func decodeRecoveryHumanGraph(wire []byte) (recoveryHumanGraph, error) {
	if len(wire) < 2 || len(wire) > recoveryHumanGraphWireLimit || !utf8.Valid(wire) || !boundedRecoveryHumanGraphJSON(wire) {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	var graph recoveryHumanGraph
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&graph) != nil {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	canonical, err := encodeRecoveryHumanGraph(graph)
	if err != nil || !bytes.Equal(canonical, wire) {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	return graph, nil
}

func recoveryHumanGraphDigest(wire []byte) string {
	sum := sha256.Sum256(append([]byte("milvago/recovery/human-graph/v1\x00"), wire...))
	return hex.EncodeToString(sum[:])
}

func chunkRecoveryHumanGraph(graph recoveryHumanGraph) ([]recoveryHumanGraphChunk, error) {
	wire, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		return nil, err
	}
	defer clear(wire)
	total := (len(wire) + recoveryHumanGraphChunkBytes - 1) / recoveryHumanGraphChunkBytes
	digest := recoveryHumanGraphDigest(wire)
	chunks := make([]recoveryHumanGraphChunk, 0, total)
	for index := 0; index < total; index++ {
		start := index * recoveryHumanGraphChunkBytes
		end := min(start+recoveryHumanGraphChunkBytes, len(wire))
		chunks = append(chunks, recoveryHumanGraphChunk{Version: 1, Profile: graph.Profile, Hash: digest, Index: index, Total: total, Data: bytes.Clone(wire[start:end])})
	}
	return chunks, nil
}

func joinRecoveryHumanGraph(chunks []recoveryHumanGraphChunk) (recoveryHumanGraph, error) {
	maxChunks := (recoveryHumanGraphWireLimit + recoveryHumanGraphChunkBytes - 1) / recoveryHumanGraphChunkBytes
	if len(chunks) == 0 || len(chunks) > maxChunks {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	first := chunks[0]
	if !recoveryHumanUUID(first.Profile) || !recoveryJournalHex(first.Hash, 64) || first.Total != len(chunks) {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	wire := make([]byte, 0, len(chunks)*recoveryHumanGraphChunkBytes)
	defer func() { clear(wire) }()
	for index, chunk := range chunks {
		if chunk.Version != 1 || chunk.Profile != first.Profile || chunk.Hash != first.Hash || chunk.Total != len(chunks) || chunk.Index != index || len(chunk.Data) == 0 || len(chunk.Data) > recoveryHumanGraphChunkBytes ||
			index < len(chunks)-1 && len(chunk.Data) != recoveryHumanGraphChunkBytes {
			return recoveryHumanGraph{}, errRecoveryJournalEvidence
		}
		wire = append(wire, chunk.Data...)
	}
	if recoveryHumanGraphDigest(wire) != first.Hash {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	graph, err := decodeRecoveryHumanGraph(wire)
	if err != nil || graph.Profile != first.Profile {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	return graph, nil
}
