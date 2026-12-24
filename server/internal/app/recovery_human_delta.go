package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

const recoveryHumanDeltaChanges = 64

// A delta describes data. Its validity is never an authorization, journal
// acceptance or permission to release pending authority or application traffic.
type recoveryHumanDelta struct {
	Version      int                   `json:"v"`
	Edition      string                `json:"edition"`
	Profile      string                `json:"profile"`
	Root         string                `json:"root"`
	Organization string                `json:"organization"`
	Revision     int64                 `json:"revision"`
	Before       string                `json:"before"`
	ActorType    string                `json:"actor_type"`
	Actor        string                `json:"actor"`
	Changes      []recoveryHumanChange `json:"changes"`
}

type recoveryHumanChange struct {
	Kind              string                     `json:"kind"`
	Organization      string                     `json:"organization,omitempty"`
	Key               string                     `json:"key,omitempty"`
	Remove            bool                       `json:"remove,omitempty"`
	Bootstrap         *recoveryHumanBootstrap    `json:"bootstrap,omitempty"`
	OrganizationValue *recoveryHumanOrganization `json:"organization_value,omitempty"`
	Principal         *recoveryHumanPrincipal    `json:"principal,omitempty"`
	Role              *recoveryHumanRole         `json:"role,omitempty"`
	Membership        *recoveryHumanMembership   `json:"membership,omitempty"`
	Directory         *recoveryHumanDirectory    `json:"directory,omitempty"`
	Domain            *recoveryHumanDomain       `json:"domain,omitempty"`
}

func humanChangeKey(c recoveryHumanChange) string {
	return c.Kind + "\x00" + c.Organization + "\x00" + c.Key
}

func validRecoveryHumanDirectory(v recoveryHumanDirectory) bool {
	if !recoveryHumanUUID(v.Organization) || !ldapSubjectPattern.MatchString(v.Component) {
		return false
	}
	config := v.Configuration
	for _, value := range []string{config.Name, config.Vendor, config.ConnectionURL, config.BindDN, config.UsersDN, config.UsernameAttribute, config.RDNAttribute, config.UUIDAttribute, config.UserObjectClasses, config.CustomFilter, config.AuthType, config.UseTruststore} {
		if !utf8.ValidString(value) || strings.ContainsRune(value, '\x00') {
			return false
		}
	}
	return config.validate() == nil && config == v.Configuration
}

// carriesOneValue requires exactly one value, or none for a removal.
func (c recoveryHumanChange) carriesOneValue() bool {
	count := 0
	for _, present := range []bool{c.Bootstrap != nil, c.OrganizationValue != nil, c.Principal != nil, c.Role != nil, c.Membership != nil, c.Directory != nil, c.Domain != nil} {
		if present {
			count++
		}
	}
	if c.Remove {
		return count == 0
	}
	return count == 1
}

func blankOrPlainAddress(email string) bool {
	if email == "" {
		return true
	}
	_, ok := plainAddress(email)
	return ok
}

func validHumanOrganization(c recoveryHumanChange) bool {
	v := c.OrganizationValue
	return v != nil && v.ID == c.Key && (v.Parent == "" || recoveryHumanUUID(v.Parent)) && recoveryHumanText(v.Name, 120, false)
}

func validHumanPrincipal(c recoveryHumanChange) bool {
	v := c.Principal
	if v == nil || v.ID != c.Key || !recoveryHumanText(v.Realm, 128, true) || v.Realm != "" && !ldapSubjectPattern.MatchString(v.Realm) || !ldapSubjectPattern.MatchString(v.Subject) || !recoveryHumanText(v.DisplayName, 4096, true) || !languageAllowed(v.Language) || !recoveryHumanText(v.Username, 254, true) || !recoveryHumanOptionalInstant(v.PendingInvitationUntil) || v.IdentityType != "local" && v.IdentityType != "sso" && v.IdentityType != "ldap" {
		return false
	}
	return blankOrPlainAddress(v.Email)
}

func validHumanRole(c recoveryHumanChange) bool {
	v := c.Role
	if v == nil || v.Organization != c.Organization || v.Name != c.Key || len(v.Permissions) > 4*len(permissionCatalog) || !allHeld(append(slices.Clone(permissionCatalog), retiredPermissions...), v.Permissions) {
		return false
	}
	_, builtin := builtinRolePermissions[v.Name]
	return v.Builtin == builtin
}

func validHumanMembership(c recoveryHumanChange) bool {
	v := c.Membership
	return v != nil && v.Organization == c.Organization && v.Principal == c.Key && recoveryHumanText(v.Role, 60, false) && recoveryHumanUUID(v.Generation)
}

func validHumanDirectoryChange(c recoveryHumanChange) bool {
	v := c.Directory
	return v != nil && v.Organization == c.Organization && validRecoveryHumanDirectory(*v)
}

func validHumanDomain(c recoveryHumanChange) bool {
	v := c.Domain
	return v != nil && v.Organization == c.Organization && v.Domain == c.Key && utf8.RuneCountInString(v.Challenge) >= 32 && recoveryHumanText(v.Challenge, 64, false) && recoveryHumanInstant(v.CreatedAt) && recoveryHumanOptionalInstant(v.VerifiedAt)
}

func validHumanChange(c recoveryHumanChange, root string) bool {
	if !c.carriesOneValue() {
		return false
	}
	switch c.Kind {
	case "bootstrap":
		return c.Organization == root && c.Key == "" && !c.Remove && c.Bootstrap != nil && blankOrPlainAddress(c.Bootstrap.Email)
	case "organization":
		return recoveryHumanUUID(c.Organization) && c.Key == c.Organization && (c.Remove || validHumanOrganization(c))
	case "principal":
		return c.Organization == "" && recoveryHumanUUID(c.Key) && (c.Remove || validHumanPrincipal(c))
	case "role":
		return recoveryHumanUUID(c.Organization) && recoveryHumanText(c.Key, 60, false) && (c.Remove || validHumanRole(c))
	case "membership":
		return recoveryHumanUUID(c.Organization) && recoveryHumanUUID(c.Key) && (c.Remove || validHumanMembership(c))
	case "directory":
		return recoveryHumanUUID(c.Organization) && c.Key == "" && (c.Remove || validHumanDirectoryChange(c))
	case "domain":
		return recoveryHumanUUID(c.Organization) && c.Key == strings.ToLower(c.Key) && emailDomain(c.Key) && (c.Remove || validHumanDomain(c))
	default:
		return false
	}
}

func boundedHumanDeltaJSON(wire []byte) bool {
	if len(wire) < 2 || len(wire) > recoveryJournalPayloadLimit {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.UseNumber()
	stack := []json.Delim{}
	tokens, rows := 0, 0
	for {
		value, err := decoder.Token()
		if err == io.EOF {
			return len(stack) == 0 && tokens > 0
		}
		if err != nil {
			return false
		}
		tokens++
		if tokens > 8192 {
			return false
		}
		delimiter, isDelimiter := value.(json.Delim)
		if len(stack) == 2 && stack[1] == '[' && (!isDelimiter || delimiter == '{' || delimiter == '[') {
			rows++
			if rows > recoveryHumanDeltaChanges {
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

func canonicalRecoveryHumanDelta(delta recoveryHumanDelta) (recoveryHumanDelta, error) {
	if delta.Version != 1 || delta.Edition != Edition || !recoveryHumanUUID(delta.Profile) || !recoveryHumanUUID(delta.Root) || !recoveryHumanUUID(delta.Organization) || delta.Revision < 0 || delta.Revision == math.MaxInt64 || !recoveryJournalHex(delta.Before, 64) || delta.Before == recoveryJournalRootHash || len(delta.Changes) < 1 || len(delta.Changes) > recoveryHumanDeltaChanges {
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	switch delta.ActorType {
	case "account":
		if !recoveryHumanUUID(delta.Actor) {
			return recoveryHumanDelta{}, errRecoveryJournalEvidence
		}
	case "directory":
		if !ldapSubjectPattern.MatchString(delta.Actor) {
			return recoveryHumanDelta{}, errRecoveryJournalEvidence
		}
	case "system":
		if delta.Actor != "builtin_roles" {
			return recoveryHumanDelta{}, errRecoveryJournalEvidence
		}
	default:
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	delta.Changes = append([]recoveryHumanChange{}, delta.Changes...)
	for i, c := range delta.Changes {
		if !validHumanChange(c, delta.Root) {
			return recoveryHumanDelta{}, errRecoveryJournalEvidence
		}
		if c.Role != nil {
			v := *c.Role
			v.Permissions = append([]string{}, v.Permissions...)
			slices.Sort(v.Permissions)
			v.Permissions = slices.Compact(v.Permissions)
			delta.Changes[i].Role = &v
		}
	}
	slices.SortFunc(delta.Changes, func(a, b recoveryHumanChange) int { return strings.Compare(humanChangeKey(a), humanChangeKey(b)) })
	for i := 1; i < len(delta.Changes); i++ {
		if humanChangeKey(delta.Changes[i-1]) == humanChangeKey(delta.Changes[i]) {
			return recoveryHumanDelta{}, errRecoveryJournalEvidence
		}
	}
	return delta, nil
}

func decodeRecoveryHumanDelta(wire []byte) (recoveryHumanDelta, error) {
	if !boundedHumanDeltaJSON(wire) {
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	var delta recoveryHumanDelta
	if decodeRecoveryJournalJSON(wire, &delta) != nil {
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	canonical, err := canonicalRecoveryHumanDelta(delta)
	if err != nil {
		return recoveryHumanDelta{}, err
	}
	encoded, err := json.Marshal(canonical)
	if err != nil || !bytes.Equal(encoded, wire) {
		return recoveryHumanDelta{}, errRecoveryJournalEvidence
	}
	return canonical, nil
}

func (graph recoveryHumanGraph) canonicalHumanDelta(wire []byte) ([]byte, error) {
	delta, err := decodeRecoveryHumanDelta(wire)
	if err != nil {
		return nil, err
	}
	return json.Marshal(delta)
}

func recoveryHumanDeltaDigest(canonical recoveryHumanGraph) (string, error) {
	wire, err := json.Marshal(canonical)
	defer clear(wire)
	if err != nil || len(wire) > recoveryHumanGraphWireLimit {
		return "", errRecoveryJournalEvidence
	}
	hash := sha256.New()
	hash.Write([]byte("milvago/recovery/human-state/v1\x00"))
	hash.Write(wire)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (graph recoveryHumanGraph) humanDeltaStateHash() (string, error) {
	canonical, err := canonicalRecoveryHumanGraph(graph)
	if err != nil {
		return "", err
	}
	return recoveryHumanDeltaDigest(canonical)
}

func mutateHumanDeltaRows[T any](source []T, changes []recoveryHumanChange, kind string, key func(T) string, payload func(recoveryHumanChange) *T, allowed func(T, bool, *T) bool) ([]T, error) {
	rows := make(map[string]T, len(source))
	for _, row := range source {
		rows[key(row)] = row
	}
	for _, change := range changes {
		if change.Kind != kind {
			continue
		}
		id := change.Organization + "\x00" + change.Key
		prior, found := rows[id]
		next := payload(change)
		if change.Remove {
			if !found || !allowed(prior, true, nil) {
				return nil, errRecoveryJournalEvidence
			}
			delete(rows, id)
		} else {
			if next == nil || !allowed(prior, found, next) {
				return nil, errRecoveryJournalEvidence
			}
			rows[id] = *next
		}
	}
	result := make([]T, 0, len(rows))
	for _, row := range rows {
		result = append(result, row)
	}
	return result, nil
}

func humanDeltaScopeIndex(organizations []recoveryHumanOrganization, root string) (map[string]string, map[string]bool) {
	parents := make(map[string]string, len(organizations))
	children := map[string][]string{}
	for _, v := range organizations {
		parents[v.ID] = v.Parent
		children[v.Parent] = append(children[v.Parent], v.ID)
	}
	allowed := map[string]bool{}
	if _, found := parents[root]; !found {
		return parents, allowed
	}
	queue := []string{root}
	for len(queue) > 0 {
		org := queue[0]
		queue = queue[1:]
		if allowed[org] {
			continue
		}
		allowed[org] = true
		queue = append(queue, children[org]...)
	}
	return parents, allowed
}

func validHumanDeltaScope(before, after recoveryHumanGraph, delta recoveryHumanDelta) bool {
	oldParents, oldScope := humanDeltaScopeIndex(before.Organizations, delta.Organization)
	newParents, newScope := humanDeltaScopeIndex(after.Organizations, delta.Organization)
	if !oldScope[delta.Organization] || !newScope[delta.Organization] {
		return false
	}
	principalScope := map[string][2]bool{}
	for _, entry := range []struct {
		graph recoveryHumanGraph
		scope map[string]bool
	}{{before, oldScope}, {after, newScope}} {
		for _, m := range entry.graph.Memberships {
			flags := principalScope[m.Principal]
			if entry.scope[m.Organization] {
				flags[0] = true
			} else {
				flags[1] = true
			}
			principalScope[m.Principal] = flags
		}
	}
	for _, c := range delta.Changes {
		if c.Kind == "principal" {
			if delta.ActorType == "account" && c.Key == delta.Actor {
				continue
			}
			flags := principalScope[c.Key]
			if !flags[0] || flags[1] {
				return false
			}
			continue
		}
		_, existed := oldParents[c.Organization]
		_, exists := newParents[c.Organization]
		if existed && !oldScope[c.Organization] || exists && !newScope[c.Organization] {
			return false
		}
		if c.Kind == "organization" && c.Key == delta.Organization && c.OrganizationValue != nil && oldParents[c.Key] != c.OrganizationValue.Parent {
			return false
		}
	}
	switch delta.ActorType {
	case "account":
		for _, g := range []recoveryHumanGraph{before, after} {
			for _, p := range g.Principals {
				if p.ID == delta.Actor {
					return true
				}
			}
		}
		return false
	case "directory":
		for _, v := range before.Directories {
			if v.Organization == delta.Organization && v.Component == delta.Actor {
				return true
			}
		}
		return false
	case "system":
		for _, c := range delta.Changes {
			if c.Kind != "role" || c.Remove || c.Role == nil || !c.Role.Builtin {
				return false
			}
		}
		return true
	}
	return false
}

// Apply a bounded batch to an independent data copy. The caller still owns
// authorization, current identity, signed-receipt verification and SQL commit.
func (graph recoveryHumanGraph) applyHumanDelta(wire []byte, revision int64) (recoveryHumanGraph, error) {
	delta, err := decodeRecoveryHumanDelta(wire)
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	before, err := canonicalRecoveryHumanGraph(graph)
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	// Canonical graph slices own their arrays, but optional timestamps also need
	// their own cells before returning a mutable result to the applier.
	for i, v := range before.Principals {
		if v.PendingInvitationUntil != nil {
			at := *v.PendingInvitationUntil
			before.Principals[i].PendingInvitationUntil = &at
		}
	}
	for i, v := range before.Domains {
		if v.VerifiedAt != nil {
			at := *v.VerifiedAt
			before.Domains[i].VerifiedAt = &at
		}
	}
	digest, err := recoveryHumanDeltaDigest(before)
	if err != nil || delta.Before != digest || delta.Revision != revision || delta.Profile != before.Profile || delta.Root != before.Root || delta.Edition != before.Edition {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	after := before
	for _, c := range delta.Changes {
		if c.Kind == "bootstrap" {
			if before.Bootstrap.Consumed && !c.Bootstrap.Consumed {
				return recoveryHumanGraph{}, errRecoveryJournalEvidence
			}
			after.Bootstrap = *c.Bootstrap
		}
	}
	after.Organizations, err = mutateHumanDeltaRows(before.Organizations, delta.Changes, "organization", func(v recoveryHumanOrganization) string { return v.ID + "\x00" + v.ID }, func(c recoveryHumanChange) *recoveryHumanOrganization { return c.OrganizationValue }, func(_ recoveryHumanOrganization, _ bool, _ *recoveryHumanOrganization) bool { return true })
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	after.Principals, err = mutateHumanDeltaRows(before.Principals, delta.Changes, "principal", func(v recoveryHumanPrincipal) string { return "\x00" + v.ID }, func(c recoveryHumanChange) *recoveryHumanPrincipal { return c.Principal }, func(old recoveryHumanPrincipal, exists bool, next *recoveryHumanPrincipal) bool {
		return !exists || next == nil || old.Realm == next.Realm && old.Subject == next.Subject
	})
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	after.Roles, err = mutateHumanDeltaRows(before.Roles, delta.Changes, "role", func(v recoveryHumanRole) string { return v.Organization + "\x00" + v.Name }, func(c recoveryHumanChange) *recoveryHumanRole { return c.Role }, func(old recoveryHumanRole, _ bool, next *recoveryHumanRole) bool { return next != nil || !old.Builtin })
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	generations := map[string]bool{}
	for _, v := range before.Memberships {
		generations[v.Generation] = true
	}
	after.Memberships, err = mutateHumanDeltaRows(before.Memberships, delta.Changes, "membership", func(v recoveryHumanMembership) string { return v.Organization + "\x00" + v.Principal }, func(c recoveryHumanChange) *recoveryHumanMembership { return c.Membership }, func(old recoveryHumanMembership, exists bool, next *recoveryHumanMembership) bool {
		if next == nil {
			return true
		}
		if exists {
			return old.Generation == next.Generation
		}
		if generations[next.Generation] {
			return false
		}
		generations[next.Generation] = true
		return true
	})
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	after.Directories, err = mutateHumanDeltaRows(before.Directories, delta.Changes, "directory", func(v recoveryHumanDirectory) string { return v.Organization + "\x00" }, func(c recoveryHumanChange) *recoveryHumanDirectory { return c.Directory }, func(old recoveryHumanDirectory, exists bool, next *recoveryHumanDirectory) bool {
		return !exists || next == nil || old.Component == next.Component
	})
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	after.Domains, err = mutateHumanDeltaRows(before.Domains, delta.Changes, "domain", func(v recoveryHumanDomain) string { return v.Organization + "\x00" + v.Domain }, func(c recoveryHumanChange) *recoveryHumanDomain { return c.Domain }, func(_ recoveryHumanDomain, _ bool, _ *recoveryHumanDomain) bool { return true })
	if err != nil {
		return recoveryHumanGraph{}, err
	}
	after, err = canonicalRecoveryHumanGraph(after)
	if err != nil || !validHumanDeltaScope(before, after, delta) {
		return recoveryHumanGraph{}, errRecoveryJournalEvidence
	}
	return after, nil
}
