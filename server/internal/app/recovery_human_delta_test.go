package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type humanDeltaCodec interface {
	humanDeltaStateHash() (string, error)
	canonicalHumanDelta([]byte) ([]byte, error)
	applyHumanDelta([]byte, int64) (recoveryHumanGraph, error)
}

func requireHumanDelta(t *testing.T, graph recoveryHumanGraph) humanDeltaCodec {
	t.Helper()
	codec, ok := any(graph).(humanDeltaCodec)
	if !ok {
		t.Fatal("typed human authority delta is unavailable")
	}
	return codec
}

type humanDeltaTestChange struct {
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
type humanDeltaTestWire struct {
	Version      int                    `json:"v"`
	Edition      string                 `json:"edition"`
	Profile      string                 `json:"profile"`
	Root         string                 `json:"root"`
	Organization string                 `json:"organization"`
	Revision     int64                  `json:"revision"`
	Before       string                 `json:"before"`
	ActorType    string                 `json:"actor_type"`
	Actor        string                 `json:"actor"`
	Changes      []humanDeltaTestChange `json:"changes"`
}

func humanDeltaDirectory(org string) recoveryHumanDirectory {
	return recoveryHumanDirectory{Organization: org, Component: "synthetic-component", Configuration: directoryConfig{Name: "Synthetic directory", Vendor: "ad", ConnectionURL: "ldaps://directory.example.invalid", UsersDN: "dc=example,dc=invalid", UsernameAttribute: "uid", RDNAttribute: "uid", UUIDAttribute: "entryUUID", UserObjectClasses: "person", SearchScope: 2, AuthType: "none", UseTruststore: "always", Pagination: true}}
}

func humanDeltaValue(t *testing.T, g recoveryHumanGraph, revision int64, changes []humanDeltaTestChange) humanDeltaTestWire {
	t.Helper()
	wire, err := encodeRecoveryHumanGraph(g)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("milvago/recovery/human-state/v1\x00"), wire...))
	clear(wire)
	actor := "33333333-3333-4333-8333-333333333333"
	if len(g.Principals) > 0 {
		actor = g.Principals[0].ID
	}
	return humanDeltaTestWire{1, Edition, g.Profile, g.Root, g.Root, revision, hex.EncodeToString(digest[:]), "account", actor, changes}
}

func humanDeltaEncode(t *testing.T, value humanDeltaTestWire) []byte {
	t.Helper()
	value.Changes = append([]humanDeltaTestChange{}, value.Changes...)
	slices.SortFunc(value.Changes, func(a, b humanDeltaTestChange) int {
		return strings.Compare(a.Kind+"\x00"+a.Organization+"\x00"+a.Key, b.Kind+"\x00"+b.Organization+"\x00"+b.Key)
	})
	for i, c := range value.Changes {
		if c.Role != nil {
			role := *c.Role
			role.Permissions = append([]string{}, role.Permissions...)
			slices.Sort(role.Permissions)
			role.Permissions = slices.Compact(role.Permissions)
			value.Changes[i].Role = &role
		}
	}
	wire, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func humanDeltaRoleChange(g recoveryHumanGraph, index int) humanDeltaTestChange {
	membership := g.Memberships[index]
	membership.Role = "owner"
	return humanDeltaTestChange{Kind: "membership", Organization: g.Root, Key: membership.Principal, Membership: &membership}
}

func TestRecoveryHumanDeltaEightThousandPrincipalsChangeOneIncarnationWithoutMutatingInput(t *testing.T) {
	graph := recoveryHumanGraphFixture(8000)
	codec := requireHumanDelta(t, graph)
	graph.Principals[2].PendingInvitationUntil = recoveryHumanTestInstant(0)
	graph.Domains = []recoveryHumanDomain{{Organization: graph.Root, Domain: "example.invalid", Challenge: strings.Repeat("a", 32), CreatedAt: -1, VerifiedAt: recoveryHumanTestInstant(0)}}
	before := cloneRecoveryHumanGraphTest(t, graph)
	codec = requireHumanDelta(t, graph)
	value := humanDeltaValue(t, graph, 0, []humanDeltaTestChange{humanDeltaRoleChange(graph, 1)})
	wire := humanDeltaEncode(t, value)
	digest, err := codec.humanDeltaStateHash()
	if err != nil || digest != value.Before {
		t.Fatal("state digest did not bind the canonical graph", err)
	}
	if len(wire) > 2048 {
		t.Fatal("single member change grew with principal count", len(wire))
	}
	canonical, err := codec.canonicalHumanDelta(wire)
	if err != nil || !bytes.Equal(canonical, wire) {
		t.Fatal("canonical delta changed its bytes", err)
	}
	after, err := codec.applyHumanDelta(wire, 0)
	if err != nil || len(after.Principals) != 8000 || len(after.Memberships) != 8000 {
		t.Fatal(err)
	}
	for i, m := range after.Memberships {
		expected := graph.Memberships[i]
		if i == 1 {
			expected.Role = "owner"
		}
		if m != expected {
			t.Fatal("delta changed another member or incarnation", i)
		}
	}
	if !reflect.DeepEqual(graph, before) {
		t.Fatal("delta changed its caller's graph")
	}
	*after.Principals[2].PendingInvitationUntil = 5
	*after.Domains[0].VerifiedAt = 5
	if *graph.Principals[2].PendingInvitationUntil != 0 || *graph.Domains[0].VerifiedAt != 0 {
		t.Fatal("result retained writable timestamp aliases into input")
	}
}

func TestRecoveryHumanDeltaTypedRowsCoverAllAuthorityFamiliesInOneBatch(t *testing.T) {
	graph := recoveryHumanGraphFixture(3)
	codec := requireHumanDelta(t, graph)
	bootstrap := graph.Bootstrap
	bootstrap.Email = "Other-Owner@Example.Invalid"
	org := graph.Organizations[0]
	org.Name = "  Updated organization  "
	org.RequireMFA = false
	principal := graph.Principals[1]
	principal.DisplayName = "A\tchanged principal"
	principal.PendingInvitationUntil = recoveryHumanTestInstant(0)
	role := recoveryHumanRole{Organization: graph.Root, Name: "new role", Permissions: []string{permMembersManage, permOverviewRead}}
	member := graph.Memberships[1]
	member.Role = role.Name
	directory := humanDeltaDirectory(graph.Root)
	domain := recoveryHumanDomain{Organization: graph.Root, Domain: "example.invalid", Challenge: strings.Repeat("é", 32), CreatedAt: -1, VerifiedAt: recoveryHumanTestInstant(0)}
	changes := []humanDeltaTestChange{{Kind: "bootstrap", Organization: graph.Root, Bootstrap: &bootstrap}, {Kind: "organization", Organization: graph.Root, Key: graph.Root, OrganizationValue: &org}, {Kind: "principal", Key: principal.ID, Principal: &principal}, {Kind: "role", Organization: graph.Root, Key: role.Name, Role: &role}, {Kind: "membership", Organization: graph.Root, Key: member.Principal, Membership: &member}, {Kind: "directory", Organization: graph.Root, Directory: &directory}, {Kind: "domain", Organization: graph.Root, Key: domain.Domain, Domain: &domain}}
	wire := humanDeltaEncode(t, humanDeltaValue(t, graph, 12, changes))
	after, err := codec.applyHumanDelta(wire, 12)
	if err != nil {
		t.Fatal(err)
	}
	if after.Bootstrap.Email != bootstrap.Email || after.Organizations[0].Name != org.Name || after.Organizations[0].RequireMFA || after.Principals[1].DisplayName != principal.DisplayName || *after.Principals[1].PendingInvitationUntil != 0 || after.Memberships[1].Role != role.Name || len(after.Directories) != 1 || len(after.Domains) != 1 || after.Domains[0].CreatedAt != -1 || *after.Domains[0].VerifiedAt != 0 {
		t.Fatal("delta lost authority fields or nullable instants")
	}
	if _, err := encodeRecoveryHumanGraph(after); err != nil {
		t.Fatal("delta did not produce a complete valid graph", err)
	}
	for _, actorType := range []string{"directory", "system"} {
		t.Run(actorType, func(t *testing.T) {
			var change humanDeltaTestChange
			actor := ""
			if actorType == "directory" {
				d := after.Directories[0]
				d.Configuration.Name = "Changed directory"
				actor = d.Component
				change = humanDeltaTestChange{Kind: "directory", Organization: after.Root, Directory: &d}
			} else {
				for _, r := range after.Roles {
					if r.Name == "owner" {
						copy := r
						change = humanDeltaTestChange{Kind: "role", Organization: after.Root, Key: r.Name, Role: &copy}
					}
				}
				actor = "builtin_roles"
			}
			value := humanDeltaValue(t, after, 13, []humanDeltaTestChange{change})
			value.ActorType = actorType
			value.Actor = actor
			if _, err := requireHumanDelta(t, after).applyHumanDelta(humanDeltaEncode(t, value), 13); err != nil {
				t.Fatal("typed producer identity lost its data scope", err)
			}
		})
	}
}

func TestRecoveryHumanDeltaRejectsStaleGraphScopeIdentityAndGenerationChanges(t *testing.T) {
	requireHumanDelta(t, recoveryHumanGraph{})
	for _, damage := range []string{"revision", "digest", "profile", "root", "edition", "actor", "realm", "subject", "generation", "duplicate", "unknown-role", "dangling-role", "last-owner", "directory-rebind", "identity-collision", "reuse-generation"} {
		t.Run(damage, func(t *testing.T) {
			graph := recoveryHumanGraphFixture(3)
			graph.Directories = []recoveryHumanDirectory{humanDeltaDirectory(graph.Root)}
			codec := requireHumanDelta(t, graph)
			before := cloneRecoveryHumanGraphTest(t, graph)
			value := humanDeltaValue(t, graph, 9, []humanDeltaTestChange{humanDeltaRoleChange(graph, 1)})
			switch damage {
			case "revision":
				value.Revision = 10
			case "digest":
				value.Before = strings.Repeat("f", 64)
			case "profile":
				value.Profile = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "root":
				value.Root = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "edition":
				value.Edition = "another-edition"
			case "actor":
				value.Actor = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "realm", "subject":
				p := graph.Principals[1]
				if damage == "realm" {
					p.Realm = "another-realm"
				} else {
					p.Subject = "another-subject"
				}
				value.Changes = []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}}
			case "generation":
				m := *value.Changes[0].Membership
				m.Generation = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				value.Changes[0].Membership = &m
			case "duplicate":
				value.Changes = append(value.Changes, value.Changes[0])
			case "unknown-role":
				m := *value.Changes[0].Membership
				m.Role = "missing"
				value.Changes[0].Membership = &m
			case "dangling-role":
				value.Changes = []humanDeltaTestChange{{Kind: "role", Organization: graph.Root, Key: "synthetic", Remove: true}}
			case "last-owner":
				value.Changes = []humanDeltaTestChange{{Kind: "membership", Organization: graph.Root, Key: graph.Principals[0].ID, Remove: true}}
			case "directory-rebind":
				d := graph.Directories[0]
				d.Component = "another-component"
				value.Changes = []humanDeltaTestChange{{Kind: "directory", Organization: graph.Root, Directory: &d}}
			case "identity-collision", "reuse-generation":
				p := graph.Principals[1]
				p.ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				if damage == "reuse-generation" {
					p.Subject = "new-subject"
				}
				m := graph.Memberships[1]
				m.Principal = p.ID
				if damage == "identity-collision" {
					m.Generation = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
				}
				value.Changes = []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}, {Kind: "membership", Organization: graph.Root, Key: p.ID, Membership: &m}}
			}
			after, err := codec.applyHumanDelta(humanDeltaEncode(t, value), 9)
			if err == nil || !reflect.DeepEqual(after, recoveryHumanGraph{}) {
				t.Fatal("invalid decision returned a partial or usable graph", damage, err)
			}
			if !reflect.DeepEqual(graph, before) {
				t.Fatal("rejected delta mutated its input", damage)
			}
		})
	}
}

func TestRecoveryHumanDeltaWireRejectsAmbiguousTypesAndOversizedCollections(t *testing.T) {
	graph := recoveryHumanGraphFixture(3)
	codec := requireHumanDelta(t, graph)
	value := humanDeltaValue(t, graph, 0, []humanDeltaTestChange{humanDeltaRoleChange(graph, 1)})
	good := humanDeltaEncode(t, value)
	mutations := map[string][]byte{
		"image-in-actor":    bytes.Replace(good, []byte(`"actor":"`+value.Actor+`"`), []byte(`"actor":{"image":"encoded"}`), 1),
		"string-revision":   bytes.Replace(good, []byte(`"revision":0`), []byte(`"revision":"0"`), 1),
		"float-revision":    bytes.Replace(good, []byte(`"revision":0`), []byte(`"revision":0.0`), 1),
		"exponent-revision": bytes.Replace(good, []byte(`"revision":0`), []byte(`"revision":0e0`), 1),
		"overflow":          bytes.Replace(good, []byte(`"revision":0`), []byte(`"revision":9223372036854775808`), 1),
		"max-revision":      bytes.Replace(good, []byte(`"revision":0`), []byte(`"revision":9223372036854775807`), 1),
		"negative-revision": bytes.Replace(good, []byte(`"revision":0`), []byte(`"revision":-1`), 1),
		"duplicate-header":  append([]byte(`{"v":1,`), good[1:]...),
		"unknown-field":     append([]byte(`{"image":{},`), good[1:]...),
		"case-alias":        bytes.Replace(good, []byte(`"profile"`), []byte(`"Profile"`), 1),
		"space":             append([]byte(" "), good...),
		"trailing":          append(append([]byte{}, good...), []byte(`{}`)...),
		"too-large":         bytes.Repeat([]byte("x"), recoveryJournalPayloadLimit+1),
	}
	excessive := value
	excessive.Changes = make([]humanDeltaTestChange, 65)
	for i := range excessive.Changes {
		p := graph.Principals[1]
		p.ID = fmt.Sprintf("%08x-aaaa-4aaa-8aaa-%012x", i+1, i+1)
		excessive.Changes[i] = humanDeltaTestChange{Kind: "principal", Key: p.ID, Principal: &p}
	}
	mutations["too-many-changes"] = humanDeltaEncode(t, excessive)
	for name, wire := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := codec.canonicalHumanDelta(wire); err == nil {
				t.Fatal("noncanonical or unbounded input accepted", name)
			}
		})
	}
	for _, damage := range []string{"null-payload", "cross-kind", "unknown-permission", "directory-secret"} {
		t.Run(damage, func(t *testing.T) {
			v := value
			switch damage {
			case "null-payload":
				v.Changes = []humanDeltaTestChange{{Kind: "membership", Organization: graph.Root, Key: graph.Principals[1].ID}}
			case "cross-kind":
				p := graph.Principals[1]
				v.Changes = []humanDeltaTestChange{{Kind: "membership", Organization: graph.Root, Key: p.ID, Principal: &p}}
			case "unknown-permission":
				r := recoveryHumanRole{Organization: graph.Root, Name: "custom", Permissions: []string{"unrecognized.permission"}}
				v.Changes = []humanDeltaTestChange{{Kind: "role", Organization: graph.Root, Key: r.Name, Role: &r}}
			case "directory-secret":
				d := humanDeltaDirectory(graph.Root)
				v.Changes = []humanDeltaTestChange{{Kind: "directory", Organization: graph.Root, Directory: &d}}
			}
			wire := humanDeltaEncode(t, v)
			if damage == "directory-secret" {
				wire = bytes.Replace(wire, []byte(`"configuration":{`), []byte(`"configuration":{"bind_credential":"synthetic-forbidden",`), 1)
			}
			if _, err := codec.canonicalHumanDelta(wire); err == nil {
				t.Fatal("malformed typed row accepted", damage)
			}
		})
	}
}

func TestRecoveryHumanDeltaRemovalPreservesReferencesAndBootstrapClaimIsMonotone(t *testing.T) {
	graph := recoveryHumanGraphFixture(3)
	requireHumanDelta(t, graph)
	graph.Directories = []recoveryHumanDirectory{humanDeltaDirectory(graph.Root)}
	graph.Domains = []recoveryHumanDomain{{Organization: graph.Root, Domain: "example.invalid", Challenge: strings.Repeat("a", 32), CreatedAt: 0}}
	changes := []humanDeltaTestChange{{Kind: "membership", Organization: graph.Root, Key: graph.Principals[2].ID, Remove: true}, {Kind: "principal", Key: graph.Principals[2].ID, Remove: true}, {Kind: "directory", Organization: graph.Root, Remove: true}, {Kind: "domain", Organization: graph.Root, Key: "example.invalid", Remove: true}}
	after, err := requireHumanDelta(t, graph).applyHumanDelta(humanDeltaEncode(t, humanDeltaValue(t, graph, 0, changes)), 0)
	if err != nil || len(after.Principals) != 2 || len(after.Memberships) != 2 || len(after.Directories) != 0 || len(after.Domains) != 0 {
		t.Fatal("explicit retirement data left dangling references", err)
	}
	empty := recoveryHumanGraphFixture(0)
	claimant := recoveryHumanPrincipal{ID: "33333333-3333-4333-8333-333333333333", Subject: "synthetic-claimant", Email: "synthetic-owner@example.invalid", IdentityType: "local", Language: "en"}
	membership := recoveryHumanMembership{Organization: empty.Root, Principal: claimant.ID, Role: "owner", Generation: "44444444-4444-4444-8444-444444444444"}
	bootstrap := empty.Bootstrap
	bootstrap.Consumed = true
	claim := humanDeltaValue(t, empty, 0, []humanDeltaTestChange{{Kind: "principal", Key: claimant.ID, Principal: &claimant}, {Kind: "membership", Organization: empty.Root, Key: claimant.ID, Membership: &membership}, {Kind: "bootstrap", Organization: empty.Root, Bootstrap: &bootstrap}})
	claimed, err := requireHumanDelta(t, empty).applyHumanDelta(humanDeltaEncode(t, claim), 0)
	if err != nil || !claimed.Bootstrap.Consumed || len(claimed.Memberships) != 1 {
		t.Fatal("data-only first claim lost its owner", err)
	}
	bootstrap.Consumed = false
	if _, err := requireHumanDelta(t, claimed).applyHumanDelta(humanDeltaEncode(t, humanDeltaValue(t, claimed, 1, []humanDeltaTestChange{{Kind: "bootstrap", Organization: claimed.Root, Bootstrap: &bootstrap}})), 1); err == nil {
		t.Fatal("consumed bootstrap was reset")
	}
}

func TestRecoveryHumanDeltaScopeAndBatchBoundsPreserveEditionAndNullableDates(t *testing.T) {
	graph := recoveryHumanGraphFixture(80)
	codec := requireHumanDelta(t, graph)
	changes := []humanDeltaTestChange{}
	for i := 1; i <= 64; i++ {
		p := graph.Principals[i]
		p.DisplayName = "Updated principal"
		p.PendingInvitationUntil = recoveryHumanTestInstant(int64(i%2) - 1)
		changes = append(changes, humanDeltaTestChange{Kind: "principal", Key: p.ID, Principal: &p})
	}
	wire := humanDeltaEncode(t, humanDeltaValue(t, graph, 0, changes))
	after, err := codec.applyHumanDelta(wire, 0)
	if err != nil || len(after.Principals) != 80 {
		t.Fatal("bounded 64-row data batch failed", len(wire), err)
	}
	for i := 1; i <= 64; i++ {
		if after.Principals[i].DisplayName != "Updated principal" || after.Principals[i].PendingInvitationUntil == nil || *after.Principals[i].PendingInvitationUntil != int64(i%2)-1 {
			t.Fatal("batch lost a zero or pre-epoch date", i)
		}
	}
	invalidPrincipal := graph.Principals[1]
	invalidPrincipal.PendingInvitationUntil = recoveryHumanTestInstant(math.MaxInt64)
	invalidValue := humanDeltaValue(t, graph, 0, []humanDeltaTestChange{{Kind: "principal", Key: invalidPrincipal.ID, Principal: &invalidPrincipal}})
	if _, err := codec.canonicalHumanDelta(humanDeltaEncode(t, invalidValue)); err == nil {
		t.Fatal("nonfinite application instant accepted")
	}
	child := recoveryHumanOrganization{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Parent: graph.Root, Name: "Child", RequireMFA: true}
	value := humanDeltaValue(t, graph, 0, []humanDeltaTestChange{{Kind: "organization", Organization: child.ID, Key: child.ID, OrganizationValue: &child}})
	expanded, err := codec.applyHumanDelta(humanDeltaEncode(t, value), 0)
	if Edition == "community" {
		if err == nil {
			t.Fatal("Community delta created a hierarchy")
		}
		return
	}
	if err != nil {
		t.Fatal("Enterprise hierarchy data was rejected", err)
	}
	sibling := recoveryHumanOrganization{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Parent: graph.Root, Name: "Sibling", RequireMFA: true}
	expanded.Organizations = append(expanded.Organizations, sibling)
	sibling.Name = "Changed sibling"
	value = humanDeltaValue(t, expanded, 1, []humanDeltaTestChange{{Kind: "organization", Organization: sibling.ID, Key: sibling.ID, OrganizationValue: &sibling}})
	value.Organization = child.ID
	if _, err := requireHumanDelta(t, expanded).applyHumanDelta(humanDeltaEncode(t, value), 1); err == nil {
		t.Fatal("selected child scope changed a sibling")
	}
	p := expanded.Principals[1]
	p.PendingInvitationUntil = recoveryHumanTestInstant(math.MaxInt64)
	value = humanDeltaValue(t, expanded, 1, []humanDeltaTestChange{{Kind: "principal", Key: p.ID, Principal: &p}})
	if _, err := requireHumanDelta(t, expanded).canonicalHumanDelta(humanDeltaEncode(t, value)); err == nil {
		t.Fatal("nonfinite application instant accepted")
	}
}

func TestRecoveryHumanDeltaDirectoryGraphRejectsInvalidTextWithoutSilentReplacement(t *testing.T) {
	for _, field := range []string{"name", "bind_dn", "users_dn", "custom_filter"} {
		t.Run(field, func(t *testing.T) {
			graph := recoveryHumanGraphFixture(2)
			directory := humanDeltaDirectory(graph.Root)
			invalid := string([]byte{0xff})
			switch field {
			case "name":
				directory.Configuration.Name = "Synthetic " + invalid
			case "bind_dn":
				directory.Configuration.AuthType = "simple"
				directory.Configuration.BindDN = "cn=" + invalid
			case "users_dn":
				directory.Configuration.UsersDN = "cn=" + invalid
			case "custom_filter":
				directory.Configuration.CustomFilter = "(cn=" + invalid + ")"
			}
			graph.Directories = []recoveryHumanDirectory{directory}
			if _, err := encodeRecoveryHumanGraph(graph); err == nil {
				t.Error("authority graph silently replaced invalid UTF-8 directory text", field)
			}
		})
	}
}
