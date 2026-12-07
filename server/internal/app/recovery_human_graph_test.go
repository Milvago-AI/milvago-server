package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func recoveryHumanGraphFixture(count int) recoveryHumanGraph {
	root := "11111111-1111-4111-8111-111111111111"
	graph := recoveryHumanGraph{Version: 1, Edition: Edition, Profile: "22222222-2222-4222-8222-222222222222", Root: root,
		Bootstrap:     recoveryHumanBootstrap{Email: "synthetic-owner@example.invalid", Consumed: count > 0},
		Organizations: []recoveryHumanOrganization{{ID: root, Name: "Synthetic organization", RequireMFA: true}},
		Roles: []recoveryHumanRole{{Organization: root, Name: "owner", Builtin: true, Permissions: []string{permOverviewRead, permMembersManage}},
			{Organization: root, Name: "synthetic", Permissions: []string{permOverviewRead}}}}
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("%08x-1111-4111-8111-%012x", i+1, i+1)
		generation := fmt.Sprintf("%08x-2222-4222-8222-%012x", i+1, i+1)
		graph.Principals = append(graph.Principals, recoveryHumanPrincipal{ID: id, Subject: fmt.Sprintf("synthetic-subject-%d", i), Email: fmt.Sprintf("synthetic-%d@example.invalid", i), DisplayName: "Synthetic principal", IdentityType: "local", Language: "en"})
		role := "synthetic"
		if i == 0 {
			role = "owner"
		}
		graph.Memberships = append(graph.Memberships, recoveryHumanMembership{Organization: root, Principal: id, Role: role, Generation: generation})
	}
	return graph
}

func recoveryHumanTestInstant(value int64) *int64 {
	return &value
}

func cloneRecoveryHumanGraphTest(t *testing.T, graph recoveryHumanGraph) recoveryHumanGraph {
	t.Helper()
	wire, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	var out recoveryHumanGraph
	if err := json.Unmarshal(wire, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRecoveryHumanGraphEightThousandPrincipalsChunkRoundTripPreservesAllIncarnations(t *testing.T) {
	graph := recoveryHumanGraphFixture(8000)
	graph.Principals[1].PendingInvitationUntil = recoveryHumanTestInstant(2000000000123456)
	graph.Domains = []recoveryHumanDomain{{Organization: graph.Root, Domain: "example.invalid", Challenge: strings.Repeat("a", 32), CreatedAt: 1900000000000000, VerifiedAt: recoveryHumanTestInstant(1900000000123456)}}
	graph.Directories = []recoveryHumanDirectory{{Organization: graph.Root, Component: "synthetic-component", Configuration: directoryConfig{Name: "Synthetic directory", Vendor: "ad", ConnectionURL: "ldaps://directory.example.invalid", UsersDN: "dc=example,dc=invalid",
		UsernameAttribute: "uid", RDNAttribute: "uid", UUIDAttribute: "entryUUID", UserObjectClasses: "person", SearchScope: 2, AuthType: "none", UseTruststore: "always", Pagination: true}}}
	before := cloneRecoveryHumanGraphTest(t, graph)
	chunks, err := chunkRecoveryHumanGraph(graph)
	if err != nil || len(chunks) < 2 {
		t.Fatal("fleet-sized authority graph did not span bounded chunks", len(chunks), err)
	}
	for _, chunk := range chunks {
		wire, err := json.Marshal(chunk)
		if err != nil || len(wire) > recoveryJournalPayloadLimit {
			t.Fatal("graph chunk cannot fit an encrypted journal payload", len(wire), err)
		}
	}
	recovered, err := joinRecoveryHumanGraph(chunks)
	if err != nil || len(recovered.Principals) != 8000 || len(recovered.Memberships) != 8000 || recovered.Principals[1].PendingInvitationUntil == nil || *recovered.Principals[1].PendingInvitationUntil != *graph.Principals[1].PendingInvitationUntil || len(recovered.Directories) != 1 || len(recovered.Domains) != 1 {
		t.Fatal("authority graph lost data during chunk reconstruction", err)
	}
	for i, membership := range recovered.Memberships {
		if membership.Generation != graph.Memberships[i].Generation {
			t.Fatal("a membership incarnation changed", i)
		}
	}
	if !reflect.DeepEqual(graph, before) {
		t.Fatal("canonicalization mutated the caller's authority graph")
	}
}

func TestRecoveryHumanGraphCanonicalOrderAndPermissionSetsDoNotRewritePrincipalOrBootstrapIdentity(t *testing.T) {
	graph := recoveryHumanGraphFixture(3)
	graph.Bootstrap.Email = "Synthetic-Owner@Example.Invalid"
	graph.Principals[0].Email = "Synthetic-Principal@Example.Invalid"
	graph.Roles[0].Permissions = []string{permMembersManage, permOverviewRead, permOverviewRead}
	wire, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	shuffled := cloneRecoveryHumanGraphTest(t, graph)
	slices.Reverse(shuffled.Principals)
	slices.Reverse(shuffled.Memberships)
	slices.Reverse(shuffled.Roles)
	shuffled.Roles[1].Permissions = []string{permOverviewRead, permMembersManage}
	second, err := encodeRecoveryHumanGraph(shuffled)
	if err != nil || !bytes.Equal(wire, second) {
		t.Fatal("equivalent authority order produced a different canonical graph", err)
	}
	parsed, err := decodeRecoveryHumanGraph(wire)
	if err != nil || parsed.Bootstrap.Email != graph.Bootstrap.Email || parsed.Principals[0].Email != graph.Principals[0].Email {
		t.Fatal("codec silently rewrote a login or bootstrap selector", err)
	}
}

func TestRecoveryHumanGraphRejectsBrokenReferencesDuplicateBindingsAndUnknownPermissions(t *testing.T) {
	for _, damage := range []string{"profile", "root", "principal_id", "identity_binding", "membership", "generation", "unknown_role", "foreign_org", "permission", "builtin_flag", "consumed_without_owner", "directory_component", "proven_domain"} {
		t.Run(damage, func(t *testing.T) {
			graph := recoveryHumanGraphFixture(2)
			switch damage {
			case "profile":
				graph.Profile = "00000000-0000-0000-0000-000000000000"
			case "root":
				graph.Root = "99999999-9999-4999-8999-999999999999"
			case "principal_id":
				graph.Principals[1].ID = graph.Principals[0].ID
			case "identity_binding":
				graph.Principals[1].Subject = graph.Principals[0].Subject
			case "membership":
				graph.Memberships = append(graph.Memberships, graph.Memberships[0])
			case "generation":
				graph.Memberships[0].Generation = "image/png"
			case "unknown_role":
				graph.Memberships[1].Role = "absent"
			case "foreign_org":
				graph.Memberships[1].Organization = "99999999-9999-4999-8999-999999999999"
			case "permission":
				graph.Roles[0].Permissions = []string{"synthetic.unknown"}
			case "builtin_flag":
				graph.Roles[0].Builtin = false
			case "consumed_without_owner":
				graph.Memberships = graph.Memberships[1:]
			case "directory_component":
				graph.Directories = []recoveryHumanDirectory{{Organization: graph.Root, Component: "image/png"}}
			case "proven_domain":
				graph.Domains = []recoveryHumanDomain{{Organization: graph.Root, Domain: "EXAMPLE.INVALID", Challenge: strings.Repeat("a", 32), CreatedAt: 1, VerifiedAt: recoveryHumanTestInstant(2)}}
			}
			if _, err := encodeRecoveryHumanGraph(graph); err == nil {
				t.Fatal("malformed authority graph was accepted")
			}
		})
	}
}

func TestRecoveryHumanGraphOrganizationTraversalHandlesDeepTreesAndRejectsCycles(t *testing.T) {
	orgs := []recoveryHumanOrganization{{ID: "11111111-1111-4111-8111-111111111111", Name: "Synthetic root"}}
	for i := 0; i < 8000; i++ {
		orgs = append(orgs, recoveryHumanOrganization{ID: fmt.Sprintf("%08x-3333-4333-8333-%012x", i+1, i+1), Parent: orgs[len(orgs)-1].ID, Name: "Synthetic child"})
	}
	if !validRecoveryHumanOrganizations(orgs, orgs[0].ID) {
		t.Fatal("deep organization hierarchy was not validated iteratively")
	}
	for _, damage := range []string{"cycle", "missing_parent", "duplicate", "root_parent"} {
		t.Run(damage, func(t *testing.T) {
			changed := slices.Clone(orgs)
			switch damage {
			case "cycle":
				changed[1].Parent = changed[len(changed)-1].ID
			case "missing_parent":
				changed[len(changed)-1].Parent = "99999999-9999-4999-8999-999999999999"
			case "duplicate":
				changed = append(changed, changed[1])
			case "root_parent":
				changed[0].Parent = changed[1].ID
			}
			if validRecoveryHumanOrganizations(changed, orgs[0].ID) {
				t.Fatal("invalid organization graph was accepted")
			}
		})
	}
}

func TestRecoveryHumanGraphChunksRejectReorderingTruncationAlterationAndProfileSubstitution(t *testing.T) {
	chunks, err := chunkRecoveryHumanGraph(recoveryHumanGraphFixture(100))
	if err != nil || len(chunks) < 2 {
		t.Fatal(err)
	}
	for _, damage := range []string{"reorder", "missing", "data", "profile", "total", "index", "short_nonfinal", "digest"} {
		t.Run(damage, func(t *testing.T) {
			altered := slices.Clone(chunks)
			switch damage {
			case "reorder":
				altered[0], altered[1] = altered[1], altered[0]
			case "missing":
				altered = altered[:len(altered)-1]
			case "data":
				altered[0].Data = bytes.Clone(altered[0].Data)
				altered[0].Data[0] ^= 1
			case "profile":
				altered[0].Profile = "99999999-9999-4999-8999-999999999999"
			case "total":
				altered[0].Total++
			case "index":
				altered[0].Index = 1
			case "short_nonfinal":
				altered[0].Data = altered[0].Data[:1]
			case "digest":
				altered[0].Hash = strings.Repeat("f", 64)
			}
			if _, err := joinRecoveryHumanGraph(altered); err == nil {
				t.Fatal("invalid graph chunks produced an authority graph")
			}
		})
	}
}

func TestRecoveryHumanGraphDecoderRefusesAmbiguousTypesNoncanonicalJSONAndDenseCollections(t *testing.T) {
	graph := recoveryHumanGraphFixture(1)
	wire, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string][]byte{
		"image":        []byte("\x89PNG\r\n\x1a\n"),
		"wrong_type":   bytes.Replace(wire, []byte(`"name":"Synthetic organization"`), []byte(`"name":["image/png"]`), 1),
		"unknown":      append([]byte(`{"unknown":true,`), wire[1:]...),
		"duplicate":    append([]byte(`{"v":1,`), wire[1:]...),
		"whitespace":   append([]byte(" "), wire...),
		"trailing":     append(bytes.Clone(wire), []byte(`{}`)...),
		"invalid_utf8": append(bytes.Clone(wire), 0xff),
		"deep":         []byte(`{"organizations":[[[[[[[[[[0]]]]]]]]]]}`),
		"dense_nulls":  append(append([]byte(`{"principals":[`), bytes.Repeat([]byte(`null,`), recoveryHumanGraphRows)...), []byte(`null]}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRecoveryHumanGraph(invalid); err == nil {
				t.Fatal("malformed graph decoded successfully")
			}
		})
	}
}

func TestRecoveryHumanGraphPreservesExpiredInvitationDeadlineAndRefusesNonfiniteTimes(t *testing.T) {
	graph := recoveryHumanGraphFixture(2)
	graph.Principals[1].PendingInvitationUntil = recoveryHumanTestInstant(1234567890123456)
	wire, err := encodeRecoveryHumanGraph(graph)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeRecoveryHumanGraph(wire)
	if err != nil || decoded.Principals[1].PendingInvitationUntil == nil || *decoded.Principals[1].PendingInvitationUntil != 1234567890123456 {
		t.Fatal("an expired invitation lease was renewed or erased", err)
	}
	for _, invalid := range []int64{-62135596800000001, 253402300800000000} {
		graph.Principals[1].PendingInvitationUntil = recoveryHumanTestInstant(invalid)
		if _, err := encodeRecoveryHumanGraph(graph); err == nil {
			t.Fatal("nonfinite invitation lifetime was accepted")
		}
	}
}

func TestRecoveryHumanGraphBoundsResourcesAndKeepsAnUnclaimedFoundationWithoutMembers(t *testing.T) {
	graph := recoveryHumanGraphFixture(0)
	if _, err := encodeRecoveryHumanGraph(graph); err != nil {
		t.Fatal("foundation without a granted member cannot be represented", err)
	}
	graph.Principals = make([]recoveryHumanPrincipal, recoveryHumanGraphRows+1)
	if _, err := encodeRecoveryHumanGraph(graph); err == nil {
		t.Fatal("unbounded human graph reached serialization")
	}
	graph = recoveryHumanGraphFixture(1)
	graph.Principals[0].DisplayName = strings.Repeat("x", 2*recoveryHumanGraphWireLimit)
	if _, err := encodeRecoveryHumanGraph(graph); err == nil {
		t.Fatal("unbounded string reached serialization")
	}
	if _, err := joinRecoveryHumanGraph(make([]recoveryHumanGraphChunk, recoveryHumanGraphWireLimit/recoveryHumanGraphChunkBytes+1)); err == nil {
		t.Fatal("unbounded chunk manifest reached allocation")
	}
}

func TestRecoveryHumanGraphNullableDatesPreserveEpochAndPreEpochValues(t *testing.T) {
	for _, value := range []string{"0", "-1"} {
		t.Run("invitation_"+value, func(t *testing.T) {
			wire, err := encodeRecoveryHumanGraph(recoveryHumanGraphFixture(1))
			if err != nil {
				t.Fatal(err)
			}
			wire = bytes.Replace(wire, []byte(`"username":""`), []byte(`"username":"","pending_invitation_until_us":`+value), 1)
			graph, err := decodeRecoveryHumanGraph(wire)
			if err != nil {
				t.Fatal("a finite SQL invitation timestamp was conflated with absence or rejected", value, err)
			}
			roundtrip, err := encodeRecoveryHumanGraph(graph)
			if err != nil || !bytes.Equal(wire, roundtrip) {
				t.Fatal("nullable invitation timestamp was changed", err)
			}
		})
	}
	t.Run("verified_domain_epoch", func(t *testing.T) {
		graph := recoveryHumanGraphFixture(1)
		graph.Domains = []recoveryHumanDomain{{Organization: graph.Root, Domain: "example.invalid", Challenge: strings.Repeat("a", 32), CreatedAt: 1}}
		wire, err := encodeRecoveryHumanGraph(graph)
		if err != nil {
			t.Fatal(err)
		}
		wire = bytes.Replace(wire, []byte(`"created_at_us":1`), []byte(`"verified_at_us":0,"created_at_us":1`), 1)
		decoded, err := decodeRecoveryHumanGraph(wire)
		if err != nil {
			t.Fatal("a proven SSO domain at the epoch became unproven", err)
		}
		roundtrip, err := encodeRecoveryHumanGraph(decoded)
		if err != nil || !bytes.Equal(wire, roundtrip) {
			t.Fatal("nullable SSO verification was changed", err)
		}
	})
}

func TestRecoveryHumanGraphPreservesSQLTextAndEnforcesChallengeCharacterCount(t *testing.T) {
	t.Run("display_and_role", func(t *testing.T) {
		graph := recoveryHumanGraphFixture(2)
		graph.Organizations[0].Name = "Synthetic\norganization"
		graph.Principals[1].DisplayName = "Synthetic\n\tprincipal"
		graph.Roles[1].Name = "synthetic\trole"
		graph.Memberships[1].Role = graph.Roles[1].Name
		wire, err := encodeRecoveryHumanGraph(graph)
		if err != nil {
			t.Fatal("SQL-storable display text made the authority graph unexportable", err)
		}
		decoded, err := decodeRecoveryHumanGraph(wire)
		if err != nil || decoded.Organizations[0].Name != graph.Organizations[0].Name || decoded.Principals[1].DisplayName != graph.Principals[1].DisplayName || decoded.Memberships[1].Role != graph.Memberships[1].Role {
			t.Fatal("the codec sanitized stored text or changed a role binding", err)
		}
		graph.Principals[1].DisplayName = "synthetic\x00principal"
		if _, err := encodeRecoveryHumanGraph(graph); err == nil {
			t.Fatal("a PostgreSQL-incompatible NUL was accepted")
		}
	})
	t.Run("challenge_characters", func(t *testing.T) {
		graph := recoveryHumanGraphFixture(1)
		graph.Domains = []recoveryHumanDomain{{Organization: graph.Root, Domain: "example.invalid", Challenge: strings.Repeat("😀", 8), CreatedAt: 1}}
		if _, err := encodeRecoveryHumanGraph(graph); err == nil {
			t.Fatal("a 32-byte but eight-character challenge bypassed the SQL minimum")
		}
	})
}
