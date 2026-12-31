package app

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/hkdf"
)

// Sealed content carries the version of the root it was sealed with, and it
// carries it in the envelope rather than in a column. Every reversible ciphertext
// in the product already round-trips through sealShadow/openShadow, so versioning
// the envelope reaches prompt content, deployment keys, installation credentials
// and observability authorization at once, with no migration on any of those
// tables.
const contentEnvelope = "v"

// contentAAD binds the version into the additional data. The version travels
// outside the ciphertext, so without this a relabelled envelope would be a
// well-formed request to open the same bytes under a different key; and a value
// sealed for one version could be replayed as another.
func contentAAD(org, purpose string, version int) []byte {
	return []byte(org + "/" + purpose + "/v" + strconv.Itoa(version))
}

// shadowCipherKey is what the derivation below actually consumes. Nothing else
// varies, so it is the whole cache key.
type shadowCipherKey struct {
	org     string
	version int
}

func (a *App) shadowCipher(org string, version int) (cipher.AEAD, error) {
	id := shadowCipherKey{org, version}
	a.shadowCipherMu.Lock()
	defer a.shadowCipherMu.Unlock()
	if c, ok := a.shadowCiphers[id]; ok {
		return c, nil
	}
	// The version check stays ahead of the insert: an envelope naming an
	// unconfigured version is the one caller-influenced input on this path, and it
	// must never be able to add an entry.
	root, ok := a.config.ContentKeys[version]
	if !ok {
		// No fallback. This used to fall back to the policy signing key seed, which
		// silently conflated two roots with different lifetimes: a missing content
		// key must be a startup or configuration error, not a quiet substitution.
		return nil, fmt.Errorf("content key version %d is not configured", version)
	}
	key := make([]byte, 32)
	if _, e := io.ReadFull(hkdf.New(sha256.New, root, []byte(org), []byte("milvago/shadow-content/v2")), key); e != nil {
		return nil, e
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	c, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	if a.shadowCiphers == nil {
		a.shadowCiphers = map[shadowCipherKey]cipher.AEAD{}
	}
	a.shadowCiphers[id] = c
	return c, nil
}
func (a *App) sealShadow(org, purpose string, plain []byte) (string, error) {
	if a.config.vault != nil {
		return a.config.vault.seal(org, purpose, plain)
	}
	if len(a.config.vaultRoot) != 0 {
		return "", errContentVault
	}
	version := a.config.ContentVersion
	c, e := a.shadowCipher(org, version)
	if e != nil {
		return "", e
	}
	n := make([]byte, c.NonceSize())
	if _, e = rand.Read(n); e != nil {
		return "", e
	}
	// Always the active version: a write is the moment a value moves onto the
	// current key, which is what makes rotation finish by itself for anything the
	// product rewrites (a rotated deployment key, a re-entered export credential).
	return contentEnvelope + strconv.Itoa(version) + "." + base64.StdEncoding.EncodeToString(c.Seal(n, n, plain, contentAAD(org, purpose, version))), nil
}
func (a *App) openShadow(org, purpose, encoded string) ([]byte, error) {
	if strings.HasPrefix(encoded, vaultPrefix) {
		v, err := a.readVault(org, encoded)
		if err != nil {
			return nil, err
		}
		return v.open(org, purpose, encoded)
	}
	// The separator decides, not the first byte. Base64 never contains '.', so its
	// absence means the value predates versioning -- whereas testing for a leading
	// "v" first misreads one legacy ciphertext in sixty-four, the ones whose base64
	// happens to start with that letter. Found by the format's own test.
	label, payload, versioned := strings.Cut(encoded, ".")
	if !versioned {
		return nil, errors.New("unversioned encrypted content: sealed before content keys carried a version, and no longer readable")
	}
	digits, ok := strings.CutPrefix(label, contentEnvelope)
	if !ok {
		return nil, errors.New("invalid encrypted content")
	}
	version, e := strconv.Atoi(digits)
	if e != nil || version < 1 {
		return nil, errors.New("invalid encrypted content")
	}
	c, e := a.shadowCipher(org, version)
	if e != nil {
		return nil, e
	}
	raw, e := base64.StdEncoding.DecodeString(payload)
	if e != nil || len(raw) < c.NonceSize() {
		return nil, errors.New("invalid encrypted content")
	}
	return c.Open(nil, raw[:c.NonceSize()], raw[c.NonceSize():], contentAAD(org, purpose, version))
}

type V2Event struct {
	DeliveryIntent string    `json:"delivery_intent,omitempty"`
	DeliveryFormat int       `json:"delivery_format,omitempty"`
	DLP            *DLPTrace `json:"dlp,omitempty"`
	PlatformID     string    `json:"platform_id,omitempty"`
	DecisionReason string    `json:"decision_reason,omitempty"`
	ID             string    `json:"id"`
	Kind           string    `json:"kind"`
	OccurredAt     time.Time `json:"occurred_at"`
	Provider       string    `json:"provider"`
	Source         string    `json:"source"`
	Tool           string    `json:"tool"`
	Model          string    `json:"model,omitempty"`
	Effort         string    `json:"effort,omitempty"`
	// "signed_in" or "signed_out", as the signed catalogue states for the send route the
	// browser observed. Signed-out ChatGPT names no model, so this is what the console
	// shows instead of an empty model.
	Session        string   `json:"session,omitempty"`
	ConversationID string   `json:"conversation_id,omitempty"`
	CorrelationID  string   `json:"correlation_id,omitempty"`
	URL            string   `json:"url,omitempty"`
	Action         string   `json:"action"`
	Characters     int      `json:"characters"`
	Labels         []string `json:"labels"`
	Prompt         *string  `json:"prompt,omitempty"`
	Response       *string  `json:"response,omitempty"`
	// Names of the files attached to a request. Names only, never contents; the
	// signed policy is what turns them on, so a device cannot start sending them.
	Files []string `json:"files,omitempty"`
	// OS account the record belongs to, on a machine where several people sign in:
	// the profile a native record was collected from, or the account behind the
	// browser connection for a browser record (stamped by the agent, never by the
	// extension). Informational, like the device's OS user: it never grants
	// authority and never replaces the verified association.
	User            string `json:"user,omitempty"`
	PolicyRevision  int64  `json:"policy_revision"`
	Detector        string `json:"detector,omitempty"`
	CatalogRevision *int64 `json:"catalog_revision,omitempty"`
	InputTokens     *int64 `json:"input_tokens,omitempty"`
	OutputTokens    *int64 `json:"output_tokens,omitempty"`
	BodyBytes       *int64 `json:"body_bytes,omitempty"`
	CharactersKnown *bool  `json:"characters_known,omitempty"`
}

func normalizeEventURL(raw, provider string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 2048 {
		return "", bad("URL is too long.")
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Hostname(), provider) || u.Port() != "" {
		return "", bad("Browser URL must use the provider HTTPS origin.")
	}
	path := "/"
	for _, prefix := range []string{"/c/", "/uc/", "/chat/", "/chats/", "/a/chat/s/", "/app/", "/notebook/", "/search/"} {
		if strings.HasPrefix(u.Path, prefix) {
			path = prefix + ":conversation"
			break
		}
	}
	return "https://" + strings.ToLower(u.Hostname()) + path, nil
}

// Vocabularies checked once per event by validateV2, hoisted so a 100-event batch
// does not rebuild the same slice literals on every call.
var eventDetectors = []string{"dom", "network", "both", "otlp", "native_cache", "presence"}
var eventDecisionReasons = []string{"model_denied", "model_unknown", "control_unavailable"}

// Reasons that are not a model decision, each on the one event it explains (2026-10-16):
// a blocked or redirected service visit, a refused file, a protected word.
var eventPolicyReasons = map[string][2]string{
	"service_blocked":    {"navigation", "blocked"},
	"service_redirected": {"navigation", "redirected"},
	"upload_blocked":     {"prompt", "blocked"},
	"keyword":            {"prompt", "blocked"},
}
var eventKinds = []string{"navigation", "prompt", "response"}
var eventActions = []string{"observed", "blocked", "redirected"}
var eventSources = []string{"browser", "native"}
var nativeEventTools = []string{"claude-code", "codex", "claude-desktop", "claude-desktop-agent"}

// A page refusal records one local inspection. It carries no draft, request
// metadata or claim of network coverage. The delivered policy and each rule
// revision are independently checked by validateDLPEvent before persistence.
func safariPageRefusal(v *V2Event) bool {
	if v.Source != "browser" || v.Tool != "safari" || v.Detector != "dom" ||
		v.Kind != "prompt" || v.Action != "blocked" || v.DecisionReason != "" ||
		v.DLP == nil || v.DLP.Action != "block" || v.DLP.Delivery != "not_sent" ||
		v.Prompt != nil || v.Response != nil || len(v.Files) != 0 || v.URL != "" ||
		v.Model != "" || v.PlatformID != "" || v.Session != "" || v.Effort != "" ||
		v.ConversationID != "" || v.CorrelationID != "" || v.BodyBytes != nil ||
		v.InputTokens != nil || v.OutputTokens != nil || v.CatalogRevision != nil {
		return false
	}
	refused := false
	for _, d := range v.DLP.Decisions {
		switch d.Outcome {
		case "blocked":
			if d.Mode != "active" || d.Consequence != "block" || d.Condition != "true" || d.Scope != "true" {
				return false
			}
			refused = true
		case "final_blocked":
			if d.Mode != "active" || (d.Consequence != "block" && d.Consequence != "mask" && d.Consequence != "replace") {
				return false
			}
			refused = true
		case "unavailable":
			if d.Mode == "active" && d.Consequence != "observe" && (d.Condition == "unknown" || d.Scope == "unknown" || d.Consequence == "warn") {
				refused = true
			}
		case "simulated", "matched", "overridden", "prepared":
			// A co-matching rule alone does not establish a refusal.
		default:
			return false
		}
	}
	return refused
}

// A simulation can prepare the original text without a review. It is
// still a page decision and carries no evidence of network delivery.
func safariSimulationOnly(decisions []DLPDecision) bool {
	for _, d := range decisions {
		if d.Mode != "simulation" || d.Outcome != "simulated" || d.Scope != "true" || d.Condition != "true" {
			return false
		}
	}
	return len(decisions) != 0
}

// Safari submits a prepared decision or a cancellation through the page bridge.
// prepareSubmit tags the DOM event with its catalog revision (zero for the
// built-in catalog). A cancellation comes from the broker without a catalog.
// Neither reports a network delivery.
// validateDLPEvent still requires each attributed rule in the delivered policy.
func safariPageReview(v *V2Event) bool {
	if v.Source != "browser" || v.Tool != "safari" || (v.Detector != "" && v.Detector != "dom") ||
		v.Kind != "prompt" || v.Action != "observed" || v.DecisionReason != "" || v.DLP == nil ||
		v.Response != nil || v.Model != "" || v.PlatformID != "" || v.Session != "" || v.Effort != "" ||
		v.BodyBytes != nil || v.InputTokens != nil || v.OutputTokens != nil {
		return false
	}
	switch v.DLP.Delivery {
	case "cancelled":
		if v.CatalogRevision != nil || v.DLP.Action != "review" || v.Characters != 0 || v.CharactersKnown == nil || *v.CharactersKnown ||
			v.Prompt != nil || len(v.Files) != 0 || v.URL != "" || v.ConversationID != "" || v.CorrelationID != "" {
			return false
		}
	case "prepared":
		if v.Detector != "dom" || v.CatalogRevision == nil || (v.DLP.Action != "observe" && v.DLP.Action != "transform") {
			return false
		}
		if v.DLP.Action == "observe" && safariSimulationOnly(v.DLP.Decisions) {
			return true
		}
	default:
		return false
	}
	warning, transformation := false, false
	for _, d := range v.DLP.Decisions {
		switch d.Outcome {
		case "prepared", "cancelled":
			if d.Outcome != v.DLP.Delivery || d.Mode != "active" || d.Scope != "true" || d.Condition != "true" {
				return false
			}
			switch d.Consequence {
			case "warn":
				warning = true
			case "mask", "replace":
				transformation = true
			default:
				return false
			}
		case "simulated":
			if d.Mode != "simulation" {
				return false
			}
		case "matched", "overridden", "unavailable":
			if d.Mode == "active" && (d.Consequence == "block" || d.Consequence == "warn" ||
				(d.Outcome == "unavailable" && d.Consequence != "observe")) {
				return false
			}
		default:
			return false
		}
	}
	// A preview of rewritten text need not include a warning. A transformation
	// alone cannot account for an unmodified submission, or for delivery.
	if v.DLP.Delivery == "cancelled" {
		return warning || transformation
	}
	if v.DLP.Action == "transform" {
		return transformation
	}
	return warning && !transformation
}

func validateV2(v *V2Event, now time.Time) error {
	pageReview := safariPageReview(v)
	if pageReview {
		v.Detector = "dom"
	}
	// Reporting a browser does not attest a request enforcement transport.
	if v.Source == "browser" && !slices.Contains(browserRequestTools, v.Tool) && !safariPageRefusal(v) && !pageReview &&
		(v.DLP != nil || (v.Kind != "navigation" && v.Action != "observed") ||
			(v.DecisionReason != "" && v.DecisionReason != "service_blocked" && v.DecisionReason != "service_redirected")) {
		return bad("Browser request prevention is unavailable.")
	}
	if !validDLPTrace(v.DLP) {
		return bad("Invalid DLP metadata.")
	}
	if e := validateEventDetector(v); e != nil {
		return e
	}
	if e := validateEventIdentity(v, now); e != nil {
		return e
	}
	if e := validateEventContent(v); e != nil {
		return e
	}
	var e error
	v.URL, e = normalizeEventURL(v.URL, v.Provider)
	if e != nil {
		return e
	}
	if v.Source == "native" && v.URL != "" {
		return bad("Native records must not contain browser URLs.")
	}
	return nil
}
func validateEventDetector(v *V2Event) error {
	// "presence" is the browser service worker reporting that a known platform was
	// reached, with nothing read from the page. Accepting it here is server-only and
	// backwards compatible; what a record of that kind may carry is decided in
	// detectionEventBatch.authorize, which reduces it whatever the endpoint sent.
	if v.Detector != "" && !slices.Contains(eventDetectors, v.Detector) {
		return bad("Invalid detector.")
	}
	if (v.Detector == "otlp" || v.Detector == "native_cache") && v.Source != "native" {
		return bad("Invalid detector channel.")
	}
	if v.Detector == "presence" && v.Source != "browser" {
		return bad("Invalid detector channel.")
	}
	for _, n := range []*int64{v.CatalogRevision, v.InputTokens, v.OutputTokens, v.BodyBytes} {
		if !validEventMeasurement(n) {
			return bad("Invalid measurement.")
		}
	}
	if v.PlatformID != "" && !modelPlatformShape(v.PlatformID, v.Source) {
		return bad("Invalid platform for this channel.")
	}
	if !validEventDecision(v) {
		return bad("Invalid model decision metadata.")
	}
	return nil
}

func validEventMeasurement(n *int64) bool {
	return n == nil || (*n >= 0 && *n <= 1000000000000)
}

func validEventDecision(v *V2Event) bool {
	if shape, ok := eventPolicyReasons[v.DecisionReason]; ok {
		return v.Kind == shape[0] && v.Action == shape[1]
	}
	return v.DecisionReason == "" || (slices.Contains(eventDecisionReasons, v.DecisionReason) && v.PlatformID != "" && v.Action == "blocked" && v.Kind == "prompt")
}

func validateEventIdentity(v *V2Event, now time.Time) error {
	if !validEventIdentityTime(v.ID, v.OccurredAt, now) || !validEventDeliveryIntent(*v, now) || v.PolicyRevision < 1 {
		return bad("Invalid event identity, time or policy revision.")
	}
	if !slices.Contains(eventKinds, v.Kind) || !slices.Contains(eventActions, v.Action) || !slices.Contains(eventSources, v.Source) || !categoryPattern.MatchString(v.Tool) || !domainPattern.MatchString(v.Provider) || len(v.Provider) > 100 || v.Characters < 0 || v.Characters > 10000000 || v.Labels == nil || len(v.Labels) > 16 {
		return bad("Invalid event metadata.")
	}
	if Edition == "community" && v.Source != "browser" {
		return forbidden()
	}
	if v.Source == "browser" && !slices.Contains(browserTools, v.Tool) {
		return bad("Browser records require a supported browser identifier.")
	}
	if v.Source == "native" && !slices.Contains(nativeEventTools, v.Tool) {
		return bad("Native conversation collector is not supported.")
	}
	return nil
}

var eventSessions = []string{"", "signed_in", "signed_out"}

func validateEventContent(v *V2Event) error {
	for _, s := range []string{v.Model, v.Effort, v.ConversationID, v.CorrelationID} {
		if s != "" && !validMetadata(s, 200) {
			return bad("Invalid optional metadata.")
		}
	}
	if !slices.Contains(eventSessions, v.Session) {
		return bad("Invalid session state.")
	}
	for _, s := range v.Labels {
		if !categoryPattern.MatchString(s) {
			return bad("Invalid category.")
		}
	}
	if !validEventBodyKind(v) {
		return bad("Content does not match the event kind or exceeds 32 KiB.")
	}
	if e := validateEventFiles(v); e != nil {
		return e
	}
	if v.User != "" && !validOSUser(v.User) {
		return bad("Invalid collected profile.")
	}
	return nil
}

func validateEventFiles(v *V2Event) error {
	if len(v.Files) > 20 || (len(v.Files) > 0 && v.Kind != "prompt") {
		return bad("File names are limited to 20 entries on a request.")
	}
	for _, name := range v.Files {
		if !validEventFileName(name) {
			return bad("Invalid file name.")
		}
	}
	return nil
}

func validEventBodyKind(v *V2Event) bool {
	return (v.Prompt == nil || (v.Kind == "prompt" && len(*v.Prompt) <= 32768)) &&
		(v.Response == nil || (v.Kind == "response" && len(*v.Response) <= 32768))
}

func validEventFileName(name string) bool {
	// Bidi overrides can make one file extension display as another.
	return name != "" && len(name) <= 200 && utf8.ValidString(name) && !strings.ContainsFunc(name, func(c rune) bool {
		return unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c) || c == '\u2028' || c == '\u2029'
	})
}

func (a *App) v2Policy(w http.ResponseWriter, r *http.Request) {
	if e := a.v2PolicyRequest(w, r); e != nil {
		a.fail(w, e)
	}
}
func (a *App) v3Policy(w http.ResponseWriter, r *http.Request) {
	if e := a.versionedPolicyRequest(w, r, 3); e != nil {
		a.fail(w, e)
	}
}
func (a *App) v2PolicyRequest(w http.ResponseWriter, r *http.Request) error {
	return a.versionedPolicyRequest(w, r, 2)
}
func (a *App) versionedPolicyRequest(w http.ResponseWriter, r *http.Request, version int) error {
	return a.servePolicy(w, r, version, nil)
}
func (a *App) servePolicy(w http.ResponseWriter, r *http.Request, version int, ready *preparedPublication) error {
	// Policy delivery reads configuration and catalogue metadata, without a
	// temporal fact lookup. Reuse its plans while retaining live credential,
	// policy and receipt-hook checks in the request's own transaction.
	r = r.WithContext(context.WithValue(r.Context(), partitionFreeDeviceSetupKey{}, true))
	tx, org, id, e := a.deviceTx(r)
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	settings, e := a.effectiveShadow(r.Context(), tx, org, id)
	if e != nil {
		return e
	}
	var (
		caps          []string
		engineVersion string
		platform      string
	)
	if e = tx.QueryRow(r.Context(), `SELECT capabilities,version,platform FROM devices WHERE id=$1`, id).Scan(&caps, &engineVersion, &platform); e != nil {
		return e
	}
	if version < 3 {
		settings.Config = legacyModelConfig(settings.Config)
	}
	rawConfig, _ := json.Marshal(settings.Config)
	var config map[string]json.RawMessage
	_ = json.Unmarshal(rawConfig, &config)
	delete(config, "operations")
	delete(config, "enrollment")
	deliveryReady, e := eventDeliveryIntentReady(r.Context(), tx)
	if e != nil {
		return e
	}
	if deliveryReady {
		config["ingestion"] = json.RawMessage(`{"delivery_intent":1,"fact_identity":2}`)
	}
	if !detectionEngineCapable(engineVersion) {
		delete(config, "discovery")
	}
	// Community has no per-model control: the signed policy never carries a rule,
	// so neither the agent nor the extension can be driven into enforcing one.
	if version < 3 || Edition != "commercial" {
		delete(config, "model_access")
	}
	// Blocking a known platform is Enterprise: a Community device is never handed a list.
	if Edition != "commercial" {
		delete(config, "blocked_platforms")
	}
	if version < 4 {
		base := settings.Revision
		settings.Revision, e = a.projectLegacyDLP(r, tx, org, id, config, settings, version)
		if e == nil && settings.Revision == base {
			settings.Revision, e = plainPolicyRevision(r.Context(), tx, id, base)
		}
		if e != nil {
			return e
		}
	}
	if version >= 4 {
		dlp, err := a.readDLP(r.Context(), tx, org, "endpoint", "device", id, 0)
		if err != nil {
			return err
		}
		settings.Revision, e = a.enrichDLPPolicy(r, tx, org, id, config, caps, settings.Revision, dlp, version)
		if e != nil {
			return e
		}
	}
	fields := map[string]any{"version": version, "revision": settings.Revision, "config": config, "capabilities": caps}
	now := time.Now().UTC()
	if version == 4 && platform == "macos" {
		now, e = installerDocumentTime(r.Context(), tx, org, id, "policy_v4", fields, now)
		if e != nil {
			return e
		}
	}
	var response any
	if version == 5 {
		if ready == nil {
			return a.publishPolicy(w, r, tx, org, id, settings.Revision, fields)
		}
		response, e = ready.deliver(r, tx, org, id, settings.Revision, fields)
		if e != nil {
			return e
		}
	} else {
		fields["issued_at"], fields["expires_at"] = now, now.Add(15*time.Minute)
		raw, e := json.Marshal(fields)
		if e != nil {
			return e
		}
		signature := ed25519.Sign(a.policyKey(org), raw)
		response = map[string]string{"payload": base64.StdEncoding.EncodeToString(raw), "signature": base64.StdEncoding.EncodeToString(signature)}
	}
	if e = a.touchDevicePresence(r.Context(), tx, org, id); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	if publication, ok := response.(policyReply); ok {
		if len(publication.Document) == 0 {
			a.crypto.proofOnly.Add(1)
		} else {
			a.crypto.configSent.Add(1)
		}
	}
	reply(w, 200, response)
	return nil
}
func (a *App) v2Ingest(w http.ResponseWriter, r *http.Request) {
	if e := a.v2IngestRequest(w, r); e != nil {
		a.fail(w, e)
	}
}

// V2Completion names what an outgoing request said about an exchange that was already
// recorded. A prompt is made durable BEFORE it is sent, so that nothing leaves without
// a trace; the conversation identifier, the model and the effort only exist once the
// request itself is on the wire. They arrive here afterwards, against the event the
// agent already stored.
type V2Completion struct {
	ID             string `json:"id"`
	DeliveryIntent string `json:"delivery_intent,omitempty"`
	DeliveryFormat int    `json:"delivery_format,omitempty"`
	Model          string `json:"model,omitempty"`
	Effort         string `json:"effort,omitempty"`
	ConversationID string `json:"conversation_id,omitempty"`
	BodyBytes      *int64 `json:"body_bytes,omitempty"`
	Session        string `json:"session,omitempty"`
}

func (a *App) v2Complete(w http.ResponseWriter, r *http.Request) {
	if e := a.v2CompleteRequest(w, r); e != nil {
		a.fail(w, e)
	}
}

// v2CompleteRequest fills in what was unknown when the event was written, and only
// that. It is the first production path that touches an existing shadow_events row, so
// it is bounded on every side: a column already carrying a value is never overwritten,
// only the authenticated device's own events are reachable, content and counters are
// out of reach entirely, and a replay changes nothing. The "fill only when empty"
// shape follows the one already in service for invitations (invitations.go).
func validateCompletion(c V2Completion) error {
	if c.DeliveryFormat != 0 && c.DeliveryFormat != 2 {
		return bad("Invalid completion capture format.")
	}
	if c.DeliveryFormat == 0 && c.DeliveryIntent != "" {
		return bad("Invalid completion capture binding.")
	}
	if c.DeliveryFormat == 2 {
		_, valid := eventIdentityCreatedAt(c.DeliveryIntent)
		if !valid || !uuidPattern.MatchString(c.ID) || c.ID[14] != '8' || !strings.ContainsRune("89abAB", rune(c.ID[19])) || !strings.EqualFold(c.ID[:13], c.DeliveryIntent[:13]) {
			return bad("Invalid completion capture binding.")
		}
	}
	for _, s := range []string{c.Model, c.Effort, c.ConversationID} {
		if s != "" && !validMetadata(s, 200) {
			return bad("Invalid optional metadata.")
		}
	}
	if c.BodyBytes != nil && (*c.BodyBytes < 0 || *c.BodyBytes > 1e12) {
		return bad("Invalid measurement.")
	}
	if !slices.Contains(eventSessions, c.Session) {
		return bad("Invalid session state.")
	}
	// An empty completion cannot count as an applied observation.
	if c.Model == "" && c.Effort == "" && c.ConversationID == "" && c.BodyBytes == nil && c.Session == "" {
		return bad("A completion must carry at least one observation.")
	}
	return nil
}

func validateCompletions(completions []V2Completion) error {
	seen := map[string]bool{}
	for _, c := range completions {
		if !uuidPattern.MatchString(c.ID) || seen[c.ID] {
			return bad("Completion identities must be valid and unique within a batch.")
		}
		seen[c.ID] = true
		if e := validateCompletion(c); e != nil {
			return e
		}
	}
	return nil
}

func (a *App) v2CompleteRequest(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Completions []V2Completion `json:"completions"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	if len(body.Completions) < 1 || len(body.Completions) > 100 {
		return bad("Submit between 1 and 100 completions.")
	}
	if e := validateCompletions(body.Completions); e != nil {
		return e
	}
	tx, org, device, e := a.deviceTx(r)
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	if e = pinConversationGlobalSourceScope(r.Context(), tx, org); e != nil {
		return e
	}
	cfg, e := a.effectiveShadow(r.Context(), tx, org, device)
	if e != nil {
		return e
	}
	applied, e := applyEventCompletions(r, tx, org, device, cfg.Config.Collection, body.Completions)
	if e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 200, map[string]any{"applied_ids": applied})
	return nil
}
func applyEventCompletions(r *http.Request, tx pgx.Tx, org, device string, collection CollectionConfig, completions []V2Completion) ([]string, error) {
	// A valid device may still have an older policy. It must retain the batch
	// until collection resumes, without treating a pause as revoked credentials.
	if !collection.Enabled {
		return nil, apiError{http.StatusConflict, "collection_disabled", "Collection is paused for this installation."}
	}
	// Observing which model answered is inventory in every edition; the decision is
	// not, and a completion carries none. Community keeps the model, like ingestion.
	applied := []string{}
	for _, c := range completions {
		at, err := retainedEventCompletionAnchor(r.Context(), tx, org, device, c)
		if err != nil {
			return nil, err
		}
		if at == nil {
			continue
		}
		tag, e := tx.Exec(r.Context(), `UPDATE shadow_events SET
			model=CASE WHEN model='' AND $4<>'' THEN $4 ELSE model END,
			effort=CASE WHEN effort='' AND $5<>'' THEN $5 ELSE effort END,
			conversation_id=CASE WHEN conversation_id='' AND $6<>'' THEN $6 ELSE conversation_id END,
			body_bytes=CASE WHEN body_bytes IS NULL THEN $7 ELSE body_bytes END,
			session=CASE WHEN session='' AND $8<>'' THEN $8 ELSE session END,
			detector=CASE WHEN detector='dom' THEN 'both' ELSE detector END
			WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$9
			AND detector IS DISTINCT FROM 'presence'
			AND NOT (source='browser' AND tool='safari' AND kind='prompt' AND
				(action='blocked' OR (detector='dom' AND public.retained_dlp_available(organization_id,device_id,id))))`,
			org, device, c.ID, c.Model, c.Effort, c.ConversationID, c.BodyBytes, c.Session, *at)
		if e != nil {
			return nil, e
		}
		// An unknown identity is not an error: the event may have been purged by
		// retention between the send and the completion. It simply applies to nothing.
		if tag.RowsAffected() > 0 {
			if e = completeDLPObservation(r, tx, org, device, c.ID, *at); e != nil {
				return nil, e
			}
			applied = append(applied, c.ID)
		}
	}
	return applied, nil
}

func validateIngestEvents(events []V2Event, deviceKind string, now time.Time) ([]string, error) {
	rejected := []string{}
	seen := map[string]bool{}
	for i := range events {
		v := &events[i]
		if !uuidPattern.MatchString(v.ID) || seen[strings.ToLower(v.ID)] {
			return nil, bad("Event identities must be valid and unique within a batch.")
		}
		seen[strings.ToLower(v.ID)] = true
		if v.Source == "native" && deviceKind != "native" {
			return nil, forbidden()
		}
		if err := validateV2(v, now); err != nil {
			var ae apiError
			if !errors.As(err, &ae) || ae.status != http.StatusBadRequest {
				return nil, err
			}
			rejected = append(rejected, v.ID)
		}
	}
	return rejected, nil
}

func eventSensitivity(v V2Event, cfg ShadowSettings) string {
	// Community has no usage sensitivity, so it stores an unknown value.
	if Edition != "commercial" {
		return "unknown"
	}
	sensitivity := "normal"
	sensitiveCategories := cfg.Config.Classification.Browser
	if v.Source == "native" && v.Tool != "claude-desktop" {
		sensitiveCategories = cfg.Config.Classification.Coding
	}
	for _, label := range v.Labels {
		if !slices.Contains(classificationTypes, label) && sensitivity != "sensitive" {
			sensitivity = "unknown"
		}
		if slices.Contains(sensitiveCategories, label) {
			sensitivity = "sensitive"
		}
	}
	return sensitivity
}

type ingestBatchState struct {
	deliveryIntents         map[string]string
	deliveryFormats         map[string]int
	vault                   *contentVault
	org, device, deviceKind string
	cfg                     ShadowSettings
	dlpRetention            int
	retention               retentionRevisions
	dlpPolicies             map[string]DLPPolicy
	retainedAfter           time.Time
	identityRetainedAfter   time.Time
	aliasKey                []byte
	catalogues              detectionEventBatch
	writes                  pgx.Batch
	accepted                []string
}

func (a *App) queueIngestEvent(r *http.Request, tx pgx.Tx, state *ingestBatchState, v V2Event) error {
	if v.Source == "native" && state.deviceKind != "native" {
		return forbidden()
	}
	historical, err := a.validateDLPEvent(r, tx, state, v)
	if err != nil {
		return err
	}
	if !state.cfg.Config.Collection.Enabled && (v.DLP == nil || !historical.Journal || v.Prompt != nil || v.Response != nil || len(v.Files) > 0) {
		return apiError{403, "collection_disabled", "Only authorized DLP metadata can be reported while collection is disabled."}
	}
	currentPolicy := state.retention.allows(v.PolicyRevision)
	hasContent := v.Prompt != nil || v.Response != nil
	if hasContent && (!state.cfg.Config.Collection.Enabled || !state.cfg.Config.Collection.StoreContent || !currentPolicy) {
		return apiError{409, "content_policy_changed", "Refresh the policy and remove unauthorized queued content before retrying."}
	}
	if len(v.Files) > 0 && (!state.cfg.Config.Collection.Enabled || !state.cfg.Config.Collection.StoreFileNames || !currentPolicy) {
		return apiError{409, "content_policy_changed", "Refresh the policy and remove unauthorized queued file names before retrying."}
	}
	if v.OccurredAt.Before(state.retainedAfter) {
		state.accepted = append(state.accepted, v.ID)
		return nil
	}
	// A declared visit stays a visit even if the current catalogue also
	// supports full capture for this host. Catalogue-only visits are reduced
	// by authorizePresence independently of the reported detector.
	if v.Detector == "presence" {
		reducedToPresence(&v)
	}
	if e := state.catalogues.authorize(r.Context(), tx, &v); e != nil {
		return e
	}
	return a.sealAndQueueIngestEvent(r, tx, state, v)
}

func (a *App) sealAndQueueIngestEvent(r *http.Request, tx pgx.Tx, state *ingestBatchState, v V2Event) error {
	if v.OccurredAt.Before(state.identityRetainedAfter) {
		v.User = ""
	}
	labels, _ := json.Marshal(v.Labels)
	if v.Files == nil {
		v.Files = []string{}
	}
	files, _ := json.Marshal(v.Files)
	sensitivity := eventSensitivity(v, state.cfg)
	// The digest is taken before sealing so the sealed value remains unlinkable.
	userKey := ""
	if v.User != "" {
		if state.aliasKey == nil {
			aliasKey, e := a.identityAliasKey(r.Context(), tx, state.org)
			if e != nil {
				return e
			}
			state.aliasKey = aliasKey
		}
		userKey = osAccountKey(state.aliasKey, v.User)
	}
	writer := a
	if len(a.config.vaultRoot) != 0 && (v.User != "" || v.Prompt != nil || v.Response != nil) {
		if state.vault == nil {
			vault, err := a.tenantVault(r.Context(), tx, state.org)
			if err != nil {
				return err
			}
			state.vault = vault
		}
		writer = &App{config: Config{vault: state.vault}}
	}
	sealedUser, e := writer.sealIdentity(state.org, "event-user:"+state.device+":"+v.ID, v.User)
	if e != nil {
		return e
	}
	v.User = sealedUser
	var content []byte
	if v.Prompt != nil || v.Response != nil {
		plain, _ := json.Marshal(map[string]*string{"prompt": v.Prompt, "response": v.Response})
		encrypted, e := writer.sealShadow(state.org, "event:"+state.device+":"+v.ID, plain)
		if e != nil {
			return e
		}
		content = []byte(encrypted)
	}
	var traceFingerprint, traceAction, traceDelivery, traceDecisions any
	if v.DLP != nil {
		traceFingerprint = v.DLP.Fingerprint
		traceAction = v.DLP.Action
		traceDelivery = v.DLP.Delivery
		traceDecisions = dlpJSON(v.DLP.Decisions)
	}
	state.writes.Queue(ingestPipelineCallSQL,
		state.org, state.device, v.ID, v.OccurredAt, v.Kind, v.Provider, v.Source, v.Tool, v.Model, v.Effort,
		v.ConversationID, v.CorrelationID, v.URL, v.Action, v.Characters, labels, v.PolicyRevision, v.OccurredAt,
		sensitivity, v.PlatformID, v.DecisionReason, files, v.User, userKey, v.Detector, v.CatalogRevision,
		v.InputTokens, v.OutputTokens, v.BodyBytes, v.CharactersKnown == nil || *v.CharactersKnown,
		content, state.cfg.Config.Collection.ContentRetentionDays, v.Session, traceFingerprint,
		traceAction, traceDelivery, traceDecisions, state.dlpRetention, state.identityRetainedAfter,
	)

	state.keepDeliveryIntent(v)
	state.accepted = append(state.accepted, v.ID)
	return nil
}

func (a *App) writeIngestBatch(r *http.Request, tx pgx.Tx, state *ingestBatchState, events []V2Event) error {
	for _, v := range events {
		if e := a.queueIngestEvent(r, tx, state, v); e != nil {
			return e
		}
	}
	if state.writes.Len() == 0 {
		return a.touchDevicePresence(r.Context(), tx, state.org, state.device)
	}
	if len(state.deliveryIntents) > 0 {
		if err := requireEventDeliveryIntentReady(r.Context(), tx); err != nil {
			return err
		}
	}
	intentContext, err := state.deliveryIntentContext()
	if err != nil {
		return err
	}
	formatContext, err := state.deliveryFormatContext()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(r.Context(), `SELECT set_config('plan_cache_mode','force_custom_plan',true),set_config('milvago.event_delivery_intents',$1,true),set_config('milvago.event_delivery_formats',$2,true)`, string(intentContext), string(formatContext)); err != nil {
		return err
	}
	var writes pgx.Batch
	if err := queueIngestFacts(&writes, state); err != nil {
		return err
	}
	writes.Queue(ingestPipelinePresenceCallSQL, state.org, state.device)
	if err := tx.SendBatch(r.Context(), &writes).Close(); err != nil {
		return eventDeliveryIntentWriteError(err)
	}
	if len(state.deliveryIntents) > 0 {
		return requireEventDeliveryIntentReady(r.Context(), tx)
	}
	return nil
}

func (a *App) v2IngestRequest(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Events []V2Event `json:"events"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	if len(body.Events) < 1 || len(body.Events) > 100 {
		return bad("Submit between 1 and 100 events.")
	}
	// Policy and credential setup only touches bounded, non-temporal tables.
	// writeIngestBatch restores custom plans before sending any fact writes.
	r = r.WithContext(context.WithValue(r.Context(), partitionFreeDeviceSetupKey{}, true))
	tx, org, device, e := a.deviceTx(r)
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	r = r.WithContext(withIngestCatalogSnapshot(r.Context(), tx))
	cfg, e := a.effectiveShadow(r.Context(), tx, org, device)
	if e != nil {
		return e
	}
	if !cfg.Config.Collection.Enabled {
		settings, err := a.readDLP(r.Context(), tx, org, "endpoint", "device", device, 0)
		if err != nil {
			return err
		}
		if !settings.Policy.Journal || slices.ContainsFunc(body.Events, func(v V2Event) bool { return v.DLP == nil }) {
			return apiError{403, "collection_disabled", "Collection is disabled for this installation."}
		}
	}
	metadata, e := readIngestDeviceMetadata(r.Context(), tx, org, device)
	if e != nil {
		return e
	}
	deviceKind := metadata.Kind
	// Only authenticated, approved devices receive permanent per-event rejects.
	// Policy, authorization and envelope errors never authorize queue deletion.
	now := time.Now()
	rejected, e := validateIngestEvents(body.Events, deviceKind, now)
	if e != nil {
		return e
	}
	if len(rejected) > 0 {
		// A permanent reject writes no batch state. Release device/privacy
		// locks, the pool connection and the event slot before client I/O.
		if e = tx.Rollback(r.Context()); e != nil {
			return e
		}
		reply(w, http.StatusBadRequest, map[string]any{"error": "invalid_event", "message": "Remove only the identified invalid events before retrying.", "rejected_ids": rejected})
		return nil
	}
	// The request holds the privacy and policy barriers until commit. Resolve
	// their effective values once for this bounded batch, not once per event.
	privacy, e := a.readIngestPrivacy(r.Context(), tx, org)
	if e != nil {
		return e
	}
	retentionDays := metadata.RetentionDays
	retainedAfter := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	retention := metadata.retention(cfg.Revision)

	state := ingestBatchState{
		org: org, device: device, deviceKind: deviceKind, cfg: cfg,
		dlpRetention: retentionDays,
		retention:    retention, dlpPolicies: map[string]DLPPolicy{},
		retainedAfter: retainedAfter, identityRetainedAfter: now.Add(-time.Duration(privacy.Config.IdentityDays) * 24 * time.Hour), accepted: make([]string, 0, len(body.Events)),
	}
	if e = a.writeIngestBatch(r, tx, &state, body.Events); e != nil {
		return rejectEventDeliveryIdentityConflict(r.Context(), tx, w, body.Events, e)
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 200, map[string]any{"accepted_ids": state.accepted})
	return nil
}
