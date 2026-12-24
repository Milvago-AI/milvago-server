package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (a *App) v4Policy(w http.ResponseWriter, r *http.Request) {
	if err := a.versionedPolicyRequest(w, r, 4); err != nil {
		a.fail(w, err)
	}
}

func (a *App) enrichDLPPolicy(r *http.Request, tx pgx.Tx, org, device string, config map[string]json.RawMessage, caps []string, legacyRevision int64, settings DLPSettings, version int) (int64, error) {
	if err := a.validateDeliveredDLPPolicy(r.Context(), org, settings.Policy); err != nil {
		return 0, err
	}
	var legacy ShadowConfig
	rawConfig, _ := json.Marshal(config)
	if json.Unmarshal(rawConfig, &legacy) != nil {
		return 0, bad("Invalid endpoint policy.")
	}
	group := settings.deviceGroup
	if !sameDLPEnforcement(settings.Policy, migrateLegacyDLP(legacy)) {
		required, e := requiresNativeDLPSupport(r.Context(), dlpPolicyForDevice(settings.Policy, device, group))
		if e != nil {
			return 0, e
		}
		if required {
			if !validNativeCapability(caps) {
				if err := closeUnqualifiedNativeDLP(config); err != nil {
					return 0, err
				}
			}
		}
	}
	settings = dlpDeliverySettings(settings, caps)
	config["dlp"] = dlpJSON(settings.Policy)
	config["dlp_fingerprint"] = dlpJSON(settings.Fingerprint)
	config["dlp_legacy_disabled"] = dlpJSON(true)

	facts := map[string]string{"device_id": device, "organization_id": org}
	if group != nil {
		facts["group_id"] = *group
	} else {
		facts["group_id"] = "none"
	}
	config["dlp_context"] = dlpJSON(facts)
	var content any = config
	if version >= 4 {
		// The agent binds these three signed fields to one revision. Heartbeats
		// can change capabilities even when the DLP configuration is identical.
		content = struct {
			Version      int                        `json:"version"`
			Config       map[string]json.RawMessage `json:"config"`
			Capabilities []string                   `json:"capabilities"`
		}{version, config, caps}
	}
	raw, err := json.Marshal(content)
	if err != nil {
		return 0, err
	}
	canonical, err := canonicalDLPJSON(raw)
	if err != nil {
		return 0, err
	}
	digest := dlpDocumentFingerprint(canonical)
	var revision int64
	var archived bool
	// The credential transaction holds the device row until the policy commits.
	err = tx.QueryRow(r.Context(), `WITH unchanged AS MATERIALIZED (
	 SELECT revision FROM public.dlp_device_policy_versions
	 WHERE organization_id=$1 AND device_id=$2 AND fingerprint=$3 AND base_revision=$4 AND policy_version=$7
	), saved AS (
	 INSERT INTO public.dlp_device_policy_versions(organization_id,device_id,fingerprint,base_revision,policy_version,plain_base_revision,plain_revision,revision)
	 SELECT $1,$2,$3,$4,$7,$4,$4,GREATEST(nextval('public.dlp_policy_revision'),$4::bigint+1)
	 WHERE NOT EXISTS(SELECT 1 FROM unchanged)
	 ON CONFLICT(organization_id,device_id) DO UPDATE SET fingerprint=excluded.fingerprint, base_revision=excluded.base_revision,policy_version=excluded.policy_version,
	 revision=CASE WHEN dlp_device_policy_versions.fingerprint=excluded.fingerprint AND dlp_device_policy_versions.base_revision=excluded.base_revision AND dlp_device_policy_versions.policy_version=excluded.policy_version
	 THEN dlp_device_policy_versions.revision
	 ELSE GREATEST(nextval('public.dlp_policy_revision'),dlp_device_policy_versions.revision+1,dlp_device_policy_versions.plain_revision+1,$4::bigint+1) END
	 RETURNING revision
	), resolved AS (
	 SELECT revision FROM unchanged UNION ALL SELECT revision FROM saved
	), snapshot AS MATERIALIZED (
	 SELECT 1 FROM public.dlp_policy_snapshots WHERE organization_id=$1 AND fingerprint=$5 AND $6::boolean
	), delivered AS (
	 INSERT INTO public.dlp_device_policy_history(organization_id,device_id,fingerprint,revision)
	 SELECT $1,$2,$5,r.revision FROM resolved r CROSS JOIN snapshot ON CONFLICT DO NOTHING
	) SELECT r.revision, EXISTS(SELECT 1 FROM snapshot) FROM resolved r`,
		org, device, digest, legacyRevision, settings.Fingerprint, true, version).Scan(&revision, &archived)
	if err != nil {
		return 0, err
	}
	// The statement already recorded the history when the archive existed.
	// Archive creation and mandatory origins retain their existing checks.
	if archived {
		return revision, nil
	}
	err = ensureDLPSnapshot(r.Context(), tx, org, settings.Policy)
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO dlp_device_policy_history(organization_id,device_id,fingerprint,revision) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, org, device, settings.Fingerprint, revision)
	return revision, err
}

func dlpDocumentFingerprint(document []byte) string {
	// Reuse the canonical document hash, without retaining any transient content.
	return dlpBytesFingerprint(document)
}

func (a *App) dlpEnforcement(w http.ResponseWriter, r *http.Request) {
	if err := a.dlpEnforcementRequest(w, r); err != nil {
		a.fail(w, err)
	}
}
func (a *App) dlpEnforcementRequest(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Fingerprint string `json:"fingerprint"`
		Channel     string `json:"channel"`
		Tool        string `json:"tool"`
		Mechanism   string `json:"mechanism"`
		Status      string `json:"status"`
	}
	if err := decode(w, r, &body); err != nil {
		return err
	}
	if !validDLPFingerprint(body.Fingerprint) || !slices.Contains([]string{"browser", "native"}, body.Channel) || !slices.Contains([]string{"applied", "unavailable"}, body.Status) {
		return bad("Invalid DLP enforcement report.")
	}
	if body.Channel == "browser" {
		if !slices.Contains(browserRequestTools, body.Tool) || !slices.Contains([]string{"browser-engine", "browser-request"}, body.Mechanism) {
			return bad("Invalid browser DLP component.")
		}
	} else if !slices.Contains(nativeEventTools, body.Tool) || !slices.Contains([]string{"local-proxy", "cli-hook", "native-engine"}, body.Mechanism) {
		return bad("Invalid native DLP component.")
	}
	if body.Channel == "native" && Edition != "commercial" {
		return forbidden()
	}
	tx, org, id, err := a.deviceTx(r)
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	var caps []string
	if err = tx.QueryRow(r.Context(), `SELECT capabilities FROM devices WHERE id=$1`, id).Scan(&caps); err != nil {
		return err
	}
	if !slices.Contains(caps, "dlp-v1") {
		return apiError{409, "dlp_update_required", "This agent has not advertised DLP support."}
	}
	settings, err := a.readDLP(r.Context(), tx, org, "endpoint", "device", id, 0)
	if err != nil {
		return err
	}
	if body.Fingerprint != dlpDeliverySettings(settings, caps).Fingerprint {
		return apiError{409, "revision_conflict", "Refresh the DLP policy before reporting enforcement."}
	}
	if _, err = tx.Exec(r.Context(), `INSERT INTO dlp_enforcement(organization_id,device_id,channel,tool,mechanism,fingerprint,status) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(organization_id,device_id,channel,tool,mechanism) DO UPDATE SET fingerprint=excluded.fingerprint,status=excluded.status,reported_at=clock_timestamp()`, org, id, body.Channel, body.Tool, body.Mechanism, body.Fingerprint, body.Status); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, map[string]bool{"ok": true})
	return nil
}

func validDLPFingerprint(value string) bool {
	return len(value) == 64 && strings.IndexFunc(value, func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') }) < 0
}
