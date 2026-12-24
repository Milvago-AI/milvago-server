package app

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"milvago/server/internal/updaterelease"
)

// The device and its server must agree on the signed v2 wire document.
// Reject duplicate fields, case aliases and a null rollback list before offering it.
func decodeMacOSCampaign(payload []byte, manifest *UpdateManifest) error {
	fields := []string{"format", "version", "edition", "platform", "protocol", "sha256", "size", "expires_at", "artifact"}
	obj, err := decodeDLPJSONLimits(payload, 8, 128)
	values, ok := obj.(map[string]any)
	if err != nil || !ok {
		return macOSSourceUnavailable()
	}
	if rollback, present := values["rollback_from"]; present {
		if _, ok := rollback.([]any); !ok {
			return macOSSourceUnavailable()
		}
		fields = append(fields, "rollback_from")
	}
	return macOSSourceJSON(payload, fields, manifest)
}

// Bound package verification even when many devices poll for the same campaign.
var macOSUpdateReaders = make(chan struct{}, 2)

func (a *App) verifyMacOSUpdate(ctx context.Context, m UpdateManifest, snapshot io.Writer) error {
	if m.Edition != Edition || m.Platform != "macos" || m.Format != "pkg" ||
		m.Size < 1 || m.Size > updaterelease.MaxSize || !m.ExpiresAt.After(time.Now()) {
		return macOSSourceUnavailable()
	}
	select {
	case macOSUpdateReaders <- struct{}{}:
		defer func() { <-macOSUpdateReaders }()
	default:
		return apiError{503, "download_busy", "Try the release download again shortly."}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	source, err := a.readMacOSSource(ctx, Edition+"-macos-current-source.json", m.Version, m.SHA256, snapshot)
	if err != nil {
		return err
	}
	defer source.files.close()
	if source.document.Size != m.Size || !m.ExpiresAt.After(time.Now()) {
		return macOSSourceUnavailable()
	}
	return source.check(ctx)
}

func (a *App) serveMacOSUpdate(w http.ResponseWriter, r *http.Request, tx pgx.Tx, org, device string, m UpdateManifest) error {
	target, runtimeRequest, err := macOSRuntimeTarget(r)
	if err != nil {
		return err
	}
	event := "update.download"
	if runtimeRequest {
		event = "update.runtime.download"
	}
	if err := audit(r.Context(), tx, org, deviceAuditActorPrefix+device, event, m.Version); err != nil {
		return err
	}
	if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	w.Header().Add("Vary", macOSRuntimeHeader)
	if runtimeRequest {
		return a.serveMacOSRuntime(w, r, m, target)
	}
	file, err := newMacOSDownloadFile()
	if err != nil {
		return err
	}
	defer file.Close()
	if err := a.verifyMacOSUpdate(r.Context(), m, file); err != nil {
		return err
	}
	w.Header().Set(headerContentType, "application/octet-stream")
	w.Header().Set(headerCacheControl, installerCacheControl)
	w.Header().Set(headerXContentTypeOptions, installerNoSniff)
	http.ServeContent(w, r, "milvago-macos.pkg", time.Time{}, io.NewSectionReader(file, 0, m.Size))
	return nil
}

// The detail page needs at most one observation per browser. Prefer the end of the
// observed window over receipt time because a Mac can deliver older batches offline.
func macOSBrowserVersions(ctx context.Context, tx pgx.Tx, org, device string) (map[string]any, error) {
	rows, err := tx.Query(ctx, `SELECT b.tool,h.version,h.window_end
		FROM unnest($3::text[]) AS b(tool)
		CROSS JOIN LATERAL (SELECT COALESCE(payload->>'extension_version','') AS version,window_end
		  FROM detector_health WHERE organization_id=$1 AND device_id=$2 AND payload->>'tool'=b.tool
		    AND window_end >= now()-interval '24 hours'
		  ORDER BY window_end DESC,received_at DESC,id DESC LIMIT 1) h`,
		org, device, browserTools)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	versions := map[string]any{}
	for rows.Next() {
		var tool, version string
		var at time.Time
		if err := rows.Scan(&tool, &version, &at); err != nil {
			return nil, err
		}
		if versionPattern.MatchString(version) {
			versions[tool] = map[string]any{"version": version, "observed_at": at.UTC()}
		}
	}
	return versions, rows.Err()
}
