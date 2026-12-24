package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"milvago/server/internal/proxyqualification"
)

func (c *DetectionContent) UnmarshalJSON(raw []byte) error {
	if _, e := proxyqualification.CheckCatalogueRoot(raw); e != nil {
		return e
	}
	type contentWire DetectionContent
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value contentWire
	if e := decoder.Decode(&value); e != nil {
		return e
	}
	if decoder.Decode(new(any)) != io.EOF {
		return bad("One catalogue document is required.")
	}
	*c = DetectionContent(value)
	return nil
}

func detectionProxyProviders(c DetectionContent) map[string]bool {
	providers := make(map[string]bool, len(c.Providers))
	for _, provider := range c.Providers {
		providers[provider.ID] = true
	}
	return providers
}

func validateDetectionProxy(c DetectionContent) error {
	if _, e := proxyqualification.Parse(c.ProxyApplications, detectionProxyProviders(c)); e != nil {
		return bad("Invalid application proxy qualifications.")
	}
	return nil
}

func normalizeDetectionProxy(c *DetectionContent) {
	// Invalid data remains invalid for the caller's validation, never projected
	// into an empty/legacy catalogue. Absence stays absent in old signed bytes.
	if canonical, e := proxyqualification.Canonical(c.ProxyApplications, detectionProxyProviders(*c)); e == nil {
		c.ProxyApplications = canonical
	}
}

// Publisher capability is separate from the legacy extension floor. Reporting
// the old value would prevent delivery of the new signed application contract.
const detectionPublisherEngineVersion = proxyqualification.BinaryMinBridge

func validatePublisherProxyEngines(h publisherHeader, content []byte) error {
	for _, engine := range []struct{ required, supported string }{
		{h.MinEngine.Extension, detectionEngineVersion},
		{h.MinEngine.Bridge, detectionPublisherEngineVersion},
	} {
		if !versionPattern.MatchString(engine.required) || versionNewer(engine.required, engine.supported) {
			return errors.New("publisher engine incompatible")
		}
	}
	present, err := proxyqualification.CheckCatalogueRoot(content)
	if err != nil {
		return err
	}
	if present {
		required, err := proxyqualification.MinimumBridge(content, detectionEngineVersion)
		if err != nil {
			return err
		}
		if versionNewer(required, h.MinEngine.Bridge) {
			return errors.New("publisher application proxy engine understated")
		}
	}
	return nil
}
