package app

type historicalDiscoveryFilters struct {
	ApplicationID string `json:"application_id,omitempty"`
	Scope         string `json:"scope,omitempty"`
	EntityID      string `json:"entity_id,omitempty"`
}

func validateHistoricalDiscoveryFilters(family string, filters *historicalDiscoveryFilters) error {
	if filters == nil {
		return nil
	}
	if family != "discovery" {
		return errHistoricalQuery
	}
	for _, value := range []string{filters.ApplicationID, filters.Scope, filters.EntityID} {
		if value != "" && !discoveryID(value) {
			return errHistoricalQuery
		}
	}
	return nil
}

func historicalDiscoveryMetadataScope(q historicalQuery) bool {
	return q.Family == "discovery" && !q.Content && !q.Identity && len(q.Filters.Subjects) == 0 && len(q.Filters.Providers) == 0
}
