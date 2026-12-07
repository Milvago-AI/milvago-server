package app

// Zero enables the Audit baseline only. Optional families are named so
// configuration, admission and execution cannot confuse boolean positions.
type historicalFamilies struct {
	events, health, dlp, discovery, inventory bool
	// Conversations follows the same explicit activation as the other families.
	conversations bool
}

func (f historicalFamilies) includes(family string) bool {
	switch family {
	case "audit":
		return true
	case "events":
		return f.events
	case "conversations":
		return f.conversations
	case "health":
		return f.health
	case "dlp":
		return f.dlp
	case "inventory":
		return f.inventory
	case "discovery":
		return f.discovery
	default:
		return false
	}
}

func (f historicalFamilies) claimNames() []string {
	names := []string{"audit"}
	for _, family := range [...]string{"events", "conversations", "health", "dlp", "discovery", "inventory"} {
		if f.includes(family) {
			names = append(names, family)
		}
	}
	return names
}

func (c Config) historicalFamilyOptions() historicalFamilies {
	return historicalFamilies{conversations: c.HistoricalConversations, events: c.HistoricalEvents, health: c.HistoricalHealth, dlp: c.HistoricalDLP, discovery: c.HistoricalDiscovery, inventory: c.HistoricalInventory}
}
