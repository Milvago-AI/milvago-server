package app

import "strings"

// Migrated source UUIDs include nil and non-versioned PostgreSQL values. These
// keys are authenticated private artifacts; console request keys keep their
// existing UUID validation in splitConversationKey.
func historicalConversationKeyValid(value string) bool {
	if _, _, _, valid := splitConversationKey(value); valid {
		return true
	}
	event, present := strings.CutPrefix(value, "event:")
	return present && historicalSourceUUID(event)
}
