package app

import (
	"strconv"
	"time"
)

// UUIDv7 exposes a caller clock, never an authorization or receipt timestamp.
// Other versions keep their existing admission semantics until explicit cutover.
func eventIdentityCreatedAt(id string) (time.Time, bool) {
	if !uuidPattern.MatchString(id) || id[14] != '7' {
		return time.Time{}, false
	}
	millis, err := strconv.ParseUint(id[:8]+id[9:13], 16, 48)
	if err != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(int64(millis)).UTC(), true
}

func validEventIdentityTime(id string, occurredAt, now time.Time) bool {
	if !uuidPattern.MatchString(id) || occurredAt.IsZero() || occurredAt.After(now.Add(5*time.Minute)) || occurredAt.Before(now.Add(-maxDataRetentionDays*24*time.Hour)) {
		return false
	}
	if createdAt, ok := eventIdentityCreatedAt(id); ok {
		return !createdAt.After(now.Add(5*time.Minute)) && !createdAt.Before(now.Add(-maxDataRetentionDays*24*time.Hour))
	}
	return true
}
