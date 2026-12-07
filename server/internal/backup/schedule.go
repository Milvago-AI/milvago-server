package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"time"
)

const ScheduleDirectory = "/var/lib/milvago/pgbackrest/schedule"

var ErrBackupUnavailable = errors.New("scheduled backup is unavailable")

var scheduledLabel = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}F(?:_[0-9]{8}-[0-9]{6}[DI])?$`)
var scheduledNonce = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Local progress is a retry checkpoint, never a proof of current WAL coverage,
// independent storage, current identities, or permission to serve after PITR.
type repositoryProgress struct {
	Full     int64  `json:"full"`
	Daily    int64  `json:"daily"`
	Slot     int64  `json:"slot"`
	Verified int64  `json:"verified"`
	Attempt  int64  `json:"attempt"`
	Failures uint32 `json:"failures"`
}

type scheduleProgress struct {
	Version      int                   `json:"version"`
	Repositories [2]repositoryProgress `json:"repositories"`
}

type scheduleWork struct {
	Repository int
	Kind       string
	Slot       int64
}

func scheduleTime(now time.Time) bool { return now.Year() >= 2020 && now.Year() <= 2199 }

func scheduleSlot(now time.Time) int64 {
	return now.UTC().Truncate(6 * time.Hour).Unix()
}

func validProgress(p repositoryProgress, now time.Time) bool {
	for _, value := range []int64{p.Full, p.Daily, p.Slot, p.Verified} {
		if value != 0 && (!scheduleTime(time.Unix(value, 0)) || value > scheduleSlot(now) || value%21600 != 0) {
			return false
		}
	}
	return p.Full <= p.Daily && p.Daily <= p.Slot && p.Verified <= p.Full &&
		p.Attempt >= 0 && p.Attempt <= now.Unix() &&
		(p.Attempt == 0 || scheduleTime(time.Unix(p.Attempt, 0))) &&
		(p.Failures == 0 || p.Attempt != 0)
}

func nextScheduleWork(repository int, p repositoryProgress, now time.Time) (scheduleWork, bool, error) {
	if repository < 1 || repository > 2 || !scheduleTime(now) || !validProgress(p, now) {
		return scheduleWork{}, false, ErrMaterial
	}
	if p.Failures != 0 {
		// Bounded exponential retry leaves the other repository independently due.
		delay := time.Minute
		for n := uint32(1); n < p.Failures && delay < 15*time.Minute; n++ {
			delay *= 2
		}
		if delay > 15*time.Minute {
			delay = 15 * time.Minute
		}
		if now.Unix()-p.Attempt < int64(delay/time.Second) {
			return scheduleWork{}, false, nil
		}
	}
	utc := now.UTC()
	day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
	week := day.AddDate(0, 0, -int(day.Weekday())).Unix()
	work := scheduleWork{Repository: repository, Slot: scheduleSlot(now)}
	switch {
	case p.Full < week:
		work.Kind = "full"
	case p.Verified < p.Full:
		work.Kind, work.Slot = "verify", p.Full
	case p.Daily < day.Unix():
		work.Kind = "diff"
	case p.Slot < work.Slot:
		work.Kind = "incr"
	default:
		return scheduleWork{}, false, nil
	}
	return work, true, nil
}

type scheduleExecutor interface {
	Backup(context.Context, scheduleWork, string) (string, error)
	Verify(context.Context, int, int64) error
}

// Each repository advances only after its own successful native command. A
// failed repository does not suppress work on the other. A crash after native
// success but before checkpoint can repeat a backup; it cannot invent success.
func runScheduleCycle(ctx context.Context, path string, now func() time.Time, executor scheduleExecutor) error {
	if ctx == nil || now == nil || executor == nil || !scheduleTime(now()) {
		return ErrMaterial
	}
	root, lock, progress, err := openSchedule(path, now())
	if err != nil {
		return ErrMaterial
	}
	defer root.Close()
	defer lock.Close()
	unavailable := false
	for index := range progress.Repositories {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p := &progress.Repositories[index]
		started := now()
		work, due, err := nextScheduleWork(index+1, *p, started)
		if err != nil {
			return ErrMaterial
		}
		if !due {
			continue
		}
		p.Attempt = started.Unix()
		if writeSchedule(root, progress, started) != nil {
			return ErrMaterial
		}
		kind := work.Kind
		if kind == "verify" {
			err = executor.Verify(ctx, work.Repository, work.Slot)
		} else {
			var nonce [16]byte
			if _, err = rand.Read(nonce[:]); err == nil {
				kind, err = executor.Backup(ctx, work, hex.EncodeToString(nonce[:]))
			}
			if err == nil && kind != work.Kind && kind != "full" {
				err = ErrMaterial
			}
		}
		finished := now()
		if !scheduleTime(finished) || finished.Before(started) {
			return ErrMaterial
		}
		p.Attempt = finished.Unix()
		if err != nil {
			unavailable = true
			if p.Failures < ^uint32(0) {
				p.Failures++
			}
		} else {
			p.Failures = 0
			switch kind {
			case "full":
				p.Full, p.Daily, p.Slot = work.Slot, work.Slot, work.Slot
			case "diff":
				p.Daily, p.Slot = work.Slot, work.Slot
			case "incr":
				p.Slot = work.Slot
			case "verify":
				p.Verified = work.Slot
			}
		}
		if writeSchedule(root, progress, finished) != nil {
			return ErrMaterial
		}
	}
	if unavailable {
		return ErrBackupUnavailable
	}
	return nil
}

func RunBackupCycle(ctx context.Context) error {
	return runScheduleCycle(ctx, ScheduleDirectory, time.Now, nativeScheduleExecutor{})
}

func RunBackupSchedule(ctx context.Context) error {
	if ctx == nil {
		return ErrMaterial
	}
	for {
		if err := RunBackupCycle(ctx); err != nil && !errors.Is(err, ErrBackupUnavailable) {
			if ctx.Err() != nil {
				return nil
			}
			return ErrMaterial
		}
		timer := time.NewTimer(time.Minute)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

type initialBackupSnapshot struct {
	Repository int
	FullSlot   int64
	Label      string
	SystemID   uint64
}

type initialBackupExecutor interface {
	InspectInitial(context.Context, int, int64) (initialBackupSnapshot, error)
	VerifyInitial(context.Context, initialBackupSnapshot) error
	CheckArchives(context.Context) error
}

// This expensive check is for initial backup provisioning, never a liveness
// probe or permission to serve after restore. It reads native evidence without
// trusting scheduler checkpoints, including their successful backoff/no-op exit.
func checkInitialBackups(ctx context.Context, now func() time.Time, executor initialBackupExecutor) error {
	if ctx == nil || now == nil || executor == nil {
		return ErrMaterial
	}
	started := now()
	if !scheduleTime(started) {
		return ErrMaterial
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Hour)
	defer cancel()
	valid := func() bool {
		at := now()
		return ctx.Err() == nil && scheduleTime(at) && at.Unix() >= started.Unix() &&
			at.Unix()-started.Unix() <= int64(12*time.Hour/time.Second)
	}
	if !valid() || executor.CheckArchives(ctx) != nil || !valid() {
		return ErrBackupUnavailable
	}
	utc := started.UTC()
	day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
	week := day.AddDate(0, 0, -int(day.Weekday())).Unix()
	var snapshots [2]initialBackupSnapshot
	// Inspect both first: do not read terabytes from one repository just to
	// discover that the other has not produced its first full backup yet.
	for index := range snapshots {
		if !valid() {
			return ErrBackupUnavailable
		}
		snapshot, err := executor.InspectInitial(ctx, index+1, week)
		if err != nil || snapshot.Repository != index+1 || snapshot.FullSlot != week || snapshot.SystemID == 0 ||
			!scheduledLabel.MatchString(snapshot.Label) || snapshot.Label[len(snapshot.Label)-1] != 'F' || !valid() {
			return ErrBackupUnavailable
		}
		snapshots[index] = snapshot
	}
	if snapshots[0].SystemID != snapshots[1].SystemID {
		return ErrBackupUnavailable
	}
	for _, snapshot := range snapshots {
		if !valid() || executor.VerifyInitial(ctx, snapshot) != nil || !valid() {
			return ErrBackupUnavailable
		}
	}
	if !valid() || executor.CheckArchives(ctx) != nil || !valid() {
		return ErrBackupUnavailable
	}
	return nil
}

func CheckInitialBackups(ctx context.Context) error {
	return checkInitialBackups(ctx, time.Now, nativeScheduleExecutor{})
}
