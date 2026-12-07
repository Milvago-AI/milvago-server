package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"
)

const scheduleFile = "schedule.json"
const schedulePending = ".schedule.pending"

func openSchedule(path string, now time.Time) (*os.Root, *os.File, scheduleProgress, error) {
	p := scheduleProgress{Version: 1}
	root, err := privateRoot(path, true)
	if err != nil {
		return nil, nil, p, ErrMaterial
	}
	lock, err := materialFileLock(root, true)
	if err == nil {
		var data []byte
		data, err = readPrivate(root, scheduleFile, 4096)
		if errors.Is(err, fs.ErrNotExist) {
			return root, lock, p, nil
		}
		if err == nil {
			p, err = decodeSchedule(data, now)
			if err == nil {
				return root, lock, p, nil
			}
		}
	}
	if lock != nil {
		lock.Close()
	}
	root.Close()
	return nil, nil, p, ErrMaterial
}

func decodeSchedule(data []byte, now time.Time) (scheduleProgress, error) {
	var p scheduleProgress
	if len(data) > 4096 || json.Unmarshal(data, &p) != nil {
		return p, ErrMaterial
	}
	canonical, _ := json.Marshal(p)
	// Only our canonical encoding is accepted: duplicate/unknown keys, missing
	// array items and non-canonical numbers cannot be silently normalized.
	if !bytes.Equal(bytes.TrimSpace(data), canonical) || !validSchedule(p, now) {
		return p, ErrMaterial
	}
	return p, nil
}

func writeScheduleMetrics(writer io.Writer, path string, now time.Time) error {
	if writer == nil || !scheduleTime(now) {
		return ErrMaterial
	}
	root, err := privateRoot(path, false)
	if err != nil {
		return ErrMaterial
	}
	defer root.Close()
	// Published checkpoints are immutable inodes replaced atomically. A reader
	// must remain usable during a long backup holding the exclusive job lock.
	var data []byte
	for attempt := 0; attempt < 3; attempt++ {
		data, err = readPrivate(root, scheduleFile, 4096)
		if err == nil {
			break
		}
	}
	if err != nil {
		return ErrMaterial
	}
	p, err := decodeSchedule(data, now)
	if err != nil {
		return ErrMaterial
	}
	var output bytes.Buffer
	output.WriteString("# Local scheduler checkpoints only; no WAL continuity, RPO or restore authorization claim.\n")
	for index, repo := range p.Repositories {
		values := []struct {
			name  string
			value int64
		}{
			{"full_slot_seconds", repo.Full}, {"daily_slot_seconds", repo.Daily},
			{"backup_slot_seconds", repo.Slot}, {"verified_full_slot_seconds", repo.Verified},
			{"attempt_timestamp_seconds", repo.Attempt}, {"consecutive_failures", int64(repo.Failures)},
		}
		pending := repo
		pending.Failures = 0
		_, due, err := nextScheduleWork(index+1, pending, now)
		if err != nil {
			return ErrMaterial
		}
		var dueNumber int64
		if due {
			dueNumber = 1
		}
		values = append(values, struct {
			name  string
			value int64
		}{"work_due", dueNumber})
		for _, value := range values {
			if index == 0 {
				fmt.Fprintf(&output, "# TYPE milvago_backup_schedule_%s gauge\n", value.name)
			}
			fmt.Fprintf(&output, "milvago_backup_schedule_%s{repository=\"%d\"} %d\n", value.name, index+1, value.value)
		}
	}
	n, err := writer.Write(output.Bytes())
	if err != nil || n != output.Len() {
		return ErrMaterial
	}
	return nil
}

// WriteScheduleMetrics exposes non-secret local progress. Missing or malformed
// state is an error, never an apparently healthy set of zero-valued gauges.
func WriteScheduleMetrics(writer io.Writer, now time.Time) error {
	return writeScheduleMetrics(writer, ScheduleDirectory, now)
}

func validSchedule(p scheduleProgress, now time.Time) bool {
	return p.Version == 1 && scheduleTime(now) && validProgress(p.Repositories[0], now) && validProgress(p.Repositories[1], now)
}

func writeSchedule(root *os.Root, p scheduleProgress, now time.Time) error {
	if !validSchedule(p, now) {
		return ErrMaterial
	}
	if _, err := readPrivate(root, scheduleFile, 4096); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ErrMaterial
	}
	// This checkpoint is mutable, unlike credentials. Only this verified private
	// staging name is replaced under the exclusive lock; nothing is followed.
	file, err := root.OpenFile(schedulePending, os.O_WRONLY|os.O_CREATE|materialOpenFlags(), 0600)
	if err != nil {
		return ErrMaterial
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !materialOwner(info, true) {
		return ErrMaterial
	}
	atPath, err := root.Lstat(schedulePending)
	if err != nil || !os.SameFile(info, atPath) {
		return ErrMaterial
	}
	data, err := json.Marshal(p)
	if err != nil || len(data) > 4096 || file.Truncate(0) != nil {
		return ErrMaterial
	}
	n, err := file.Write(data)
	if err != nil || n != len(data) || file.Sync() != nil || file.Close() != nil {
		return ErrMaterial
	}
	if root.Rename(schedulePending, scheduleFile) != nil {
		return ErrMaterial
	}
	directory, err := root.Open(".")
	if err != nil {
		return ErrMaterial
	}
	defer directory.Close()
	if directory.Sync() != nil {
		return ErrMaterial
	}
	return nil
}
