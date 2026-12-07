//go:build linux

package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

type nativeScheduleExecutor struct{}

type scheduleOutput struct {
	bytes.Buffer
	limit  int
	cancel context.CancelFunc
}

func (output *scheduleOutput) Write(data []byte) (int, error) {
	if len(data) > output.limit-output.Len() {
		output.cancel()
		return 0, ErrMaterial
	}
	return output.Buffer.Write(data)
}

func runScheduledNative(ctx context.Context, repository int, command string, options ...string) ([]byte, error) {
	if ctx == nil || repository < 0 || repository > 2 || (repository == 0) != (command == "check" || command == "stanza-create") || os.Geteuid() == 0 || CheckMaterial(ClientMaterial, MaterialDirectory, time.Now()) != nil {
		return nil, ErrMaterial
	}
	expected, err := ExpectedNativeDigest()
	if err != nil {
		return nil, ErrMaterial
	}
	file, err := os.Open(NativeExecutable)
	if err != nil {
		return nil, ErrMaterial
	}
	data, err := runtimeBytes(file)
	file.Close()
	if err != nil || sha256.Sum256(data) != expected {
		return nil, ErrMaterial
	}
	limit := 4 * time.Hour
	if command == "info" || command == "check" || command == "stanza-create" {
		limit = 5 * time.Minute
	} else if command != "backup" && command != "verify" {
		return nil, ErrMaterial
	}
	child, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	args := []string{"--config=" + MaterialDirectory + "/pgbackrest.conf", "--stanza=milvago"}
	if repository != 0 {
		args = append(args, "--repo="+strconv.Itoa(repository))
	}
	args = append(append(args, options...), command)
	cmd := exec.CommandContext(child, NativeExecutable, args...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Kill the owned process group on cancellation, including native workers.
	cmd.Cancel = func() error { return unix.Kill(-cmd.Process.Pid, unix.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	stdout := &scheduleOutput{limit: 2 * 1024 * 1024, cancel: cancel}
	stderr := &scheduleOutput{limit: 128 * 1024, cancel: cancel}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if cmd.Run() != nil || child.Err() != nil {
		return nil, ErrMaterial
	}
	return stdout.Bytes(), nil
}

func scheduledBackupInfo(data []byte, work scheduleWork, nonce string, started, finished time.Time) (string, error) {
	if work.Repository < 1 || work.Repository > 2 || (work.Kind != "full" && work.Kind != "diff" && work.Kind != "incr") || len(data) > 2*1024*1024 || !utf8.Valid(data) || !scheduledNonce.MatchString(nonce) || finished.Before(started) || !uniqueScheduleJSON(data) {
		return "", ErrMaterial
	}
	type status struct {
		Code *int `json:"code"`
	}
	type backupInfo struct {
		Type       string            `json:"type"`
		Label      string            `json:"label"`
		Error      *bool             `json:"error"`
		Annotation map[string]string `json:"annotation"`
		Database   struct {
			Repository int `json:"repo-key"`
		} `json:"database"`
		Timestamp struct {
			Start int64 `json:"start"`
			Stop  int64 `json:"stop"`
		} `json:"timestamp"`
	}
	var stanzas []struct {
		Name         string  `json:"name"`
		Cipher       string  `json:"cipher"`
		Status       *status `json:"status"`
		Repositories []struct {
			Key    int     `json:"key"`
			Status *status `json:"status"`
		} `json:"repo"`
		Backups []backupInfo `json:"backup"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if decoder.Decode(&stanzas) != nil || len(stanzas) != 1 {
		return "", ErrMaterial
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return "", ErrMaterial
	}
	s := stanzas[0]
	good := func(s *status) bool { return s != nil && s.Code != nil && *s.Code == 0 }
	if s.Name != "milvago" || s.Cipher != "aes-256-cbc" || !good(s.Status) || len(s.Repositories) != 1 || s.Repositories[0].Key != work.Repository || !good(s.Repositories[0].Status) {
		return "", ErrMaterial
	}
	var match *backupInfo
	for index := range s.Backups {
		b := &s.Backups[index]
		if b.Annotation["milvago-schedule"] == nonce {
			if match != nil {
				return "", ErrMaterial
			}
			match = b
		}
	}
	if match == nil || !scheduledLabel.MatchString(match.Label) || match.Error == nil || *match.Error || match.Database.Repository != work.Repository ||
		(match.Type != work.Kind && match.Type != "full") || match.Timestamp.Start < started.Unix()-5 ||
		match.Timestamp.Stop < match.Timestamp.Start || match.Timestamp.Stop > finished.Unix()+5 {
		return "", ErrMaterial
	}
	ending := map[string]byte{"full": 'F', "diff": 'D', "incr": 'I'}[match.Type]
	if match.Label[len(match.Label)-1] != ending {
		return "", ErrMaterial
	}
	return match.Type, nil
}

func uniqueScheduleJSON(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 32 {
			return false
		}
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		delimiter, compound := token.(json.Delim)
		if !compound {
			return true
		}
		switch delimiter {
		case '{':
			seen := make(map[string]bool)
			for decoder.More() {
				key, err := decoder.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !value(depth + 1) {
					return false
				}
			}
			token, err = decoder.Token()
			return err == nil && token == json.Delim('}')
		case '[':
			for decoder.More() {
				if !value(depth + 1) {
					return false
				}
			}
			token, err = decoder.Token()
			return err == nil && token == json.Delim(']')
		default:
			return false
		}
	}
	if !value(0) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func (nativeScheduleExecutor) Backup(ctx context.Context, work scheduleWork, nonce string) (string, error) {
	if (work.Kind != "full" && work.Kind != "diff" && work.Kind != "incr") || !scheduledNonce.MatchString(nonce) {
		return "", ErrMaterial
	}
	started := time.Now()
	if _, err := runScheduledNative(ctx, work.Repository, "backup", "--type="+work.Kind, "--annotation=milvago-schedule="+nonce); err != nil {
		return "", ErrMaterial
	}
	data, err := runScheduledNative(ctx, work.Repository, "info", "--output=json")
	if err != nil {
		return "", ErrMaterial
	}
	return scheduledBackupInfo(data, work, nonce, started, time.Now())
}

func scheduledFullLabel(data []byte, repository int, fullSlot int64, now time.Time) (string, error) {
	if len(data) > 2*1024*1024 || fullSlot <= 0 || fullSlot > scheduleSlot(now) || fullSlot%21600 != 0 {
		return "", ErrMaterial
	}
	var stanzas []struct {
		Backups []struct {
			Type       string            `json:"type"`
			Label      string            `json:"label"`
			Annotation map[string]string `json:"annotation"`
			Timestamp  struct {
				Start int64 `json:"start"`
			} `json:"timestamp"`
		} `json:"backup"`
	}
	if json.Unmarshal(data, &stanzas) != nil || len(stanzas) != 1 {
		return "", ErrMaterial
	}
	label := ""
	var latest int64
	for _, backup := range stanzas[0].Backups {
		if backup.Type != "full" || backup.Timestamp.Start < fullSlot || !scheduledNonce.MatchString(backup.Annotation["milvago-schedule"]) {
			continue
		}
		work := scheduleWork{Repository: repository, Kind: "full", Slot: fullSlot}
		if _, err := scheduledBackupInfo(data, work, backup.Annotation["milvago-schedule"], time.Unix(fullSlot, 0), now); err != nil {
			return "", ErrMaterial
		}
		if backup.Timestamp.Start > latest {
			label, latest = backup.Label, backup.Timestamp.Start
		}
	}
	if label == "" {
		return "", ErrMaterial
	}
	return label, nil
}

var verifiedBackupLine = regexp.MustCompile(`^  backup: ([0-9]{8}-[0-9]{6}F(?:_[0-9]{8}-[0-9]{6}[DI])?), status: valid, total files checked: ([0-9]+), total valid files: ([0-9]+)$`)

func scheduledVerifyText(data []byte, fullLabel string) error {
	if len(data) > 2*1024*1024 || !utf8.Valid(data) || !scheduledLabel.MatchString(fullLabel) || !strings.HasSuffix(fullLabel, "F") {
		return ErrMaterial
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) < 3 || lines[0] != "stanza: milvago" || lines[1] != "status: ok" {
		return ErrMaterial
	}
	found := false
	for _, line := range lines[2:] {
		if !strings.HasPrefix(line, "  backup:") {
			continue
		}
		match := verifiedBackupLine.FindStringSubmatch(line)
		if match == nil {
			return ErrMaterial
		}
		checked, err := strconv.ParseUint(match[2], 10, 32)
		valid, validErr := strconv.ParseUint(match[3], 10, 32)
		if err != nil || validErr != nil || checked != valid {
			return ErrMaterial
		}
		if match[1] == fullLabel {
			if found || checked == 0 {
				return ErrMaterial
			}
			found = true
		}
	}
	if !found {
		return ErrMaterial
	}
	return nil
}

func (nativeScheduleExecutor) Verify(ctx context.Context, repository int, fullSlot int64) error {
	data, err := runScheduledNative(ctx, repository, "info", "--output=json")
	if err != nil {
		return ErrMaterial
	}
	label, err := scheduledFullLabel(data, repository, fullSlot, time.Now())
	if err != nil {
		return ErrMaterial
	}
	// verify may exit zero on invalid files. Its explicit text status and the
	// checkpoint's actual full backup must both be present, never just exit=0.
	data, err = runScheduledNative(ctx, repository, "verify", "--output=text", "--verbose")
	if err != nil {
		return ErrMaterial
	}
	return scheduledVerifyText(data, label)
}

func initialBackupDatabase(data []byte, repository int, label string) (uint64, error) {
	if repository < 1 || repository > 2 || len(data) > 2*1024*1024 || !utf8.Valid(data) || !uniqueScheduleJSON(data) ||
		!scheduledLabel.MatchString(label) || !strings.HasSuffix(label, "F") {
		return 0, ErrMaterial
	}
	var stanzas []struct {
		Name      string `json:"name"`
		Databases []struct {
			ID         uint32          `json:"id"`
			Repository int             `json:"repo-key"`
			SystemID   json.RawMessage `json:"system-id"`
			Version    string          `json:"version"`
		} `json:"db"`
		Backups []struct {
			Label    string `json:"label"`
			Database struct {
				ID         uint32 `json:"id"`
				Repository int    `json:"repo-key"`
			} `json:"database"`
		} `json:"backup"`
	}
	if json.Unmarshal(data, &stanzas) != nil || len(stanzas) != 1 || stanzas[0].Name != "milvago" ||
		len(stanzas[0].Databases) == 0 || len(stanzas[0].Databases) > 256 {
		return 0, ErrMaterial
	}
	var latestID uint32
	var systemID uint64
	version := ""
	seen := make(map[uint32]bool)
	for _, database := range stanzas[0].Databases {
		value, err := strconv.ParseUint(string(database.SystemID), 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != string(database.SystemID) || database.ID == 0 ||
			database.Repository != repository || seen[database.ID] {
			return 0, ErrMaterial
		}
		seen[database.ID] = true
		if database.ID > latestID {
			latestID, systemID, version = database.ID, value, database.Version
		}
	}
	if version != "18" {
		return 0, ErrMaterial
	}
	found := false
	for _, backup := range stanzas[0].Backups {
		if backup.Label == label {
			if found || backup.Database.ID != latestID || backup.Database.Repository != repository {
				return 0, ErrMaterial
			}
			found = true
		}
	}
	if !found {
		return 0, ErrMaterial
	}
	return systemID, nil
}

func (nativeScheduleExecutor) InspectInitial(ctx context.Context, repository int, fullSlot int64) (initialBackupSnapshot, error) {
	data, err := runScheduledNative(ctx, repository, "info", "--output=json")
	if err != nil {
		return initialBackupSnapshot{}, ErrMaterial
	}
	label, err := scheduledFullLabel(data, repository, fullSlot, time.Now())
	if err != nil {
		return initialBackupSnapshot{}, ErrMaterial
	}
	systemID, err := initialBackupDatabase(data, repository, label)
	if err != nil {
		return initialBackupSnapshot{}, ErrMaterial
	}
	return initialBackupSnapshot{Repository: repository, FullSlot: fullSlot, Label: label, SystemID: systemID}, nil
}

func (executor nativeScheduleExecutor) VerifyInitial(ctx context.Context, expected initialBackupSnapshot) error {
	before, err := executor.InspectInitial(ctx, expected.Repository, expected.FullSlot)
	if err != nil || before != expected {
		return ErrMaterial
	}
	data, err := runScheduledNative(ctx, expected.Repository, "verify", "--output=text", "--verbose")
	if err != nil || scheduledVerifyText(data, expected.Label) != nil {
		return ErrMaterial
	}
	after, err := executor.InspectInitial(ctx, expected.Repository, expected.FullSlot)
	if err != nil || after != expected {
		return ErrMaterial
	}
	return nil
}

func (nativeScheduleExecutor) CheckArchives(ctx context.Context) error {
	// A standby-only check exits zero without switching or archiving WAL. Info
	// confirmations are mandatory; a successful process is not enough evidence.
	data, err := runScheduledNative(ctx, 0, "check", "--log-level-console=info", "--no-log-timestamp")
	if err != nil {
		return err
	}
	return scheduledArchiveCheckText(data)
}

var archiveConfirmationLine = regexp.MustCompile(`^P00[ \t]+INFO: WAL segment ([0-9A-F]{24}) successfully archived to '([^'\r\n]+)' on repo([12])$`)

func scheduledArchiveCheckText(data []byte) error {
	if len(data) > 2*1024*1024 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return ErrMaterial
	}
	var seen [2]bool
	wal := ""
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if strings.Contains(line, "ERROR:") {
			return ErrMaterial
		}
		if !strings.Contains(line, "successfully archived") {
			continue
		}
		match := archiveConfirmationLine.FindStringSubmatch(line)
		if match == nil || strings.HasPrefix(match[1], "00000000") || len(match[2]) > 4096 ||
			!strings.Contains(match[2], "/"+match[1]+"-") {
			return ErrMaterial
		}
		index := int(match[3][0] - '1')
		if seen[index] || (wal != "" && wal != match[1]) {
			return ErrMaterial
		}
		wal, seen[index] = match[1], true
	}
	if !seen[0] || !seen[1] {
		return ErrMaterial
	}
	return nil
}
