//go:build linux

package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func scheduleFixtureTime(t *testing.T, value string) time.Time {
	t.Helper()
	now, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatal(err)
	}
	return now
}

func TestScheduleCalendar(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-08T00:00:00Z") // Sunday
	full := scheduleSlot(now)
	p := repositoryProgress{Full: full, Daily: full, Slot: full, Verified: full}
	cases := []struct {
		name     string
		at       time.Time
		progress repositoryProgress
		kind     string
	}{
		{"initial-full", now, repositoryProgress{}, "full"},
		{"same-slot", now.Add(5 * time.Hour), p, ""},
		{"six-hours", now.Add(6 * time.Hour), p, "incr"},
		{"daily-precedes-incremental", now.Add(30 * time.Hour), p, "diff"},
		{"missed-week", now.Add(12 * 24 * time.Hour), p, "full"},
		{"sunday", now.Add(7 * 24 * time.Hour), p, "full"},
		{"timezone", now.Add(6 * time.Hour).In(time.FixedZone("fixture", -9*3600)), p, "incr"},
		{"verification", now, repositoryProgress{Full: full, Daily: full, Slot: full}, "verify"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			work, due, err := nextScheduleWork(1, item.progress, item.at)
			if err != nil || due != (item.kind != "") || work.Kind != item.kind {
				t.Fatalf("%+v %v %v", work, due, err)
			}
		})
	}
	for _, hours := range []int{0, 6, 12, 18} {
		for day := 0; day < 14; day++ {
			at := now.Add(time.Duration(day*24+hours) * time.Hour)
			prior := scheduleSlot(at.Add(-time.Second))
			start := time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
			week := start.AddDate(0, 0, -int(start.Weekday())).Unix()
			state := repositoryProgress{Full: week, Daily: start.Unix(), Slot: prior, Verified: week}
			if hours == 0 {
				state.Daily = prior
				if at.Weekday() == time.Sunday {
					state.Full = week - 7*86400
					state.Verified = state.Full
				}
			}
			work, due, err := nextScheduleWork(2, state, at)
			want := "incr"
			if hours == 0 {
				want = "diff"
				if at.Weekday() == time.Sunday {
					want = "full"
				}
			}
			if err != nil || !due || work.Kind != want {
				t.Fatalf("calendar %v: %+v %v", at, work, err)
			}
		}
	}
}

type fixtureScheduleExecutor struct {
	work           []scheduleWork
	failRepository int
	actualType     string
	before         func()
}

func (fixture *fixtureScheduleExecutor) Backup(ctx context.Context, work scheduleWork, nonce string) (string, error) {
	if ctx.Err() != nil || !scheduledNonce.MatchString(nonce) {
		return "", ErrMaterial
	}
	fixture.work = append(fixture.work, work)
	if fixture.before != nil {
		fixture.before()
	}
	if work.Repository == fixture.failRepository {
		return "", ErrMaterial
	}
	if fixture.actualType != "" {
		return fixture.actualType, nil
	}
	return work.Kind, nil
}

func (fixture *fixtureScheduleExecutor) Verify(ctx context.Context, repository int, fullSlot int64) error {
	fixture.work = append(fixture.work, scheduleWork{Repository: repository, Kind: "verify"})
	if fixture.before != nil {
		fixture.before()
	}
	if ctx.Err() != nil || repository == fixture.failRepository {
		return ErrMaterial
	}
	return nil
}

func readFixtureProgress(t *testing.T, path string, now time.Time) scheduleProgress {
	t.Helper()
	root, lock, p, err := openSchedule(path, now)
	if err != nil {
		t.Fatal(err)
	}
	lock.Close()
	root.Close()
	return p
}

func TestScheduleFailureRetryAndRestart(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	clock := func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "state")
	fixture := &fixtureScheduleExecutor{failRepository: 1}
	if err := runScheduleCycle(context.Background(), path, clock, fixture); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatal(err)
	}
	p := readFixtureProgress(t, path, now)
	if p.Repositories[0].Slot != 0 || p.Repositories[0].Failures != 1 || p.Repositories[1].Full != scheduleSlot(now) || p.Repositories[1].Verified != 0 {
		t.Fatalf("%+v", p)
	}
	fixture.work = nil
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.work) != 1 || fixture.work[0].Repository != 2 || fixture.work[0].Kind != "verify" {
		t.Fatalf("%+v", fixture.work)
	}
	now = now.Add(time.Minute)
	fixture.failRepository = 0
	fixture.work = nil
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.work) != 1 || fixture.work[0].Repository != 1 || fixture.work[0].Kind != "full" {
		t.Fatalf("%+v", fixture.work)
	}
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
		t.Fatal(err)
	}
	p = readFixtureProgress(t, path, now)
	for _, repo := range p.Repositories {
		if repo.Full == 0 || repo.Full != repo.Verified || repo.Failures != 0 {
			t.Fatalf("%+v", repo)
		}
	}
	fixture.work = nil
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil || len(fixture.work) != 0 {
		t.Fatalf("%+v %v", fixture.work, err)
	}
	now = now.Add(24 * time.Hour)
	fixture.actualType = "full"
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
		t.Fatal(err)
	}
	for _, repo := range readFixtureProgress(t, path, now).Repositories {
		if repo.Full != scheduleSlot(now) || repo.Verified >= repo.Full {
			t.Fatalf("%+v", repo)
		}
	}
}

func TestScheduleCrashAndExclusiveLease(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	path := filepath.Join(t.TempDir(), "state")
	clock := func() time.Time { return now }
	fixture := &fixtureScheduleExecutor{before: func() { panic("fixture-native-success-before-checkpoint") }}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("crash not exercised")
			}
		}()
		_ = runScheduleCycle(context.Background(), path, clock, fixture)
	}()
	p := readFixtureProgress(t, path, now)
	if p.Repositories[0].Slot != 0 || p.Repositories[0].Attempt != now.Unix() {
		t.Fatalf("%+v", p)
	}
	fixture.before = func() {
		other := &fixtureScheduleExecutor{}
		if err := runScheduleCycle(context.Background(), path, clock, other); err == nil || len(other.work) != 0 {
			t.Error("concurrent worker accepted")
		}
	}
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.work) != 3 {
		t.Fatalf("unexpected replay %+v", fixture.work)
	}
}

func TestScheduleHostileState(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	base := scheduleProgress{Version: 1}
	canonical, _ := json.Marshal(base)
	for name, data := range map[string][]byte{
		"image": []byte("image/png"), "duplicate": bytes.Replace(canonical, []byte(`"version":1`), []byte(`"version":2,"version":1`), 1),
		"unknown": bytes.Replace(canonical, []byte(`"version":1`), []byte(`"unknown":0,"version":1`), 1),
		"missing": []byte(`{"version":1,"repositories":[]}`), "null": []byte("null"),
		"trailing": append(append([]byte{}, canonical...), []byte("{}")...), "oversized": bytes.Repeat([]byte("x"), 4097),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, scheduleFile), data, 0600); err != nil {
				t.Fatal(err)
			}
			fixture := &fixtureScheduleExecutor{}
			if err := runScheduleCycle(context.Background(), path, func() time.Time { return now }, fixture); err == nil || len(fixture.work) != 0 {
				t.Fatal("bad state accepted")
			}
		})
	}
	for _, name := range []string{"symlink", "hardlink", "fifo", "mode", "pending-link", "root-link"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			path := filepath.Join(parent, "state")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(parent, "outside")
			if err := os.WriteFile(outside, []byte("fixture-outside"), 0600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(path, scheduleFile)
			var err error
			switch name {
			case "symlink":
				err = os.Symlink(outside, target)
			case "hardlink":
				err = os.Link(outside, target)
			case "fifo":
				err = unix.Mkfifo(target, 0600)
			case "mode":
				err = os.WriteFile(target, canonical, 0644)
			case "pending-link":
				err = os.Symlink(outside, filepath.Join(path, schedulePending))
			case "root-link":
				link := filepath.Join(parent, "linked")
				err = os.Symlink(path, link)
				path = link
			}
			if err != nil {
				t.Fatal(err)
			}
			fixture := &fixtureScheduleExecutor{}
			if err := runScheduleCycle(context.Background(), path, func() time.Time { return now }, fixture); err == nil || len(fixture.work) != 0 {
				t.Fatal("unsafe filesystem accepted")
			}
			data, err := os.ReadFile(outside)
			if err != nil || string(data) != "fixture-outside" {
				t.Fatal("outside changed")
			}
		})
	}
}

func TestScheduleInvalidClocksAndBackoff(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	for _, p := range []repositoryProgress{
		{Full: scheduleSlot(now) + 21600}, {Full: 1}, {Daily: 1}, {Slot: -1}, {Attempt: now.Unix() + 1},
		{Failures: 1}, {Verified: scheduleSlot(now)}, {Full: scheduleSlot(now)},
	} {
		if _, _, err := nextScheduleWork(1, p, now); err == nil {
			t.Fatalf("bad progress %+v", p)
		}
	}
	for _, repository := range []int{-1, 0, 3} {
		if _, _, err := nextScheduleWork(repository, repositoryProgress{}, now); err == nil {
			t.Fatal(repository)
		}
	}
	for _, at := range []time.Time{{}, now.AddDate(500, 0, 0)} {
		if _, _, err := nextScheduleWork(1, repositoryProgress{}, at); err == nil {
			t.Fatal(at)
		}
	}
	for failures, want := range map[uint32]int64{1: 60, 2: 120, 3: 240, 4: 480, 5: 900, ^uint32(0): 900} {
		p := repositoryProgress{Attempt: now.Unix(), Failures: failures}
		if _, due, err := nextScheduleWork(1, p, now.Add(time.Duration(want-1)*time.Second)); err != nil || due {
			t.Fatal("early retry", failures, err)
		}
		if _, due, err := nextScheduleWork(1, p, now.Add(time.Duration(want)*time.Second)); err != nil || !due {
			t.Fatal("missing retry", failures, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fixture := &fixtureScheduleExecutor{}
	if err := runScheduleCycle(ctx, filepath.Join(t.TempDir(), "state"), func() time.Time { return now }, fixture); !errors.Is(err, context.Canceled) || len(fixture.work) != 0 {
		t.Fatal(err)
	}
	if err := RunBackupSchedule(nil); err == nil {
		t.Fatal("nil context")
	}
}

func TestScheduleNativeEvidence(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	nonce := strings.Repeat("a", 32)
	data := []byte(`[{"name":"milvago","cipher":"aes-256-cbc","status":{"code":0},"repo":[{"key":2,"status":{"code":0}}],"backup":[{"type":"incr","label":"20261108-000000F_20261111-073000I","error":false,"database":{"repo-key":2},"timestamp":{"start":1794382200,"stop":1794382201},"annotation":{"milvago-schedule":"` + nonce + `"}}]}]`)
	// Fixture timestamps follow the test clock rather than the host clock.
	data = bytes.ReplaceAll(data, []byte("1794382200"), []byte(timeString(now.Unix())))
	data = bytes.ReplaceAll(data, []byte("1794382201"), []byte(timeString(now.Unix()+1)))
	work := scheduleWork{Repository: 2, Kind: "incr", Slot: scheduleSlot(now)}
	if kind, err := scheduledBackupInfo(data, work, nonce, now, now.Add(time.Second)); err != nil || kind != "incr" {
		t.Fatalf("%s %v", kind, err)
	}
	cases := map[string][]byte{
		"exit-zero-error":   bytes.Replace(data, []byte(`"code":0`), []byte(`"code":2`), 1),
		"missing-code":      bytes.Replace(data, []byte(`"code":0`), []byte(`"other":0`), 1),
		"duplicate-code":    bytes.Replace(data, []byte(`"code":0`), []byte(`"code":2,"code":0`), 1),
		"wrong-repo":        bytes.Replace(data, []byte(`"key":2`), []byte(`"key":1`), 1),
		"wrong-backup-repo": bytes.Replace(data, []byte(`"repo-key":2`), []byte(`"repo-key":1`), 1),
		"checksum-error":    bytes.Replace(data, []byte(`"error":false`), []byte(`"error":true`), 1),
		"unknown-checksum":  bytes.Replace(data, []byte(`"error":false,`), nil, 1),
		"wrong-nonce":       bytes.ReplaceAll(data, []byte(nonce), []byte(strings.Repeat("b", 32))),
		"wrong-stanza":      bytes.Replace(data, []byte(`"name":"milvago"`), []byte(`"name":"other"`), 1),
		"wrong-cipher":      bytes.Replace(data, []byte(`"aes-256-cbc"`), []byte(`"none"`), 1),
		"wrong-type":        bytes.Replace(data, []byte(`"type":"incr"`), []byte(`"type":"diff"`), 1),
		"future-stop":       bytes.Replace(data, []byte(timeString(now.Unix()+1)), []byte(timeString(now.Unix()+60)), 1),
		"old-backup":        bytes.Replace(data, []byte(timeString(now.Unix())), []byte(timeString(now.Unix()-60)), 1),
		"trailing":          append(append([]byte{}, data...), []byte("{}")...), "image": []byte("image/png"),
		"utf8": append(append([]byte{}, data...), 255), "oversized": bytes.Repeat([]byte(" "), 2*1024*1024+1),
		"deep": []byte(strings.Repeat("[", 34) + strings.Repeat("]", 34)),
	}
	for name, hostile := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := scheduledBackupInfo(hostile, work, nonce, now, now.Add(time.Second)); err == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	full := bytes.Replace(data, []byte(`"type":"incr"`), []byte(`"type":"full"`), 1)
	if _, err := scheduledBackupInfo(full, work, nonce, now, now.Add(time.Second)); err == nil {
		t.Fatal("type and label mismatch accepted")
	}
	full = bytes.Replace(full, []byte("20261108-000000F_20261111-073000I"), []byte("20261111-073000F"), 1)
	if kind, err := scheduledBackupInfo(full, work, nonce, now, now.Add(time.Second)); err != nil || kind != "full" {
		t.Fatal("full fallback rejected", err)
	}
}

func timeString(value int64) string { return strconv.FormatInt(value, 10) }

type fixtureInitialBackupExecutor struct {
	calls       []string
	checks      int
	failAt      string
	badSnapshot string
	before      func(string)
}

func (fixture *fixtureInitialBackupExecutor) call(ctx context.Context, phase string) error {
	fixture.calls = append(fixture.calls, phase)
	if fixture.before != nil {
		fixture.before(phase)
	}
	if ctx.Err() != nil || phase == fixture.failAt {
		return ErrMaterial
	}
	return nil
}

func (fixture *fixtureInitialBackupExecutor) CheckArchives(ctx context.Context) error {
	fixture.checks++
	return fixture.call(ctx, "check-"+strconv.Itoa(fixture.checks))
}

func (fixture *fixtureInitialBackupExecutor) InspectInitial(ctx context.Context, repository int, slot int64) (initialBackupSnapshot, error) {
	if err := fixture.call(ctx, "inspect-"+strconv.Itoa(repository)); err != nil {
		return initialBackupSnapshot{}, err
	}
	snapshot := initialBackupSnapshot{Repository: repository, FullSlot: slot,
		Label: "20261108-00000" + strconv.Itoa(repository) + "F", SystemID: 42001}
	switch fixture.badSnapshot {
	case "repository":
		snapshot.Repository = 0
	case "slot":
		snapshot.FullSlot = 0
	case "label":
		snapshot.Label = ""
	case "incremental":
		snapshot.Label = "20261108-000000F_20261111-060000I"
	case "system":
		snapshot.SystemID = 0
	case "different-clusters":
		snapshot.SystemID += uint64(repository)
	}
	return snapshot, nil
}

func (fixture *fixtureInitialBackupExecutor) VerifyInitial(ctx context.Context, snapshot initialBackupSnapshot) error {
	return fixture.call(ctx, "verify-"+strconv.Itoa(snapshot.Repository))
}

func TestInitialBackupCheckInspectsBothBeforeReadingFiles(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	fixture := &fixtureInitialBackupExecutor{}
	if err := checkInitialBackups(context.Background(), func() time.Time { return now }, fixture); err != nil {
		t.Fatal(err)
	}
	if strings.Join(fixture.calls, ",") != "check-1,inspect-1,inspect-2,verify-1,verify-2,check-2" {
		t.Fatalf("missing independent native evidence: %v", fixture.calls)
	}
}

func TestInitialBackupCheckFailsClosedAtEveryPhase(t *testing.T) {
	at := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	for index, phase := range []string{"check-1", "inspect-1", "inspect-2", "verify-1", "verify-2", "check-2"} {
		t.Run(phase, func(t *testing.T) {
			fixture := &fixtureInitialBackupExecutor{failAt: phase}
			if err := checkInitialBackups(context.Background(), func() time.Time { return at }, fixture); err == nil || len(fixture.calls) != index+1 {
				t.Fatalf("failed evidence admitted or later commands ran: %v %v", fixture.calls, err)
			}
		})
	}
	for _, kind := range []string{"repository", "slot", "label", "incremental", "system", "different-clusters"} {
		t.Run(kind, func(t *testing.T) {
			fixture := &fixtureInitialBackupExecutor{badSnapshot: kind}
			if err := checkInitialBackups(context.Background(), func() time.Time { return at }, fixture); err == nil {
				t.Fatal("invalid physical backup identity admitted")
			}
			for _, phase := range fixture.calls {
				if strings.HasPrefix(phase, "verify-") {
					t.Fatal("read files before both repositories and cluster identities were usable")
				}
			}
		})
	}
	for _, kind := range []string{"cancelled", "cancel-during-inspect", "clock-backwards", "clock-jump"} {
		t.Run(kind, func(t *testing.T) {
			now := at
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fixture := &fixtureInitialBackupExecutor{}
			fixture.before = func(phase string) {
				if phase == "inspect-1" && kind == "cancel-during-inspect" {
					cancel()
				}
				if phase == "check-1" && kind == "clock-backwards" {
					now = now.Add(-time.Second)
				}
				if phase == "check-1" && kind == "clock-jump" {
					now = now.Add(13 * time.Hour)
				}
			}
			if kind == "cancelled" {
				cancel()
			}
			if err := checkInitialBackups(ctx, func() time.Time { return now }, fixture); err == nil {
				t.Fatal("invalid observation interval admitted")
			}
			if len(fixture.calls) > 2 {
				t.Fatalf("continued after cancellation/clock change: %v", fixture.calls)
			}
		})
	}
	if checkInitialBackups(nil, func() time.Time { return at }, &fixtureInitialBackupExecutor{}) == nil ||
		checkInitialBackups(context.Background(), nil, &fixtureInitialBackupExecutor{}) == nil ||
		checkInitialBackups(context.Background(), func() time.Time { return time.Time{} }, &fixtureInitialBackupExecutor{}) == nil ||
		checkInitialBackups(context.Background(), func() time.Time { return at }, nil) == nil {
		t.Fatal("missing inputs accepted")
	}
}

func TestInitialBackupDatabaseMatchesLatestNativeHistory(t *testing.T) {
	label := "20261111-060000F"
	data := []byte(`[{"name":"milvago","db":[{"id":1,"repo-key":1,"version":"17","system-id":41001},{"id":2,"repo-key":1,"version":"18","system-id":18446744073709551615}],"backup":[{"label":"` + label + `","database":{"id":2,"repo-key":1}}]}]`)
	if systemID, err := initialBackupDatabase(data, 1, label); err != nil || systemID != ^uint64(0) {
		t.Fatal("lost precision in native PostgreSQL system identifier", systemID, err)
	}
	cases := map[string][]byte{
		"older-database":            bytes.Replace(data, []byte(`"database":{"id":2`), []byte(`"database":{"id":1`), 1),
		"duplicate-database":        bytes.Replace(data, []byte(`"id":2`), []byte(`"id":1`), 1),
		"wrong-backup-repository":   bytes.Replace(data, []byte(`"database":{"id":2,"repo-key":1}`), []byte(`"database":{"id":2,"repo-key":2}`), 1),
		"wrong-database-repository": bytes.Replace(data, []byte(`"id":2,"repo-key":1`), []byte(`"id":2,"repo-key":2`), 1),
		"missing-history":           bytes.Replace(data, []byte(`"db":`), []byte(`"other":`), 1),
		"wrong-version":             bytes.Replace(data, []byte(`"version":"18"`), []byte(`"version":"17"`), 1),
		"wrong-stanza":              bytes.Replace(data, []byte(`"milvago"`), []byte(`"other"`), 1),
		"duplicate-field":           bytes.Replace(data, []byte(`"system-id":18446744073709551615`), []byte(`"system-id":1,"system-id":18446744073709551615`), 1),
		"missing-backup":            bytes.Replace(data, []byte(label), []byte("20261110-060000F"), 1),
		"nul":                       []byte("\x00"), "image": []byte("image/png"), "utf8": append(append([]byte{}, data...), 255),
		"oversized": bytes.Repeat([]byte(" "), 2*1024*1024+1),
	}
	for _, value := range []string{"0", "null", "false", "1.5", "1e3", "-1", `"18446744073709551615"`, "18446744073709551616"} {
		cases["system-id-"+value] = bytes.Replace(data, []byte("18446744073709551615"), []byte(value), 1)
	}
	for kind, input := range cases {
		t.Run(kind, func(t *testing.T) {
			if _, err := initialBackupDatabase(input, 1, label); err == nil {
				t.Fatal("unrelated or malformed backup database admitted")
			}
		})
	}
	for _, repository := range []int{-1, 0, 2, 3} {
		if _, err := initialBackupDatabase(data, repository, label); err == nil {
			t.Fatal("wrong repository accepted")
		}
	}
	for _, invalid := range []string{"", "image/png", "20261111-060000F_20261111-120000I"} {
		if _, err := initialBackupDatabase(data, 1, invalid); err == nil {
			t.Fatal("wrong label accepted")
		}
	}
}

func TestInitialArchiveCheckRequiresSameWalOnBothRepositories(t *testing.T) {
	wal := "000000010000000000000005"
	line := func(repository string, segment string) string {
		return "P00   INFO: WAL segment " + segment + " successfully archived to '/var/lib/pgbackrest/milvago/archive/milvago/18-1/" +
			segment[:16] + "/" + segment + "-" + strings.Repeat("a", 40) + ".zst' on repo" + repository + "\n"
	}
	first, second := line("1", wal), line("2", wal)
	valid := []byte("P00   INFO: check command begin 2.60.0\n" + first + second + "P00   INFO: check command end: completed successfully\n")
	if err := scheduledArchiveCheckText(valid); err != nil {
		t.Fatal("valid primary confirmations rejected", err)
	}
	if err := scheduledArchiveCheckText([]byte(second + first)); err != nil {
		t.Fatal("repository order mattered", err)
	}
	// A combined topology may inspect a standby as well, provided it actually
	// switches on a primary and confirms the same fresh WAL in both repositories.
	standby := "P00   INFO: switch wal not performed because this is a standby\n"
	if err := scheduledArchiveCheckText(append([]byte(standby), valid...)); err != nil {
		t.Fatal("actual primary evidence suppressed by an informational standby line", err)
	}
	cases := map[string][]byte{
		"zero-exit-standby":      []byte(standby + "P00   INFO: check command end: completed successfully\n"),
		"one-repository":         []byte(first),
		"duplicate-repository":   []byte(first + first),
		"different-segments":     []byte(first + line("2", "000000010000000000000006")),
		"wrong-file":             []byte(first + strings.Replace(second, "/"+wal+"-", "/000000010000000000000006-", 1)),
		"third-repository":       []byte(first + second + line("3", wal)),
		"zero-timeline":          []byte(line("1", "000000000000000000000005") + line("2", "000000000000000000000005")),
		"truncated-confirmation": []byte(first + "P00   INFO: WAL successfully archived\n"),
		"timestamp-not-disabled": []byte(first + "2026-11-11 07:00:00 " + second),
		"wrong-process":          []byte(first + strings.Replace(second, "P00", "P01", 1)),
		"quote-in-path":          []byte(first + strings.Replace(second, ".zst'", ".zst'injected'", 1)),
		"native-error":           append(append([]byte{}, valid...), []byte("P00  ERROR: failed\n")...),
		"nul":                    append(append([]byte{}, valid...), 0),
		"utf8":                   append(append([]byte{}, valid...), 255),
		"media":                  []byte("image/png"),
		"oversized":              bytes.Repeat([]byte(" "), 2*1024*1024+1),
	}
	for kind, input := range cases {
		t.Run(kind, func(t *testing.T) {
			if err := scheduledArchiveCheckText(input); err == nil {
				t.Fatal("missing or ambiguous WAL acknowledgement admitted")
			}
		})
	}
}

func TestScheduleTwoWeeksAndInterruptedStaging(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-08T00:00:00Z")
	path := filepath.Join(t.TempDir(), "state")
	fixture := &fixtureScheduleExecutor{}
	clock := func() time.Time { return now }
	for slot := 0; slot < 56; slot++ {
		if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
			t.Fatal(err)
		}
		if slot == 0 {
			if err := os.WriteFile(filepath.Join(path, schedulePending), []byte("interrupted-private-write"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
			t.Fatal(err)
		}
		now = now.Add(6 * time.Hour)
	}
	for repository := 1; repository <= 2; repository++ {
		counts := map[string]int{}
		for _, work := range fixture.work {
			if work.Repository == repository {
				counts[work.Kind]++
			}
		}
		if counts["full"] != 2 || counts["diff"] != 12 || counts["incr"] != 42 || counts["verify"] != 2 {
			t.Fatalf("%+v", counts)
		}
	}
}

func TestScheduleFailedVerificationAndClockRollback(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	path := filepath.Join(t.TempDir(), "state")
	clock := func() time.Time { return now }
	fixture := &fixtureScheduleExecutor{}
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err != nil {
		t.Fatal(err)
	}
	fixture.failRepository = 1
	if err := runScheduleCycle(context.Background(), path, clock, fixture); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatal(err)
	}
	p := readFixtureProgress(t, path, now)
	if p.Repositories[0].Verified != 0 || p.Repositories[0].Failures != 1 || p.Repositories[1].Verified == 0 {
		t.Fatalf("%+v", p)
	}
	now = now.Add(24 * time.Hour)
	fixture.failRepository = 0
	fixture.actualType = "invalid-returned-type"
	if err := runScheduleCycle(context.Background(), path, clock, fixture); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatal(err)
	}
	if p := readFixtureProgress(t, path, now); p.Repositories[1].Slot == scheduleSlot(now) {
		t.Fatal("invalid result advanced progress")
	}
	now = now.Add(24 * time.Hour)
	fixture.actualType = ""
	fixture.before = func() { now = now.Add(-time.Second) }
	if err := runScheduleCycle(context.Background(), path, clock, fixture); err == nil {
		t.Fatal("clock rollback accepted")
	}
}

func TestScheduleNativeVerificationEvidence(t *testing.T) {
	label := "20261111-073000F"
	valid := []byte("stanza: milvago\nstatus: ok\n  archiveId: 18-1, total WAL checked: 3, total valid WAL: 3\n  backup: " + label + ", status: valid, total files checked: 1040, total valid files: 1040\n")
	if err := scheduledVerifyText(valid, label); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"exit-zero-invalid": bytes.Replace(valid, []byte("status: ok"), []byte("status: error"), 1),
		"missing-full":      bytes.Replace(valid, []byte(label), []byte("20261110-073000F"), 1),
		"no-backups":        []byte("stanza: milvago\nstatus: ok\n  backup: none found\n"),
		"no-manifest":       bytes.Replace(valid, []byte("status: valid"), []byte("status: manifest missing"), 1),
		"in-progress":       bytes.Replace(valid, []byte("status: valid"), []byte("status: in-progress"), 1),
		"invalid-backup":    bytes.Replace(valid, []byte("status: valid"), []byte("status: invalid"), 1),
		"different-totals":  bytes.Replace(valid, []byte("total valid files: 1040"), []byte("total valid files: 1039"), 1),
		"nothing-checked":   bytes.ReplaceAll(valid, []byte("1040"), []byte("0")),
		"overflow":          bytes.ReplaceAll(valid, []byte("1040"), []byte("99999999999999999999")),
		"wrong-stanza":      bytes.Replace(valid, []byte("stanza: milvago"), []byte("stanza: other"), 1),
		"image":             []byte("image/png"), "empty": nil, "utf8": append(append([]byte{}, valid...), 255),
		"oversized":      bytes.Repeat([]byte(" "), 2*1024*1024+1),
		"duplicate-full": append(append([]byte{}, valid...), []byte("  backup: "+label+", status: valid, total files checked: 1040, total valid files: 1040\n")...),
	} {
		t.Run(name, func(t *testing.T) {
			if scheduledVerifyText(data, label) == nil {
				t.Fatal("invalid verification accepted")
			}
		})
	}
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	nonce := strings.Repeat("a", 32)
	data := []byte(`[{"name":"milvago","cipher":"aes-256-cbc","status":{"code":0},"repo":[{"key":1,"status":{"code":0}}],"backup":[{"type":"full","label":"` + label + `","error":false,"database":{"repo-key":1},"timestamp":{"start":` + timeString(now.Unix()) + `,"stop":` + timeString(now.Unix()+1) + `},"annotation":{"milvago-schedule":"` + nonce + `"}}]}]`)
	fullSlot := scheduleSlot(now)
	if got, err := scheduledFullLabel(data, 1, fullSlot, now.Add(time.Second)); err != nil || got != label {
		t.Fatal(got, err)
	}
	for _, input := range [][]byte{
		bytes.Replace(data, []byte(nonce), []byte("not-scheduled"), 1),
		bytes.Replace(data, []byte(timeString(now.Unix())), []byte(timeString(fullSlot-60)), 1),
		bytes.Replace(data, []byte(`"error":false`), []byte(`"error":true`), 1),
	} {
		if _, err := scheduledFullLabel(input, 1, fullSlot, now.Add(time.Second)); err == nil {
			t.Fatal("wrong full evidence accepted")
		}
	}
	cancelled := false
	output := &scheduleOutput{limit: 4, cancel: func() { cancelled = true }}
	if n, err := output.Write([]byte("1234")); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := output.Write([]byte("5")); n != 0 || err == nil || !cancelled || output.String() != "1234" {
		t.Fatal("output bound not enforced")
	}
}

type shortScheduleWriter struct{}

func (shortScheduleWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestScheduleMetrics(t *testing.T) {
	now := scheduleFixtureTime(t, "2026-11-11T07:30:00Z")
	path := filepath.Join(t.TempDir(), "state")
	var output bytes.Buffer
	if err := writeScheduleMetrics(&output, path, now); err == nil || output.Len() != 0 {
		t.Fatal("missing state appeared healthy")
	}
	root, lock, p, err := openSchedule(path, now)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	defer lock.Close()
	p.Repositories[0] = repositoryProgress{Attempt: now.Unix(), Failures: 2}
	slot := scheduleSlot(now)
	p.Repositories[1] = repositoryProgress{Full: slot, Daily: slot, Slot: slot, Verified: slot, Attempt: now.Unix()}
	if writeSchedule(root, p, now) != nil {
		t.Fatal("checkpoint write")
	}
	// Reading must not wait for this still-held exclusive backup lease.
	if err := writeScheduleMetrics(&output, path, now); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, line := range []string{
		`milvago_backup_schedule_full_slot_seconds{repository="1"} 0`,
		`milvago_backup_schedule_consecutive_failures{repository="1"} 2`,
		`milvago_backup_schedule_work_due{repository="1"} 1`,
		`milvago_backup_schedule_work_due{repository="2"} 0`,
		`milvago_backup_schedule_verified_full_slot_seconds{repository="2"} ` + timeString(slot),
	} {
		if !strings.Contains(text, line+"\n") {
			t.Fatal("missing metric", line)
		}
	}
	if strings.Count(text, "# TYPE ") != 7 || strings.Count(text, `{repository=`) != 14 || strings.Contains(text, "healthy") {
		t.Fatal(text)
	}
	if writeScheduleMetrics(shortScheduleWriter{}, path, now) == nil || writeScheduleMetrics(nil, path, now) == nil {
		t.Fatal("invalid writer accepted")
	}
	for _, hostile := range [][]byte{[]byte("image/png"), []byte("{}"), bytes.Repeat([]byte("x"), 4097)} {
		if os.WriteFile(filepath.Join(path, scheduleFile), hostile, 0600) != nil {
			t.Fatal("hostile fixture write")
		}
		output.Reset()
		if err := writeScheduleMetrics(&output, path, now); err == nil || output.Len() != 0 {
			t.Fatal("malformed state leaked metrics")
		}
	}
}
