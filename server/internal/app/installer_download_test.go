package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/rpmpack"
)

func TestInstallerArchiveBoundaries(t *testing.T) {
	for _, test := range []struct {
		name string
		kind byte
		ok   bool
	}{
		{"agent", tar.TypeReg, true}, {"extension/manifest.json", tar.TypeReg, true},
		{"../outside", tar.TypeReg, false}, {"/outside", tar.TypeReg, false}, {"nested/../../outside", tar.TypeReg, false},
		{"agent", tar.TypeSymlink, false}, {"agent", tar.TypeLink, false}, {"C:\\outside", tar.TypeReg, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			source := filepath.Join(directory, "payload.tar.gz")
			file, err := os.Create(source)
			if err != nil {
				t.Fatal(err)
			}
			compressed := gzip.NewWriter(file)
			archive := tar.NewWriter(compressed)
			header := &tar.Header{Name: test.name, Typeflag: test.kind, Mode: 0755}
			if test.kind == tar.TypeReg {
				header.Size = 4
			} else {
				header.Linkname = "outside"
			}
			if err = archive.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if test.kind == tar.TypeReg {
				archive.Write([]byte("test"))
			}
			archive.Close()
			compressed.Close()
			file.Close()
			target := filepath.Join(directory, "target")
			os.Mkdir(target, 0700)
			err = extractInstallerPayload(source, target)
			if (err == nil) != test.ok {
				t.Fatalf("allowed=%v error=%v", test.ok, err)
			}
			if _, err = os.Stat(filepath.Join(directory, "outside")); !os.IsNotExist(err) {
				t.Fatal("archive escaped destination")
			}
		})
	}
}

func exitStderr(err error) string {
	if exit, ok := err.(*exec.ExitError); ok {
		return string(exit.Stderr)
	}
	return ""
}

func writePayloadELF(t *testing.T, directory, name string, machine byte, executable bool) {
	t.Helper()
	mode := os.FileMode(0644)
	if executable {
		mode = 0755
	}
	header := make([]byte, 20)
	copy(header, "\x7fELF")
	header[4], header[5], header[18], header[19] = 2, 1, machine, 0
	if err := os.WriteFile(filepath.Join(directory, name), header, mode); err != nil {
		t.Fatal(err)
	}
}
func writeValidInstallerPayload(t *testing.T, directory, edition string) {
	t.Helper()
	agent := "milvago-browser-agent"
	if edition == "commercial" {
		agent = "milvago-commercial-bridge"
	}
	writePayloadELF(t, directory, agent, 0x3e, true)
	writePayloadELF(t, directory, "milvago-updater", 0x3e, true)
	if edition == "commercial" {
		writePayloadELF(t, directory, "milvago-model-filter", 0x3e, true)
		writePayloadELF(t, directory, "milvago-collector", 0x3e, true)
		if err := os.Mkdir(filepath.Join(directory, "selinux"), 0755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"register-model-filter.sh", "selinux/milvago_filter.te", "selinux/milvago_filter.fc"} {
			if err := os.WriteFile(filepath.Join(directory, filepath.FromSlash(name)), []byte("fixture"), 0755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(directory, "agent-session.sh"), []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "extension-id.txt"), []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"), 0644); err != nil {
		t.Fatal(err)
	}
	id := "browser-community@milvago.app"
	if edition == "commercial" {
		id = "browser-enterprise@milvago.app"
	}
	if err := os.WriteFile(filepath.Join(directory, "extension-firefox-id.txt"), []byte(id+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

}
func TestInstallerPayloadValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable mode validation requires a Unix filesystem")
	}

	for _, edition := range []string{"community", "commercial"} {
		t.Run(edition, func(t *testing.T) {

			directory := t.TempDir()
			writeValidInstallerPayload(t, directory, edition)
			if err := validateInstallerPayload(directory, edition); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, edition := range []string{"community", "commercial"} {
		t.Run("firefox-"+edition, func(t *testing.T) {
			dir := t.TempDir()
			writeValidInstallerPayload(t, dir, edition)
			file := filepath.Join(dir, "extension-firefox-id.txt")
			id, _ := installerFirefoxID(edition)
			other := "browser-community@milvago.app"
			if edition == "community" {
				other = "browser-enterprise@milvago.app"
			}
			for _, bad := range []string{"", other, id + "\x00", id + strings.Repeat(" ", 129), "browser-other@milvago.app", id + "\n" + id} {
				if err := os.WriteFile(file, []byte(bad), 0644); err != nil {
					t.Fatal(err)
				}
				if validateInstallerPayload(dir, edition) == nil {
					t.Fatal("invalid Firefox identity accepted")
				}
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			if validateInstallerPayload(dir, edition) == nil {
				t.Fatal("missing Firefox identity accepted")
			}
			if err := os.Symlink("extension-id.txt", file); err != nil {
				t.Fatal(err)
			}
			if validateInstallerPayload(dir, edition) == nil {
				t.Fatal("linked Firefox identity accepted")
			}
		})
	}
	for _, test := range []struct {
		name   string
		mutate func(*testing.T, string)
	}{
		{"missing agent", func(t *testing.T, directory string) {
			if err := os.Remove(filepath.Join(directory, "milvago-browser-agent")); err != nil {
				t.Fatal(err)
			}
		}},
		{"non executable updater", func(t *testing.T, directory string) {
			if err := os.Chmod(filepath.Join(directory, "milvago-updater"), 0644); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong executable format", func(t *testing.T, directory string) {
			writePayloadELF(t, directory, "milvago-browser-agent", 0x28, true)
		}},
		{"non executable session", func(t *testing.T, directory string) {
			if err := os.Chmod(filepath.Join(directory, "agent-session.sh"), 0644); err != nil {
				t.Fatal(err)
			}
		}},
		{"invalid extension identity", func(t *testing.T, directory string) {
			if err := os.WriteFile(filepath.Join(directory, "extension-id.txt"), []byte("invalid\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {

			directory := t.TempDir()
			writeValidInstallerPayload(t, directory, "community")
			test.mutate(t, directory)
			if err := validateInstallerPayload(directory, "community"); err == nil {
				t.Fatal("invalid payload accepted")
			}
		})
	}
}

func TestRPMDeviceCredentialScope(t *testing.T) {
	for _, edition := range []string{"community", "commercial"} {
		plan, err := newInstallerRPMPlan(edition, "0.5.0", []byte("{}"))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, file := range plan.files {
			if file.Name != "/usr/lib/systemd/system/milvago-"+edition+".service" {
				if bytes.Contains(file.Body, []byte("LoadCredentialEncrypted=")) {
					t.Fatal("unrelated RPM component receives device credential", file.Name)
				}
				continue
			}
			unit := string(file.Body)
			if found || strings.Count(unit, "LoadCredentialEncrypted=") != 1 ||
				!strings.Contains(unit, "\nLoadCredentialEncrypted=milvago-"+edition+"-device-key\n") ||
				!strings.Contains(unit, "\nUser=milvago-agent\n") || !strings.Contains(unit, "\nGroup=milvago-agent\n") {
				t.Fatal("missing or ambiguous device credential", edition)
			}
			found = true
		}
		if !found {
			t.Fatal("missing agent service", edition)
		}
	}
}

func TestInstallerRPMPlan(t *testing.T) {
	commercial, err := newInstallerRPMPlan("commercial", "0.5.0", []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	assertCommercialRPMPlan(t, commercial)
	community, err := newInstallerRPMPlan("community", "0.5.0", []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	assertCommunityRPMPlan(t, community, commercial)
	if _, err := newInstallerRPMPlan("unknown", "1.0.0", nil); err == nil {
		t.Fatal("unknown edition accepted")
	}
	for ed, plan := range map[string]installerRPMPlan{"community": community, "commercial": commercial} {
		id, _ := installerFirefoxID(ed)
		if !strings.Contains(installerRPMText(plan), "shadow-utils") || strings.Count(plan.post, id+" <<'PY' || exit 1\n"+rpmNativeRegistration+"PY\n") != 1 {
			t.Fatal("missing mandatory browser registration", ed)
		}
		erase := id + " --remove <<'PY' || echo 'Milvago: browser registration cleanup incomplete.' >&2\n" + rpmNativeRegistration + "PY\n"
		if strings.Count(plan.preun, erase) != 1 || strings.Contains(plan.preun, "rm -f ") || !strings.HasPrefix(plan.preun, "if [ \"$1\" = 0 ]; then\n") {
			t.Fatal("unsafe browser cleanup or cleanup during upgrade", ed)
		}
	}
}

func installerRPMText(p installerRPMPlan) string {
	all := []string{p.pre, p.post, p.preun, p.postun}
	for _, f := range p.files {
		all = append(all, f.Name, string(f.Body))
	}
	for _, r := range p.meta.Requires {
		all = append(all, r.Name)
	}
	return strings.Join(all, "\n")
}

func assertCommercialRPMPlan(t *testing.T, commercial installerRPMPlan) {
	assertCommercialRPMContents(t, commercial)
	assertCommercialRPMScripts(t, commercial)
}

func assertCommercialRPMContents(t *testing.T, commercial installerRPMPlan) {
	spec := installerRPMText(commercial)
	for _, required := range []string{
		"/usr/lib/systemd/system/milvago-commercial.service", "/usr/lib/systemd/system/milvago-collector.service",
		"User=root\nGroup=milvago-agent", "User=milvago-agent\nGroup=milvago-agent", "provision-json",
		"/etc/claude-code", "/etc/codex", "WantedBy=multi-user.target", "ProtectHome=read-only",
		"d /var/lib/milvago-browser-policy 0700 root root -", "ReadWritePaths=/var/lib/milvago-browser-policy ",
		"browser-policy-provision-discovery || exit 1", "browser-policy-restore || echo",
		"python3-setools", "selinux-policy-devel", "/etc/milvago-model-filter/config.json", "/etc/milvago-model-filter/provision.json",
		"configure_machinefilter || filter_failed=1", "register-model-filter.sh --remove", "bindings",
		// The agent account keeps no capability, and reads its configuration from root's /etc.
		"CapabilityBoundingSet=\nReadWritePaths=/var/lib/milvago-commercial", "SystemCallFilter=@system-service\n",
		"/var/lib/milvago-commercial /etc/milvago-commercial <<'PY'", "os.O_NONBLOCK,dir_fd=directory", "st_nlink!=1", "ExecStart=/opt/milvago-commercial/milvago-collector run\n",
	} {
		if !strings.Contains(spec, required) {
			t.Fatalf("system RPM missing %q", required)
		}
	}
	// One machine, one device: the model filter enrolls nothing under a name of its own.
	for _, forbidden := range []string{`+"-filter"`, `"hostname"`, "gethostname()"} {
		if strings.Contains(spec, forbidden) {
			t.Fatalf("system RPM still gives the model filter an identity: %q", forbidden)
		}
	}
	for _, forbidden := range []string{"/usr/lib/systemd/user", "ExecStart=/opt/milvago-commercial/agent-session.sh", "WantedBy=default.target", "chmod 777", "rm -rf"} {
		if strings.Contains(spec, forbidden) {
			t.Fatalf("user service leaked into system RPM: %q", forbidden)
		}
	}
}

func assertCommercialRPMScripts(t *testing.T, commercial installerRPMPlan) {
	t.Helper()
	ordered := commercial.post
	for _, step := range []string{
		"install-discovery.py ", "provision-json ", `if [ "${MILVAGO_DISCOVERY_MANAGED:-0}" = 1 ]; then`,
		"systemctl stop milvago-collector.service || exit 1", "systemctl start milvago-discovery-enroll.service",
		"milvago-collector browser-policy-provision-discovery || exit 1", "systemctl restart milvago-collector.service",
	} {
		var found bool
		_, ordered, found = strings.Cut(ordered, step)
		if !found {
			t.Fatalf("missing or out-of-order browser provisioning step %q", step)
		}
	}
	if strings.Contains(commercial.post, "browser-policy-provision /var/lib/milvago-commercial") {
		t.Fatal("collector must never import authority from the writable bridge cache")
	}
	spec := installerRPMText(commercial)
	_, writable, ok := strings.Cut(spec, "ReadWritePaths=/var/lib/milvago-browser-policy ")
	writable, _, _ = strings.Cut(writable, "\n")
	if !ok || writable != "/etc/opt/chrome/policies/managed /etc/opt/edge/policies/managed /etc/chromium/policies/managed /etc/brave/policies/managed /etc/opt/vivaldi/policies/managed /etc/firefox/policies" {
		t.Fatal("collector browser write access must be limited to managed policy directories")
	}
	for _, folder := range strings.Fields(writable) {
		if !strings.Contains(spec, "d "+folder+" - - - -\n") {
			t.Fatal("missing managed directory", folder)
		}
	}
	if !strings.Contains(commercial.pre, "Enforcing") {
		t.Fatal("SELinux prerequisite must run before file installation")
	}
	// An erase must always be possible, and a first install must take over an identity an
	// earlier installation of another organization left behind (audit of 2026-09-23).
	for _, p := range []installerRPMPlan{commercial} {
		if strings.Contains(p.preun, "exit 1") || strings.Contains(p.postun, "exit 1") {
			t.Fatalf("an erase scriptlet can fail: %q %q", p.preun, p.postun)
		}
	}
	if !strings.Contains(commercial.post, "bootstrap /var/lib/milvago-commercial /etc/milvago-commercial/provision.json \"$(uname -n)\" --reprovision") || strings.Contains(commercial.post, "done || exit 1") {
		t.Fatal("first install must reprovision the bridge, and the per-user loop must not fail the install")
	}
	if !strings.Contains(commercial.post, "filter_failed=1") || !strings.Contains(commercial.pre, "--user-group") {
		t.Fatal("filter registration must not skip the bridge and collector steps; the service group must be created")
	}
	// Registration leaves these exact permissions. rpm -V must detect any change.
	const dir = "/etc/milvago-model-filter"
	permissions := map[string]uint{dir: 040750, dir + "/config.json": 0640, dir + "/provision.json": 0640}
	for _, f := range commercial.files {
		mode, ok := permissions[f.Name]
		if !ok {
			continue
		}
		if f.Mode != mode || f.Owner != "root" || f.Group != "milvago-filter" {
			t.Fatalf("unexpected filter owner or mode for %s: %s:%s %o", f.Name, f.Owner, f.Group, f.Mode)
		}
		if f.Name != dir && f.Type != rpmpack.ConfigFile|rpmpack.NoReplaceFile {
			t.Fatalf("model filter configuration must be preserved: %s", f.Name)
		}
		delete(permissions, f.Name)
	}
	if len(permissions) != 0 {
		t.Fatalf("missing filter files: %v", permissions)
	}
	if !strings.Contains(commercial.pre, "--user-group --no-create-home --shell /sbin/nologin milvago-filter") ||
		!strings.Contains(commercial.pre, rpmFilterAccount) {
		t.Fatal("filter account and group must be verified before unpacking")
	}
}

func TestRPMServiceGroupIsolation(t *testing.T) {
	for _, edition := range []string{"community", "commercial"} {
		plan, err := newInstallerRPMPlan(edition, "0.5.0", []byte("{}"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(plan.pre, rpmAgentAccount) != 1 ||
			(strings.Contains(plan.pre, rpmFilterAccount) != (edition == "commercial")) {
			t.Fatal("wrong service account validation before unpack", edition)
		}
		for _, service := range []string{"milvago-agent", "milvago-filter"} {
			if edition == "community" && service == "milvago-filter" {
				continue
			}
			t.Run(edition+"/"+service, func(t *testing.T) {
				assertPrivateServiceGroup(t, plan.pre, service)
			})
		}
	}
}

func assertPrivateServiceGroup(t *testing.T, pre, service string) {
	t.Helper()
	_, script, ok := strings.Cut(pre, "python3 -I -B - "+service+" <<'PY' || exit 1\n")
	guard, _, end := strings.Cut(script, "\nPY\n")
	if !ok || !end {
		t.Fatal("service account validation missing before unpack")
	}
	if runtime.GOOS != "linux" {
		t.Skip("Linux account database")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("requires Python 3")
	}
	// Run only the packaged read-only guard, with simulated account records.
	const records = `import grp, pwd, sys
from types import SimpleNamespace as Record
case = sys.argv[2]
name = sys.argv[1]
uid = 0 if case == "root" else 980
gid = 0 if case == "root-group" else 981
u = Record(pw_name=name, pw_uid=uid, pw_gid=gid, pw_shell="/sbin/nologin")
g = Record(gr_name=name, gr_gid=gid, gr_mem=[])
users, groups = [u], [g]
if case == "wrong-primary": u.pw_gid = 100
if case == "interactive": u.pw_shell = "/bin/bash"
if case == "shared": g.gr_mem = ["other"]
if case == "alias": users.append(Record(pw_name="other", pw_uid=uid, pw_gid=20))
if case == "other-primary": users.append(Record(pw_name="other", pw_uid=1000, pw_gid=gid))
if case == "group-alias": groups.append(Record(gr_name="other", gr_gid=gid, gr_mem=[]))
pwd.getpwnam = pwd.getpwuid = lambda _: u
grp.getgrnam = grp.getgrgid = lambda _: g
pwd.getpwall = lambda: users
grp.getgrall = lambda: groups
`
	for _, name := range []string{"private", "root", "root-group", "wrong-primary", "interactive", "shared", "alias", "other-primary", "group-alias"} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("python3", "-I", "-B", "-", service, name)
			cmd.Stdin = strings.NewReader(records + guard)
			out, err := cmd.CombinedOutput()
			if name == "private" {
				if err != nil {
					t.Fatalf("private group rejected: %v %s", err, out)
				}
			} else if err == nil || !bytes.Contains(out, []byte("Milvago requires a private "+service+" account and group")) {
				t.Fatalf("expected private group refusal, got %v %s", err, out)
			}
		})
	}
}

func assertCommunityRPMPlan(t *testing.T, community, commercial installerRPMPlan) {
	spec := installerRPMText(community)
	// One machine service owns /run/milvago: a per-user unit could not create it, and several
	// users' agents raced for the same socket and loopback ports (audit of 2026-09-23).
	for _, required := range []string{
		"/usr/lib/systemd/system/milvago-community.service", "User=milvago-agent\nGroup=milvago-agent",
		"RuntimeDirectory=milvago\n", "service /var/lib/milvago-browser", "WantedBy=multi-user.target",
		"--global disable milvago-community.service", "/etc/opt/chrome/native-messaging-hosts", "os.umask(0o022)",
		"bootstrap /var/lib/milvago-browser /opt/milvago-community/provision.json \"$(uname -n)\" --reprovision",
	} {
		if !strings.Contains(spec, required) {
			t.Fatalf("Community RPM missing %q", required)
		}
	}
	if strings.Contains(spec, "/usr/lib/systemd/user") || strings.Contains(spec, "agent-session.sh") || !strings.Contains(community.pre, "--user-group") {
		t.Fatal("Community RPM still packages a per-user agent, or does not create the service group")
	}
	if strings.Contains(community.preun+community.postun, "exit 1") {
		t.Fatal("an erase must never fail")
	}
	for _, p := range []installerRPMPlan{community, commercial} {
		if !strings.Contains(installerRPMText(p), "libc.so.6(GLIBC_2.34)(64bit)") {
			t.Fatalf("%s RPM does not declare the glibc its binaries need", p.meta.Name)
		}
	}
	for _, forbidden := range []string{"milvago-collector", "model-filter", "selinux", "milvago-commercial", "milvago-browser-policy", "browser-policy-provision-discovery"} {
		if strings.Contains(spec, forbidden) {
			t.Fatalf("Enterprise component in Community RPM: %q", forbidden)
		}
	}
}

func TestModelFilterPayloadEditionBoundary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable modes required")
	}
	commercial := t.TempDir()
	writeValidInstallerPayload(t, commercial, "commercial")
	if err := os.Remove(filepath.Join(commercial, "milvago-model-filter")); err != nil {
		t.Fatal(err)
	}
	if validateInstallerPayload(commercial, "commercial") == nil {
		t.Fatal("accepted missing native filter")
	}
	community := t.TempDir()
	writeValidInstallerPayload(t, community, "community")
	writePayloadELF(t, community, "milvago-model-filter", 0x3e, true)
	if validateInstallerPayload(community, "community") == nil {
		t.Fatal("Enterprise filter leaked into Community")
	}
}

func TestInstallerRPMBuildArtifact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("payload executable modes require Linux")
	}
	directory, result := createInstallerRPMFixture(t)
	assertInstallerRPMScriptlets(t)
	if _, err := os.Stat("/usr/bin/rpm"); err != nil {
		t.Skip("rpm verifier not installed")
	}
	assertInstallerRPMContents(t, directory, result)
}

func createInstallerRPMFixture(t *testing.T) (string, string) {
	return createInstallerRPMFixtureWithPayload(t, nil)
}

func createInstallerRPMFixtureWithPayload(t *testing.T, prepare func(string)) (string, string) {
	directory := t.TempDir()
	staged := filepath.Join(directory, "fixture")
	if err := os.Mkdir(staged, 0755); err != nil {
		t.Fatal(err)
	}
	writeValidInstallerPayload(t, staged, Edition)
	if prepare != nil {
		prepare(staged)
	}
	source := filepath.Join(directory, "source.tar.gz")
	file, err := os.Create(source)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	err = filepath.WalkDir(staged, func(path string, entry os.DirEntry, walkErr error) error {
		return appendInstallerArchiveFile(staged, archive, path, entry, walkErr)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err = compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(directory, "provision.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := buildInstallerRPM(directory, source, InstallerProvision{Version: "0.4.0"})
	if err != nil {
		t.Fatal(err)
	}
	return directory, result
}

func appendInstallerArchiveFile(staged string, archive *tar.Writer, path string, entry os.DirEntry, walkErr error) error {
	if walkErr != nil {
		return walkErr
	}
	if entry.IsDir() {
		return nil
	}
	info, e := entry.Info()
	if e != nil {
		return e
	}
	name, e := filepath.Rel(staged, path)
	if e != nil {
		return e
	}
	header, e := tar.FileInfoHeader(info, "")
	if e != nil {
		return e
	}
	header.Name = filepath.ToSlash(name)
	if e = archive.WriteHeader(header); e != nil {
		return e
	}
	content, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	_, e = archive.Write(content)
	return e
}

func assertInstallerRPMScriptlets(t *testing.T) {
	// Every scriptlet must parse under the /bin/sh rpm runs it with (dash on Debian).
	plan, err := newInstallerRPMPlan(Edition, "0.4.0", []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{"pre": plan.pre, "post": plan.post, "preun": plan.preun, "postun": plan.postun} {
		check := exec.Command("sh", "-n")
		check.Stdin = strings.NewReader(script)
		if out, err := check.CombinedOutput(); err != nil {
			t.Fatalf("%%%s does not parse: %v %s", name, err, out)
		}
	}
	// The server builds without any tool; rpm itself is only the independent verifier.
}

func assertInstallerRPMContents(t *testing.T, directory, result string) {
	files, err := exec.Command("rpm", "-qpl", result).Output()
	if err != nil {
		t.Fatal(err)
	}
	hasCollector := bytes.Contains(files, []byte("/opt/milvago-commercial/milvago-collector"))
	if hasCollector != (Edition == "commercial") {
		t.Fatalf("wrong native collector edition: %s", files)
	}
	extract := extractRPMFixture(t, directory, result)
	name := "/usr/lib/systemd/system/milvago-" + Edition + ".service"
	unit, err := os.ReadFile(filepath.Join(extract, name))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := newInstallerRPMPlan(Edition, "0.4.0", []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	pre, err := exec.Command("rpm", "-qp", "--qf", "%{PREIN}", result).Output()
	if err != nil || strings.TrimSpace(string(pre)) != strings.TrimSpace(plan.pre) {
		t.Fatalf("packaged account validation differs from the RPM plan: %v", err)
	}
	var expected []byte
	for _, file := range plan.files {
		if file.Name == name {
			expected = file.Body
		}
	}
	if len(expected) == 0 || !bytes.Equal(unit, expected) || !bytes.Contains(unit, []byte("\nLoadCredentialEncrypted=milvago-"+Edition+"-device-key\n")) {
		t.Fatal("packaged service or device credential differs from the RPM plan")
	}
	t.Logf("RPM agent service %s SHA256 %x", Edition, sha256.Sum256(unit))
	tmpName := "/usr/lib/tmpfiles.d/milvago-" + Edition + ".conf"
	tmp, err := os.ReadFile(filepath.Join(extract, tmpName))
	if err != nil {
		t.Fatal(err)
	}
	var expectedTmp []byte
	for _, file := range plan.files {
		if file.Name == tmpName {
			expectedTmp = file.Body
		}
	}
	if len(expectedTmp) == 0 || !bytes.Equal(tmp, expectedTmp) {
		t.Fatal("packaged tmpfiles configuration differs from the RPM plan")
	}
	t.Logf("RPM agent tmpfiles %s SHA256 %x", Edition, sha256.Sum256(tmp))
	if Edition == "commercial" {
		assertCommercialRPMBuildContents(t, extract, files)
	}
	hasFilter := bytes.Contains(files, []byte("/opt/milvago-commercial/milvago-model-filter"))
	hasConfig := bytes.Contains(files, []byte("/etc/milvago-model-filter/config.json"))
	if hasFilter != (Edition == "commercial") || hasConfig != (Edition == "commercial") {
		t.Fatalf("wrong edition RPM contents: %s", files)
	}
	scripts, err := exec.Command("rpm", "-qp", "--scripts", result).Output()
	if err != nil {
		t.Fatal(err)
	}
	id, err := installerFirefoxID(Edition)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(scripts, []byte(id+" <<'PY' || exit 1\n"+rpmNativeRegistration+"PY\n")) != 1 {
		t.Fatal("packaged browser registration differs from the checked scriptlet")
	}
	erase := id + " --remove <<'PY' || echo 'Milvago: browser registration cleanup incomplete.' >&2\n" + rpmNativeRegistration + "PY\n"
	if bytes.Count(scripts, []byte(erase)) != 1 {
		t.Fatal("packaged browser cleanup differs from the checked scriptlet")
	}
	for name, identity := range map[string]string{"extension-id.txt": strings.Repeat("a", 32), "extension-firefox-id.txt": id} {
		file := filepath.Join(extract, "opt", "milvago-"+Edition, name)
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			t.Fatal("unsafe browser identity in RPM", name)
		}
		body, err := os.ReadFile(file)
		if err != nil || string(body) != identity+"\n" {
			t.Fatal("wrong packaged browser identity", name)
		}
	}
	t.Logf("RPM browser registration %s SHA256 %x", Edition, sha256.Sum256([]byte(rpmNativeRegistration)))
	if bytes.Contains(scripts, []byte("configure_machinefilter")) != (Edition == "commercial") {
		t.Fatal("wrong edition RPM registration scripts")
	}
}

func extractRPMFixture(t *testing.T, directory, result string) string {
	t.Helper()
	extract := filepath.Join(directory, "extracted")
	if err := os.Mkdir(extract, 0700); err != nil {
		t.Fatal(err)
	}
	payload, err := exec.Command("rpm2cpio", result).Output()
	if err != nil {
		t.Fatal(err, exitStderr(err))
	}
	// rpmpack stores absolute payload names; keep extraction inside the test directory.
	unpack := exec.Command("cpio", "-id", "--quiet", "--no-absolute-filenames")
	unpack.Dir = extract
	unpack.Stdin = bytes.NewReader(payload)
	if err := unpack.Run(); err != nil {
		t.Fatal(err)
	}
	return extract
}

func assertCommercialRPMBuildContents(t *testing.T, extract string, files []byte) {
	for _, path := range []string{"/usr/lib/systemd/system/milvago-commercial.service", "/usr/lib/systemd/system/milvago-collector.service", "/usr/lib/tmpfiles.d/milvago-commercial.conf"} {
		if !bytes.Contains(files, []byte(path)) {
			t.Fatalf("RPM lacks system service %s", path)
		}
	}
	if bytes.Contains(files, []byte("/usr/lib/systemd/user/")) {
		t.Fatal("Enterprise RPM still packages a per-user service")
	}
	unit, err := os.ReadFile(filepath.Join(extract, "usr/lib/systemd/system/milvago-collector.service"))
	if err != nil {
		t.Fatal(err)
	}
	// Root serves its socket from its own runtime directory, never the agent-owned /run/milvago.
	if !bytes.Contains(unit, []byte("User=root\nGroup=milvago-agent")) || !bytes.Contains(unit, []byte("ExecStart=/opt/milvago-commercial/milvago-collector")) ||
		!bytes.Contains(unit, []byte("RuntimeDirectory=milvago-collector\n")) || bytes.Contains(unit, []byte("/run/milvago")) {
		t.Fatalf("wrong extracted collector unit: %s", unit)
	}
}
