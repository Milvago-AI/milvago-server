package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type InstallerBundle struct {
	Version      string `json:"version"`
	Artifact     string `json:"artifact"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Script       string `json:"script,omitempty"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
	ScriptSize   int64  `json:"script_size,omitempty"`
}

const installerBundleLimit int64 = 256 * 1024 * 1024

// releaseCacheEntry memoizes one platform artifact digest. It is reused only
// while the file's path, size and modification time are exactly what they were
// when the hash was computed; any change forces a full re-read and re-hash.
type releaseCacheEntry struct {
	path   string
	size   int64
	mtime  time.Time
	sha256 string
}

// releaseBundle is installerBundle with the artifact digest memoized on the
// server: the file is re-read and re-hashed only when its (path, size, mtime)
// changes. Every cheap check — Lstat, regularity, SameFile, size — still runs
// on every call, so a swapped or removed artifact is still caught immediately.
func (a *App) releaseBundle(platform string) (InstallerBundle, string, error) {
	return installerBundleDigest(platform, a)
}

// releaseUpdateBundle resolves the bytes authorized by an already verified signed
// update manifest. Linux installation archives remain separate: the updater replaces
// the executable directly and cannot install a tar archive.
func (a *App) releaseUpdateBundle(m UpdateManifest) (InstallerBundle, string, error) {
	var bundle InstallerBundle
	unavailable := func() (InstallerBundle, string, error) {
		return bundle, "", errors.New("verified update artifact unavailable")
	}
	if !validUpdateTarget(m.Edition, m.Platform) || !versionPattern.MatchString(m.Version) ||
		!digestPattern.MatchString(m.SHA256) || m.Size < 1 || m.Size > 128*1024*1024 ||
		(m.Format != "binary" && m.Format != "msi") || (m.Format == "msi" && m.Platform != "windows") {
		return unavailable()
	}
	if m.Platform != "linux" {
		return a.releaseBundle(m.Platform)
	}
	bundle = InstallerBundle{Version: m.Version, Artifact: "milvago-" + m.Edition + "-" + m.Version + "-linux", SHA256: m.SHA256, Size: m.Size}
	directory := os.Getenv("MILVAGO_INSTALLER_DIRECTORY")
	if directory == "" {
		return unavailable()
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return unavailable()
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return unavailable()
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return unavailable()
	}
	defer root.Close()
	path, valid := verifiedInstallerArtifact(root, directory, "update:"+m.Platform, bundle, a)
	if !valid {
		return unavailable()
	}
	return bundle, path, nil
}

// artifactDigest returns the SHA-256 of an already-opened release artifact,
// serving the memoized value while (path, size, mtime) is unchanged.
// The lock guards the map and nothing else. Hashing runs outside it, deliberately:
// the artifact reaches installerBundleLimit (256 MiB) and there is one mutex for the
// whole cache, so holding it across io.Copy made every concurrent installer download
// queue behind whichever one was hashing -- including downloads for a different
// platform, which share nothing but the mutex. Two callers racing on a cold entry now
// hash the same file twice and write the same value; that is cheaper than serializing
// the fleet.
func (a *App) artifactDigest(platform, path string, artifact *os.File, before os.FileInfo) (string, error) {
	a.releaseCacheMu.Lock()
	entry, ok := a.releaseCache[platform]
	a.releaseCacheMu.Unlock()
	if ok && entry.path == path && entry.size == before.Size() && entry.mtime.Equal(before.ModTime()) {
		return entry.sha256, nil
	}
	digest := sha256.New()
	size, err := io.Copy(digest, io.LimitReader(artifact, installerBundleLimit+1))
	if err != nil || size != before.Size() {
		return "", errors.New("release artifact unreadable")
	}
	sum := hex.EncodeToString(digest.Sum(nil))
	a.releaseCacheMu.Lock()
	defer a.releaseCacheMu.Unlock()
	if a.releaseCache == nil {
		a.releaseCache = map[string]releaseCacheEntry{}
	}
	a.releaseCache[platform] = releaseCacheEntry{path: path, size: before.Size(), mtime: before.ModTime(), sha256: sum}
	return sum, nil
}

func readInstallerManifest(root *os.Root, platform string, publisher *publisherTrust) (InstallerBundle, bool) {
	var bundle InstallerBundle
	manifest := Edition + "-" + platform + ".json"
	info, err := root.Lstat(manifest)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return bundle, false
	}
	file, err := root.Open(manifest)
	if err != nil {
		return bundle, false
	}
	raw, err := io.ReadAll(io.LimitReader(file, 65537))
	file.Close()
	if err != nil || len(raw) > 65536 {
		return bundle, false
	}
	if publisher.installer(root, manifest, platform, raw) != nil {
		return bundle, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&bundle) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		!versionPattern.MatchString(bundle.Version) || !digestPattern.MatchString(bundle.SHA256) ||
		bundle.Size < 1 || bundle.Size > installerBundleLimit || bundle.Artifact == "" ||
		len(bundle.Artifact) > 160 || filepath.Base(bundle.Artifact) != bundle.Artifact ||
		strings.ContainsAny(bundle.Artifact, "/\\") {
		return bundle, false
	}
	if bundle.Script != "" || bundle.ScriptSHA256 != "" || bundle.ScriptSize != 0 {
		if platform != "windows" || bundle.Script == "" ||
			len(bundle.Script) > 160 || filepath.Base(bundle.Script) != bundle.Script ||
			strings.ContainsAny(bundle.Script, "/\\") || !strings.HasSuffix(bundle.Script, ".ps1") ||
			!digestPattern.MatchString(bundle.ScriptSHA256) || bundle.ScriptSize < 1 || bundle.ScriptSize > 131072 {
			return bundle, false
		}
	}
	extension := ".msi"
	if platform == "linux" {
		extension = ".tar.gz"
	}
	return bundle, strings.HasSuffix(bundle.Artifact, extension)
}

func verifiedInstallerArtifact(root *os.Root, directory, platform string, bundle InstallerBundle, cache *App) (string, bool) {
	path := filepath.Join(directory, bundle.Artifact)
	before, err := root.Lstat(bundle.Artifact)
	if err != nil || !before.Mode().IsRegular() || before.Size() != bundle.Size {
		return "", false
	}
	artifact, err := root.Open(bundle.Artifact)
	if err != nil {
		return "", false
	}
	defer artifact.Close()
	opened, err := artifact.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return "", false
	}
	if cache != nil && cache.config.publisherV2 == nil {
		sum, err := cache.artifactDigest(platform, path, artifact, before)
		if err != nil || sum != bundle.SHA256 {
			return "", false
		}
	} else {
		digest := sha256.New()
		size, err := io.Copy(digest, io.LimitReader(artifact, installerBundleLimit+1))
		if err != nil || size != bundle.Size || hex.EncodeToString(digest.Sum(nil)) != bundle.SHA256 {
			return "", false
		}
	}
	after, err := root.Lstat(bundle.Artifact)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) ||
		after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return "", false
	}
	return path, true
}

func installerBundleDigest(platform string, cache *App) (InstallerBundle, string, error) {
	var bundle InstallerBundle
	unavailable := func() (InstallerBundle, string, error) {
		return bundle, "", apiError{503, "installer_unavailable", "A verified installer release is not available for this platform."}
	}
	if !slices.Contains([]string{"windows", "linux"}, platform) {
		return unavailable()
	}
	directory := os.Getenv("MILVAGO_INSTALLER_DIRECTORY")
	if directory == "" {
		return unavailable()
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return unavailable()
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return unavailable()
	}
	// Every release read stays rooted in the verified directory.
	root, err := os.OpenRoot(directory)
	if err != nil {
		return unavailable()
	}
	defer root.Close()
	var valid bool
	var publisher *publisherTrust
	if cache != nil {
		if !cache.config.publisherReady() {
			return unavailable()
		}
		publisher = cache.config.publisherV2
	}
	bundle, valid = readInstallerManifest(root, platform, publisher)
	if !valid {
		return unavailable()
	}
	path, valid := verifiedInstallerArtifact(root, directory, platform, bundle, cache)
	if !valid {
		return unavailable()
	}
	return bundle, path, nil
}
