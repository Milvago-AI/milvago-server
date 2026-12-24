// Prepare and verify a detached Ed25519 signature without loading a release private key.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"milvago/server/internal/macosrelease"
	"milvago/server/internal/updaterelease"
)

func run(args []string, pkg io.Reader, output io.Writer, now func() time.Time) error {
	if len(args) == 0 || (args[0] != "prepare" && args[0] != "seal") {
		return errors.New("expected prepare or seal")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	campaign := flags.Bool("update-campaign", false, "prepare or seal a v2 device update campaign for this package")
	edition := flags.String("edition", "", "community or commercial")
	version := flags.String("version", "", "agent version")
	expiry := flags.String("expires", "", "RFC3339 expiry")
	digest := flags.String("sha256", "", "SHA-256 from the qualified package receipt")
	publicKey := flags.String("public-key", "", "base64 update public key")
	signature := flags.String("signature", "", "base64 detached Ed25519 signature")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("invalid flags")
	}
	if (*edition != "community" && *edition != "commercial") || !macosrelease.ValidVersion(*version) {
		return errors.New("invalid edition or version")
	}
	if args[0] == "prepare" && (*signature != "" || *publicKey != "") {
		return errors.New("signature parameters belong to seal")
	}
	want, err := hex.DecodeString(*digest)
	if err != nil || len(want) != sha256.Size || hex.EncodeToString(want) != *digest {
		return errors.New("expected lowercase package SHA-256")
	}
	end, err := time.Parse(time.RFC3339, *expiry)
	if err != nil || !end.After(now()) {
		return errors.New("expected a future RFC3339 expiry")
	}
	hash := sha256.New()
	var magic [4]byte
	if _, err := io.ReadFull(pkg, magic[:]); err != nil || string(magic[:]) != "xar!" {
		return errors.New("expected a flat Installer package on stdin")
	}
	hash.Write(magic[:])
	limit := macosrelease.MaxPackageSize
	if *campaign {
		limit = updaterelease.MaxSize
	}
	n, err := io.Copy(hash, io.LimitReader(pkg, limit-int64(len(magic))+1))
	size := int64(len(magic)) + n
	if err != nil || size > limit || !bytes.Equal(hash.Sum(nil), want) {
		return errors.New("package exceeds the size limit or differs from its verified receipt")
	}
	doc := macosrelease.Document{Schema: 1, Kind: "macos-installer-source", Edition: *edition, Platform: "macos",
		Version: *version, Format: "pkg", Artifact: macosrelease.ArtifactName(*edition, *version), SHA256: *digest,
		Size: size, ExpiresAt: end.UTC()}
	var document any = doc
	domain := macosrelease.Domain
	if *campaign {
		document = updaterelease.Manifest{Format: "pkg", Version: doc.Version, Edition: doc.Edition, Platform: "macos",
			Protocol: 2, RollbackFrom: []string{}, SHA256: doc.SHA256, Size: size, ExpiresAt: doc.ExpiresAt, Artifact: "/v2/update/artifact/" + doc.SHA256}
		domain = ""
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return err
	}
	message := append([]byte(domain), payload...)
	if !end.After(now()) {
		return errors.New("manifest has expired")
	}
	if args[0] == "prepare" {
		_, err := output.Write(message)
		return err
	}
	key, err := base64.StdEncoding.DecodeString(*publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != *publicKey {
		return errors.New("expected the configured base64 Ed25519 update public key")
	}
	sig, err := base64.StdEncoding.DecodeString(*signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != *signature || !ed25519.Verify(key, message, sig) {
		return errors.New("detached signature does not verify against this package and metadata")
	}
	return json.NewEncoder(output).Encode(map[string][]byte{"payload": payload, "signature": sig})
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, time.Now); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
