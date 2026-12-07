package backup

import (
	"bytes"
	"context"
	"io"
	"strings"
)

func installationOperation(command string) bool {
	switch command {
	case "binary-digest", "install-runtime", "check-client", "probe-client", "prepare-archive-spool", "materialize-client-volume",
		"backup-cycle", "check-initial-backups", "stanza-create", "stanza-check",
		"postgres-support-digest", "install-postgres-support", "check-postgres-support":
		return true
	default:
		return false
	}
}

// The public nonce coordinates an installer-owned task; it is not a credential
// or recovery authority. The host sends this frame only after durably recording
// the container identity. Read exactly the frame, leaving private input unread.
func ReadInstallationAcknowledgement(input io.Reader, nonce, command string) (io.Reader, error) {
	if input == nil || len(nonce) != 64 || strings.Trim(nonce, "0123456789abcdef") != "" || strings.Trim(nonce, "0") == "" || !installationOperation(command) {
		return nil, ErrMaterial
	}
	expected := []byte("MILVAGO-INSTALL-ACK/1 " + nonce + " " + command + "\n")
	frame := make([]byte, len(expected))
	defer clear(frame)
	if _, err := io.ReadFull(input, frame); err != nil || !bytes.Equal(frame, expected) {
		return nil, ErrMaterial
	}
	return input, nil
}

func RunInstallationStanza(ctx context.Context, create bool) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrMaterial
	}
	command := "check"
	if create {
		command = "stanza-create"
	}
	_, err := runScheduledNative(ctx, 0, command)
	return err
}
