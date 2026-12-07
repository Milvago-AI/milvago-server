package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type forbiddenInstallationRead struct{ calls int }

func (reader *forbiddenInstallationRead) Read([]byte) (int, error) {
	reader.calls++
	return 0, errors.New("unexpected read")
}

func TestInstallationAcknowledgementPreservesEveryPrivatePayloadByte(t *testing.T) {
	for _, command := range []string{"binary-digest", "install-runtime", "check-client", "probe-client", "prepare-archive-spool", "materialize-client-volume", "backup-cycle", "check-initial-backups", "stanza-create", "stanza-check", "postgres-support-digest", "install-postgres-support", "check-postgres-support"} {
		t.Run(command, func(t *testing.T) {
			nonce := strings.Repeat("a", 64)
			payload := []byte("{\"files\":\"synthetic-private-marker\"}\n\x00\xff")
			wire := append([]byte("MILVAGO-INSTALL-ACK/1 "+nonce+" "+command+"\n"), payload...)
			input := bytes.NewReader(wire)
			remaining, err := ReadInstallationAcknowledgement(input, nonce, command)
			if err != nil || remaining != input || input.Len() != len(payload) {
				t.Fatal("acknowledgement consumed private bytes or changed the input")
			}
			actual, err := io.ReadAll(remaining)
			if err != nil || !bytes.Equal(actual, payload) {
				t.Fatal("private payload changed")
			}
		})
	}
}

func TestInstallationAcknowledgementRejectsCoordinatesBeforeReading(t *testing.T) {
	for _, nonce := range []string{"", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("a", 63) + "\n", "image/png"} {
		input := &forbiddenInstallationRead{}
		if value, err := ReadInstallationAcknowledgement(input, nonce, "binary-digest"); value != nil || !errors.Is(err, ErrMaterial) || input.calls != 0 {
			t.Fatal("invalid nonce read the input or was accepted")
		}
	}
	for _, command := range []string{"", "serve-repository", "schedule-backups", "hold", "materialize-client", "materialize-repository", "../binary-digest", "binary-digest\n", "image/png", "stanza-create --repo=1"} {
		input := &forbiddenInstallationRead{}
		if value, err := ReadInstallationAcknowledgement(input, strings.Repeat("a", 64), command); value != nil || !errors.Is(err, ErrMaterial) || input.calls != 0 {
			t.Fatal("invalid operation read the input or was accepted")
		}
	}
	if value, err := ReadInstallationAcknowledgement(nil, strings.Repeat("a", 64), "binary-digest"); value != nil || !errors.Is(err, ErrMaterial) {
		t.Fatal("nil input was accepted")
	}
}

func TestInstallationAcknowledgementRejectsForeignTruncatedAndMalformedFrames(t *testing.T) {
	nonce := strings.Repeat("a", 64)
	valid := "MILVAGO-INSTALL-ACK/1 " + nonce + " binary-digest\n"
	for _, wire := range []string{"", valid[:len(valid)-1], strings.Replace(valid, nonce, strings.Repeat("b", 64), 1),
		strings.Replace(valid, "binary-digest", "check-client", 1), strings.Replace(valid, "ACK/1", "ACK/2", 1),
		strings.Replace(valid, "\n", "\r\n", 1), " " + valid, strings.ToUpper(valid), "image/png", string([]byte{137, 80, 78, 71}),
		"{\"nonce\":\"" + nonce + "\"}\n"} {
		if value, err := ReadInstallationAcknowledgement(strings.NewReader(wire), nonce, "binary-digest"); value != nil || !errors.Is(err, ErrMaterial) {
			t.Fatal("malformed or foreign acknowledgement was accepted")
		}
	}
}

func TestInstallationAcknowledgementJoinsShortReadsWithoutReadingAhead(t *testing.T) {
	nonce := strings.Repeat("a", 64)
	wire := []byte("MILVAGO-INSTALL-ACK/1 " + nonce + " binary-digest\n")
	parts := make([]io.Reader, 0, len(wire)+1)
	for _, value := range wire {
		parts = append(parts, bytes.NewReader([]byte{value}))
	}
	guard := &forbiddenInstallationRead{}
	parts = append(parts, guard)
	if _, err := ReadInstallationAcknowledgement(io.MultiReader(parts...), nonce, "binary-digest"); err != nil || guard.calls != 0 {
		t.Fatal("fragmented acknowledgement read beyond its exact frame")
	}
}

func TestInstallationStanzaRequiresContextBeforeOpeningCredentialsOrLaunching(t *testing.T) {
	for _, create := range []bool{false, true} {
		if !errors.Is(RunInstallationStanza(nil, create), ErrMaterial) {
			t.Fatal("nil execution context was accepted")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if !errors.Is(RunInstallationStanza(ctx, create), ErrMaterial) {
			t.Fatal("cancelled context was accepted")
		}
	}
}
