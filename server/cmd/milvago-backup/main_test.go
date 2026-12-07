package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"milvago/server/internal/backup"
)

type unreadInstallationInput struct{ reads int }

func (input *unreadInstallationInput) Read([]byte) (int, error) {
	input.reads++
	return 0, io.EOF
}

func TestAcknowledgedInstallationRunsDigestOnlyAfterMatchingPublicFrame(t *testing.T) {
	previous := backup.NativeDigest
	backup.NativeDigest = strings.Repeat("b", 64)
	defer func() { backup.NativeDigest = previous }()
	nonce := strings.Repeat("a", 64)
	var output bytes.Buffer
	input := strings.NewReader("MILVAGO-INSTALL-ACK/1 " + nonce + " binary-digest\n")
	if err := executeInput([]string{"acknowledged-install", nonce, "binary-digest"}, input, &output); err != nil || output.String() != backup.NativeDigest+"\n" {
		t.Fatal("acknowledged digest did not execute")
	}
	output.Reset()
	if err := executeInput([]string{"binary-digest"}, strings.NewReader(""), &output); err != nil || output.String() != backup.NativeDigest+"\n" {
		t.Fatal("existing direct digest behavior changed")
	}
}

func TestAcknowledgedInstallationCannotRunOnInvalidInputOrUnboundedArguments(t *testing.T) {
	nonce := strings.Repeat("a", 64)
	for _, args := range [][]string{nil, {"acknowledged-install"}, {"acknowledged-install", nonce},
		{"foreign-prefix", nonce, "binary-digest"}, {"acknowledged-install", nonce, "binary-digest", "extra"},
		{"acknowledged-install", "image/png", "binary-digest"}, {"acknowledged-install", nonce, "serve-repository"},
		{"acknowledged-install", nonce, "schedule-backups"}, {"acknowledged-install", nonce, "../escape"}} {
		input := &unreadInstallationInput{}
		var output bytes.Buffer
		if !errors.Is(executeInput(args, input, &output), backup.ErrMaterial) || input.reads != 0 || output.Len() != 0 {
			t.Fatal("invalid arguments read stdin, emitted output or executed")
		}
	}
	for _, payload := range []string{"", "image/png", "MILVAGO-INSTALL-ACK/1 " + strings.Repeat("b", 64) + " binary-digest\n"} {
		var output bytes.Buffer
		if !errors.Is(executeInput([]string{"acknowledged-install", nonce, "binary-digest"}, strings.NewReader(payload), &output), backup.ErrMaterial) || output.Len() != 0 {
			t.Fatal("invalid frame ran the command or emitted its data")
		}
	}
}

func TestClientProbeCannotPublishReadinessBeforeItsMatchingAcknowledgement(t *testing.T) {
	nonce := strings.Repeat("a", 64)
	for _, payload := range []string{"", "image/png", "MILVAGO-INSTALL-ACK/1 " + strings.Repeat("b", 64) + " probe-client\n"} {
		var output bytes.Buffer
		if !errors.Is(executeInput([]string{"acknowledged-install", nonce, "probe-client"}, strings.NewReader(payload), &output), backup.ErrMaterial) || output.Len() != 0 {
			t.Fatal("probe emitted readiness without its acknowledged operation")
		}
	}
}

func TestPostgresSupportCommandsRequireBuiltDigestAndMatchingAcknowledgement(t *testing.T) {
	previous := backup.PostgresSupportDigest
	backup.PostgresSupportDigest = ""
	defer func() { backup.PostgresSupportDigest = previous }()
	nonce := strings.Repeat("a", 64)
	for _, command := range []string{"postgres-support-digest", "install-postgres-support", "check-postgres-support"} {
		var output bytes.Buffer
		input := &unreadInstallationInput{}
		if !errors.Is(executeInput([]string{command}, input, &output), backup.ErrMaterial) || input.reads != 0 || output.Len() != 0 {
			t.Fatal("unbuilt command read input or emitted readiness", command)
		}
		for _, payload := range []string{"", "image/png", "MILVAGO-INSTALL-ACK/1 " + strings.Repeat("b", 64) + " " + command + "\n"} {
			if !errors.Is(executeInput([]string{"acknowledged-install", nonce, command}, strings.NewReader(payload), &output), backup.ErrMaterial) || output.Len() != 0 {
				t.Fatal("unacknowledged PostgreSQL artifact operation ran", command)
			}
		}
	}
}
