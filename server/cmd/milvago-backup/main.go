package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"milvago/server/internal/backup"
)

func execute() error {
	if runtime.GOOS != "linux" || os.Geteuid() <= 0 {
		return backup.ErrMaterial
	}
	return executeInput(os.Args[1:], os.Stdin, os.Stdout)
}

func executeInput(arguments []string, input io.Reader, output io.Writer) error {
	var command string
	if len(arguments) == 1 {
		command = arguments[0]
	} else if len(arguments) == 3 && arguments[0] == "acknowledged-install" {
		// Compose may have created this process before its client acknowledged
		// the CID. No material, PostgreSQL or repository action precedes the ACK.
		// Exit the one-shot process on a blocked input; no reader goroutine is
		// left behind, and no long-running backup inherits this deadline.
		deadline := time.AfterFunc(30*time.Second, func() {
			fmt.Fprintln(os.Stderr, "Backup bootstrap is unavailable.")
			os.Exit(1)
		})
		var err error
		input, err = backup.ReadInstallationAcknowledgement(input, arguments[1], arguments[2])
		stopped := deadline.Stop()
		if err != nil || !stopped {
			return backup.ErrMaterial
		}
		command = arguments[2]
	} else {
		return backup.ErrMaterial
	}
	now := time.Now().UTC()
	switch command {
	case "materialize-client":
		return backup.Materialize(input, backup.ClientMaterial, backup.MaterialDirectory, now)
	case "materialize-client-volume":
		return backup.Materialize(input, backup.ClientMaterial, backup.ClientVolumeDirectory, now)
	case "backup-metrics":
		return backup.WriteScheduleMetrics(output, now)
	case "materialize-repository":
		return backup.Materialize(input, backup.RepositoryMaterial, backup.MaterialDirectory, now)
	case "check-client":
		return backup.CheckMaterial(backup.ClientMaterial, backup.MaterialDirectory, now)
	case "probe-client":
		return backup.ProbeClientMaterial(output, backup.MaterialDirectory, now)
	case "check-repository":
		return backup.CheckMaterial(backup.RepositoryMaterial, backup.MaterialDirectory, now)
	case "serve-repository":
		return backup.RunRepository(now)
	case "install-runtime":
		digest, err := backup.ExpectedNativeDigest()
		if err != nil {
			return err
		}
		return backup.InstallRuntime(backup.NativeExecutable, backup.RuntimeDirectory, digest)
	case "prepare-archive-spool":
		return backup.PrepareArchiveSpool(backup.ArchiveSpoolDirectory)
	case "postgres-support-digest", "install-postgres-support", "check-postgres-support":
		digest, err := backup.ExpectedPostgresSupportDigest()
		if err != nil {
			return err
		}
		if command == "install-postgres-support" {
			return backup.InstallPostgresSupport(backup.PostgresSupportSourceDirectory, backup.PostgresSupportDirectory, digest)
		}
		if command == "check-postgres-support" {
			return backup.CheckPostgresSupport(backup.PostgresSupportDirectory, digest)
		}
		if err = backup.VerifyPostgresSupportSource(backup.PostgresSupportSourceDirectory, digest); err != nil {
			return err
		}
		_, err = fmt.Fprintf(output, "%x\n", digest)
		return err
	case "binary-digest":
		digest, err := backup.ExpectedNativeDigest()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(output, "%x\n", digest)
		return err
	case "hold":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		<-ctx.Done()
		return nil
	case "backup-cycle", "schedule-backups", "check-initial-backups", "stanza-create", "stanza-check":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if command == "stanza-create" || command == "stanza-check" {
			return backup.RunInstallationStanza(ctx, command == "stanza-create")
		}
		if command == "check-initial-backups" {
			return backup.CheckInitialBackups(ctx)
		}
		if command == "backup-cycle" {
			return backup.RunBackupCycle(ctx)
		}
		return backup.RunBackupSchedule(ctx)
	default:
		return backup.ErrMaterial
	}
}

func main() {
	if execute() != nil {
		fmt.Fprintln(os.Stderr, "Backup bootstrap is unavailable.")
		os.Exit(1)
	}
}
