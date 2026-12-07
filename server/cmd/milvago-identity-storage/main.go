package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"
	"unicode/utf8"

	"milvago/server/internal/identitystorage"
)

const requestLimit = 16384

// Credentials arrive only on the private installation pipe. Expected cluster
// identities must be supplied from its external installation record.
func readRequest(input io.Reader) (identitystorage.Config, error) {
	return readOperationRequest(input, false)
}

func readOperationRequest(input io.Reader, observation bool) (identitystorage.Config, error) {
	var config identitystorage.Config
	body, err := io.ReadAll(io.LimitReader(input, requestLimit+1))
	if err != nil || len(body) > requestLimit || !utf8.Valid(body) {
		return config, identitystorage.ErrConfiguration
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return config, identitystorage.ErrConfiguration
	}
	seen := make(map[string]bool)
	allowed := map[string]bool{"version": true, "source_url": true, "target_url": true}
	if !observation {
		for _, name := range []string{"instance", "source_system_id", "target_system_id", "target_database_oid"} {
			allowed[name] = true
		}
	}
	var version int
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] || !allowed[name] {
			return config, identitystorage.ErrConfiguration
		}
		seen[name] = true
		switch name {
		case "version":
			err = decoder.Decode(&version)
		case "instance":
			err = decoder.Decode(&config.Instance)
		case "source_system_id":
			err = decoder.Decode(&config.SourceSystemID)
		case "target_system_id":
			err = decoder.Decode(&config.TargetSystemID)
		case "target_database_oid":
			err = decoder.Decode(&config.TargetDatabaseOID)
		case "source_url":
			err = decoder.Decode(&config.SourceURL)
		case "target_url":
			err = decoder.Decode(&config.TargetURL)
		default:
			return config, identitystorage.ErrConfiguration
		}
		if err != nil {
			return config, identitystorage.ErrConfiguration
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || len(seen) != len(allowed) || version != 1 {
		return config, identitystorage.ErrConfiguration
	}
	if _, err = decoder.Token(); err != io.EOF {
		return config, identitystorage.ErrConfiguration
	}
	config.ToolsDirectory = "/usr/local/libexec/milvago-identity"
	config.ScratchDirectory = "/scratch"
	return config, nil
}

func run(ctx context.Context, arguments []string, input io.Reader, output io.Writer) error {
	if len(arguments) != 1 || (arguments[0] != "check" && arguments[0] != "prepare" && arguments[0] != "observe") {
		return identitystorage.ErrConfiguration
	}
	config, err := readOperationRequest(input, arguments[0] == "observe")
	if err != nil {
		return err
	}
	if arguments[0] == "observe" {
		result, err := identitystorage.Observe(ctx, config.SourceURL, config.TargetURL)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(result)
	}
	if arguments[0] == "prepare" {
		err = identitystorage.Prepare(ctx, config)
	} else {
		err = identitystorage.Check(ctx, config)
	}
	if err != nil {
		return err
	}
	_, err = io.WriteString(output, "{\"identity_storage\":\"ready\"}\n")
	return err
}

func execute() error {
	if runtime.GOOS != "linux" || os.Geteuid() <= 0 {
		return identitystorage.ErrConfiguration
	}
	if len(os.Args) != 2 || (os.Args[1] != "check" && os.Args[1] != "prepare" && os.Args[1] != "observe") {
		return identitystorage.ErrConfiguration
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A parent that never closes the private input pipe cannot strand a job.
	deadline := time.AfterFunc(30*time.Second, func() {
		fmt.Fprintln(os.Stderr, "Identity storage input is unavailable.")
		os.Exit(1)
	})
	input, err := io.ReadAll(io.LimitReader(os.Stdin, requestLimit+1))
	if !deadline.Stop() || err != nil || len(input) > requestLimit {
		return identitystorage.ErrConfiguration
	}
	return run(ctx, os.Args[1:], bytes.NewReader(input), os.Stdout)
}

func main() {
	if execute() != nil {
		fmt.Fprintln(os.Stderr, "Identity storage operation did not complete.")
		os.Exit(1)
	}
}
