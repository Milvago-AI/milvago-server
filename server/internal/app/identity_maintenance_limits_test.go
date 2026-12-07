package app

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Read the wire startup message: checking a config map alone would miss a
// later connection hook replacing the operator's limits.
func TestIdentityMaintenancePreservesOperatorConnectionLimits(t *testing.T) {
	for _, configured := range []bool{false, true} {
		t.Run(fmt.Sprint(configured), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			type result struct {
				parameters map[string]string
				err        error
			}
			received := make(chan result, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					received <- result{err: err}
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				var header [8]byte
				if _, err = io.ReadFull(conn, header[:]); err != nil {
					received <- result{err: err}
					return
				}
				length := binary.BigEndian.Uint32(header[:4])
				if length < 9 || length > 16384 || binary.BigEndian.Uint32(header[4:]) != 196608 {
					received <- result{err: fmt.Errorf("unexpected PostgreSQL startup frame")}
					return
				}
				body := make([]byte, int(length)-8)
				if _, err = io.ReadFull(conn, body); err != nil {
					received <- result{err: err}
					return
				}
				fields := strings.Split(string(body), "\x00")
				parameters := map[string]string{}
				for i := 0; i+1 < len(fields) && fields[i] != ""; i += 2 {
					parameters[fields[i]] = fields[i+1]
				}
				received <- result{parameters: parameters}
			}()
			query := url.Values{"sslmode": {"disable"}, "connect_timeout": {"1"}}
			want := map[string]string{"statement_timeout": "5s", "lock_timeout": "500ms", "idle_in_transaction_session_timeout": "10s"}
			if configured {
				want = map[string]string{"statement_timeout": "17ms", "lock_timeout": "23ms", "idle_in_transaction_session_timeout": "37ms"}
				for key, value := range want {
					query.Set(key, value)
				}
			}
			endpoint := url.URL{Scheme: "postgres", Host: listener.Addr().String(), Path: "/fixture", User: url.UserPassword("fixture", "synthetic-only"), RawQuery: query.Encode()}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := RunIdentityMaintenance(ctx, Config{Role: RoleIdentityMaintenance, MigrationURL: endpoint.String(), IdentityMaintenanceBatch: 1}, nil); err == nil {
				t.Fatal("fixture without PostgreSQL authentication was accepted")
			}
			select {
			case got := <-received:
				if got.err != nil {
					t.Fatal(got.err)
				}
				for key, value := range want {
					if got.parameters[key] != value {
						t.Errorf("%s sent as %q, want %q", key, got.parameters[key], value)
					}
				}
			case <-ctx.Done():
				t.Fatal("worker sent no bounded PostgreSQL startup message")
			}
		})
	}
}
