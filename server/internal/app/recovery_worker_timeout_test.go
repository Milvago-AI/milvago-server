package app

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRecoveryOperationalPoolBoundsUnresponsivePostgresHandshake(t *testing.T) {
	for _, test := range []struct {
		name                     string
		proof                    bool
		connect, caller, maximum time.Duration
	}{
		{"preflight", false, 0, 0, 12 * time.Second},
		{"pooled constructor", true, 0, 0, 12 * time.Second},
		{"stricter preflight DSN", false, 200 * time.Millisecond, 0, time.Second},
		{"stricter pooled DSN", true, 200 * time.Millisecond, 0, time.Second},
		{"stricter preflight caller", false, 0, 200 * time.Millisecond, time.Second},
		{"stricter pooled caller", true, 0, 200 * time.Millisecond, time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			if test.caller > 0 {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, test.caller)
				defer stop()
			}
			accepted := make(chan net.Conn, 1)
			var connected atomic.Bool
			go func() {
				defer close(accepted)
				conn, err := listener.Accept()
				if err == nil {
					connected.Store(true)
					accepted <- conn
				}
			}()
			cleanup := func() {
				cancel()
				listener.Close()
				for conn := range accepted {
					conn.Close()
				}
			}
			defer cleanup()
			cfg, err := pgxpool.ParseConfig("postgres://fixture:synthetic-only@" + listener.Addr().String() + "/milvago_test?sslmode=disable")
			if err != nil {
				t.Fatal(err)
			}
			cfg.MaxConns, cfg.MinConns = 1, 0
			cfg.ConnConfig.ConnectTimeout = test.connect
			config := Config{Role: RoleHealthMaintenance}
			if test.proof {
				config.recoveryBoot = &recoveryBootProof{Instance: strings.Repeat("1", 32), Boot: strings.Repeat("2", 32), Signing: strings.Repeat("3", 32), PublicHex: strings.Repeat("4", 64)}
			}
			done := make(chan error, 1)
			go func() {
				pool, err := openRecoveryOperationalPool(ctx, config, cfg)
				if pool != nil {
					pool.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("silent PostgreSQL endpoint was accepted")
				}
				if !connected.Load() {
					t.Fatal("test did not reach the unresponsive PostgreSQL endpoint")
				}
			case <-time.After(test.maximum):
				cleanup()
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("startup did not cancel")
				}
				t.Fatal("operational startup exceeded its configured handshake bound")
			}
		})
	}
}
