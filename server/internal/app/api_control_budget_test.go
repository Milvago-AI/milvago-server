package app

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAPIControlConnectionConfigurationIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"unset", "", true}, {"one", "1", true}, {"two", "2", true}, {"eight", "8", true}, {"fourteen", "14", true},
		{"fifteen", "15", true}, {"sixteen", "16", true},
		{"zero", "0", false}, {"negative", "-1", false}, {"above-ceiling", "17", false},
		{"overflow", "99999999999999999999999999999999999", false},
		{"image", "image.png", false}, {"fraction", "8.0", false},
		{"signed", "+8", false}, {"leading-zero", "08", false},
		{"whitespace", " 8", false}, {"newline", "8\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MILVAGO_API_CONTROL_CONNECTIONS", tc.raw)
			configuration := Config{Role: RoleAPI}
			err := loadRuntimeConfig(&configuration)
			if (err == nil) != tc.valid {
				t.Fatal("API control budget accepted an invalid value or rejected a valid value")
			}
			if !tc.valid && err.Error() != "MILVAGO_API_CONTROL_CONNECTIONS requires an API process and an integer from 1 to 16" {
				t.Fatal("configuration error reflected its untrusted value")
			}
		})
	}
	for _, role := range []string{RoleMaintenance, RoleExports, RoleMigrate} {
		t.Run(role, func(t *testing.T) {
			t.Setenv("MILVAGO_API_CONTROL_CONNECTIONS", "8")
			configuration := Config{Role: role}
			if loadRuntimeConfig(&configuration) == nil {
				t.Fatal("API-only pool override was accepted by an operational process")
			}
		})
	}
}

func TestAPIExtraIngestConnectionConfigurationIsBounded(t *testing.T) {
	const variable = "MILVAGO_API_EXTRA_INGEST_CONNECTIONS"
	for _, tc := range []struct {
		name, role, raw string
		want            int32
		invalid         bool
	}{
		{"default", RoleAPI, "", 0, false},
		{"zero", RoleAPI, "0", 0, false},
		{"one", RoleAPI, "1", 1, false},
		{"two", RoleAll, "2", 2, false},
		{"three", RoleAPI, "3", 3, false},
		{"four", RoleAll, "4", 4, false},
		{"negative", RoleAPI, "-1", 0, true},
		{"over-limit", RoleAPI, "5", 0, true},
		{"noncanonical", RoleAPI, "02", 0, true},
		{"whitespace", RoleAPI, "2\n", 0, true},
		{"noninteger", RoleAPI, "image.png", 0, true},
		{"worker-unset", RoleProjector, "", 0, false},
		{"worker-explicit", RoleProjector, "2", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MILVAGO_API_CONTROL_CONNECTIONS", "")
			t.Setenv(variable, tc.raw)
			config := Config{Role: tc.role, APIExtraIngestConnections: 2}
			err := loadRuntimeConfig(&config)
			if tc.invalid {
				if err == nil || err.Error() != variable+" requires an API process and an integer from 0 to 4" {
					t.Fatal("invalid additional ingestion budget was accepted or reflected in the error")
				}
				return
			}
			if err != nil || config.APIExtraIngestConnections != tc.want {
				t.Fatal("additional ingestion budget did not match the configuration", err)
			}
		})
	}
	for _, config := range []Config{
		{Role: RoleAPI, APIExtraIngestConnections: 5},
		{Role: RoleAPI, APIExtraIngestConnections: -1},
		{Role: RoleMaintenance, APIExtraIngestConnections: 1},
	} {
		if _, err := OpenRuntimeDatabase(t.Context(), config); err == nil || err.Error() != "invalid additional API ingestion connection budget" {
			t.Fatal("programmatic ingestion configuration escaped its bound", err)
		}
	}
}

func TestAPIControlOverridePreservesTransportAndOperationalBudget(t *testing.T) {
	f := newObservabilityFixture(t)
	for _, tc := range []struct {
		name, role, override         string
		urlMax, minimum, minimumIdle int
		want                         int32
		badMinimum                   bool
	}{
		{"api-ceiling", RoleAPI, "", 128, 0, 0, 8, false},
		{"legacy-url-kept", RoleAPI, "8", 4, 0, 0, 8, false},
		{"measured-profile", RoleAPI, "14", 4, 0, 0, 14, false},
		{"maximum-profile", RoleAPI, "16", 4, 0, 0, 16, false},
		{"combined", RoleAll, "8", 4, 0, 0, 8, false},
		{"implicit-combined", "", "8", 4, 0, 0, 8, false},
		{"smaller-operator-budget", RoleAPI, "2", 4, 0, 0, 2, false},
		{"operational-ceiling", RoleMaintenance, "", 128, 0, 0, 4, false},
		{"api-minimum", RoleAPI, "8", 128, 5, 0, 8, false},
		{"api-idle-minimum", RoleAPI, "8", 128, 0, 5, 8, false},
		{"api-minimum-too-large", RoleAPI, "8", 128, 9, 0, 0, true},
		{"smaller-budget-minimum", RoleAPI, "2", 128, 3, 0, 0, true},
		{"smaller-budget-idle-minimum", RoleAPI, "2", 128, 0, 3, 0, true},
		{"operational-minimum", RoleMaintenance, "", 128, 5, 0, 0, true},
		{"operational-idle-minimum", RoleMaintenance, "", 128, 0, 5, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MILVAGO_API_CONTROL_CONNECTIONS", tc.override)
			configuration := f.a.config
			configuration.Role, configuration.MigrationURL = tc.role, ""
			if err := loadRuntimeConfig(&configuration); err != nil {
				t.Fatal(err)
			}
			dsn, err := url.Parse(configuration.DatabaseURL)
			if err != nil {
				t.Fatal("invalid fixture database URL")
			}
			query := dsn.Query()
			query.Set("pool_max_conns", strconv.Itoa(tc.urlMax))
			query.Set("pool_min_conns", strconv.Itoa(tc.minimum))
			query.Set("pool_min_idle_conns", strconv.Itoa(tc.minimumIdle))
			query.Set("connect_timeout", "3")
			query.Set("sslmode", "disable")
			dsn.RawQuery = query.Encode()
			configuration.DatabaseURL = dsn.String()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pool, err := OpenRuntimeDatabase(ctx, configuration)
			if tc.badMinimum {
				if pool != nil {
					pool.Close()
				}
				if err == nil || !strings.Contains(err.Error(), "pool_min_") {
					t.Fatal("minimum connections escaped the process connection ceiling")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			if pool.Stat().MaxConns() != tc.want || pool.Config().ConnString() != configuration.DatabaseURL {
				t.Fatal("pool budget was not applied independently of the database URL")
			}
			connection := pool.Config().ConnConfig
			if connection.User != configuration.RuntimeRole || connection.TLSConfig != nil || connection.ConnectTimeout != 3*time.Second {
				t.Fatal("pool override changed the database principal or transport settings")
			}
			if err := pool.Ping(ctx); err != nil {
				t.Fatal("bounded runtime pool could not reach its owned database", err)
			}
		})
	}
}

func TestServingPoolMinimaStayScopedToControl(t *testing.T) {
	f := newObservabilityFixture(t)
	t.Setenv("MILVAGO_API_CONTROL_CONNECTIONS", "")
	configuration := f.a.config
	configuration.Role, configuration.MigrationURL = RoleAPI, ""
	if err := loadRuntimeConfig(&configuration); err != nil {
		t.Fatal(err)
	}
	dsn, err := url.Parse(configuration.DatabaseURL)
	if err != nil {
		t.Fatal("invalid fixture database URL")
	}
	query := dsn.Query()
	query.Set("pool_max_conns", "128")
	query.Set("pool_min_idle_conns", "2")
	dsn.RawQuery = query.Encode()
	configuration.DatabaseURL = dsn.String()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	control, err := OpenRuntimeDatabase(ctx, configuration)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	api, err := New(ctx, configuration, control, f.a.log)
	if err != nil {
		t.Fatal(err)
	}
	defer api.CloseDiscovery()
	if err := api.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer api.CloseServingPools()
	if control.Config().MinIdleConns != 2 || api.readDB.Config().MinIdleConns != 0 || api.ingestDB.Config().MinIdleConns != 0 {
		t.Fatal("independent workload pools inherited the control-only idle minimum")
	}
}
