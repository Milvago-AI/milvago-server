package app

import (
	"errors"
	"os"
	"regexp"
	"strconv"
)

func loadProjectorConfig() (Config, error) {
	c := Config{Role: RoleProjector, DatabaseURL: os.Getenv("PROJECTOR_DATABASE_URL"), ProjectorRole: env("DB_PROJECTOR_ROLE", "milvago_projector")}
	if env("EDITION", Edition) != Edition {
		return Config{}, errors.New("EDITION does not match the compiled server composition")
	}
	if c.DatabaseURL == "" {
		return Config{}, errors.New("PROJECTOR_DATABASE_URL is required")
	}
	if !regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`).MatchString(c.ProjectorRole) {
		return Config{}, errors.New("invalid DB_PROJECTOR_ROLE")
	}
	connections, err := strconv.Atoi(env("MILVAGO_PROJECTOR_CONNECTIONS", "2"))
	if err != nil || connections < 2 || connections > 4 {
		return Config{}, errors.New("MILVAGO_PROJECTOR_CONNECTIONS must be between 2 and 4")
	}
	c.ProjectorConnections = connections
	return c, nil
}
