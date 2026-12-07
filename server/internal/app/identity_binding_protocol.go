package app

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
)

//go:embed identity_binding_protocol.sql
var identityBindingProtocolSQL string

// Handlers select this protocol only when its storage and every entry are
// explicitly installed. Default activation still needs bootstrap, erasure and
// ingest admission to share the same protocol.
func initializeIdentityBindingProtocol(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if tx == nil || runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid identity binding principals")
	}
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := preflightIdentityBindingProtocol(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeIdentityBindingWindows(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, identityBindingProtocolSQL); err != nil {
			return err
		}
		for _, function := range identityBindingFunctions() {
			for _, role := range []string{runtimeRole, projectorRole} {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+function.signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
			if function.definer {
				if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+function.signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
					return err
				}
			}
		}
		return validateIdentityBindingProtocolContract(ctx, tx, runtimeRole, projectorRole, false, true)
	})
}
