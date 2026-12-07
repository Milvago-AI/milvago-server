package app

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

const historicalReaderProtocolGuard = ` -- A transaction-local capability, not an authorization credential. Older
 -- binaries must not read encrypted selections they cannot revalidate.
 IF current_setting('milvago.historical_reader_protocol',true) IS DISTINCT FROM '1' THEN
  RETURN NULL;
 END IF;
`

// The existing owner/advisory transaction pins installation. Only the complete
// known previous contract can advance; unknown bodies or weakened ACLs refuse.
func upgradeHistoricalReaderAuthority(ctx context.Context, tx pgx.Tx, role string) error {
	if err := requireHistoricalAuthorityContract(ctx, tx, role, historicalAuthoritySQL); err == nil {
		return nil
	}
	canonical := strings.ReplaceAll(historicalAuthoritySQL, "\r\n", "\n")
	if strings.Count(canonical, historicalReaderProtocolGuard) != 1 {
		return errHistoricalArtifactEvidence
	}
	previous := strings.Replace(canonical, historicalReaderProtocolGuard, "", 1)
	if err := requireHistoricalAuthorityContract(ctx, tx, role, previous); err != nil {
		return err
	}
	start := strings.Index(canonical, "CREATE FUNCTION public.historical_authority_scope(")
	end := strings.Index(canonical, "END $scope$;")
	if start < 0 || end < start {
		return errHistoricalArtifactEvidence
	}
	definition := canonical[start : end+len("END $scope$;")]
	definition = strings.Replace(definition, "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
	if _, err := tx.Exec(ctx, definition); err != nil {
		return err
	}
	return requireHistoricalAuthorityContract(ctx, tx, role, historicalAuthoritySQL)
}
