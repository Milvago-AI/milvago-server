package app

import "github.com/jackc/pgx/v5"

// Only the fixed-width hexadecimal UUID grammar may enter this command. Device
// workloads already resolve this identifier from PostgreSQL before opening a
// transaction. Other inputs retain the parameterized tenant setup path.
func deviceTenantBeginOptions(org string) (pgx.TxOptions, bool) {
	if !readmodelUUIDPattern.MatchString(org) {
		return pgx.TxOptions{}, false
	}
	// pgx drains every result of the simple-query BEGIN before returning its Tx.
	// LOCAL scope and the existing durability wrapper still own commit/rollback;
	// this saves a network round trip without retaining context across requests.
	return pgx.TxOptions{BeginQuery: "begin; SELECT set_config('milvago.organization_id','" + org + "',true)"}, true
}
