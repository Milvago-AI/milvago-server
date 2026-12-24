package app

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5"
	"slices"
)

// PreviewAccessMigration reads only authorization data and reports counts,
// never names, key material or account identifiers.
func PreviewAccessMigration(ctx context.Context, conn *pgx.Conn) (map[string]int, error) {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	stats := map[string]int{"organizations": 0, "roles_changed": 0, "keys_changed": 0, "keys_revoked": 0, "blocked": 0}
	var done bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM public.schema_migrations WHERE version=20261215)").Scan(&done); err != nil {
		return nil, err
	}
	if done {
		stats["already_migrated"] = 1
		return stats, nil
	}
	rows, err := tx.Query(ctx, "SELECT id::text FROM public.organizations ORDER BY id")
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	stats["organizations"] = len(ids)
	for _, org := range ids {
		if _, err = tx.Exec(ctx, sqlSetOrganizationContext, org); err != nil {
			return nil, err
		}
		rows, err = tx.Query(ctx, `SELECT name,permissions,builtin,false FROM public.roles WHERE organization_id=$1
 UNION ALL SELECT '',permissions,false,true FROM public.api_keys WHERE organization_id=$1 AND revoked_at IS NULL AND expires_at>now()`, org)
		if err != nil {
			return nil, err
		}
		found := map[string]bool{}
		for rows.Next() {
			var item accessRecord
			var builtin bool
			if err = rows.Scan(&item.Name, &item.Rights, &builtin, &item.Key); err != nil {
				rows.Close()
				return nil, err
			}
			rights, reserved := builtinRolePermissions[item.Name]
			if reserved {
				found[item.Name] = true
			}
			if builtin != reserved {
				stats["blocked"]++
				continue
			}
			if !builtin {
				rights, err = migratedRights(item)
				if err != nil {
					stats["blocked"]++
					continue
				}
			}
			if item.Key && len(rights) == 0 {
				stats["keys_revoked"]++
				continue
			}
			slices.Sort(item.Rights)
			if !slices.Equal(rights, item.Rights) {
				if item.Key {
					stats["keys_changed"]++
				} else {
					stats["roles_changed"]++
				}
			}
		}
		if err = rows.Err(); err != nil {
			return nil, fmt.Errorf("read rights: %w", err)
		}
		stats["roles_changed"] += len(builtinRolePermissions) - len(found)
	}
	return stats, nil
}
