package app

// pg_constraint has no index on confrelid. Foreign keys register dependencies
// on the referenced relation/columns, so seek pg_depend's reference index first
// and then check the actual constraint by OID. Keep column numbers and dependency
// types unrestricted: composite and partitioned foreign keys remain visible.
// The lateral barrier prevents flattening this into another whole-catalog scan.
// This fragment is used only with the fixed outer relation alias c.
const historicalIncomingForeignKeysSQL = `SELECT k.oid
 FROM LATERAL(SELECT d.objid FROM pg_catalog.pg_depend d
 WHERE d.refclassid='pg_catalog.pg_class'::regclass AND d.refobjid=c.oid
 AND d.classid='pg_catalog.pg_constraint'::regclass OFFSET 0) dependency
 JOIN pg_catalog.pg_constraint k ON k.oid=dependency.objid
 WHERE k.contype='f' AND k.confrelid=c.oid`
