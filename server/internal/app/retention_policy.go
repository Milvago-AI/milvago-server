package app

// Calendar-year arithmetic differs across leap days. Wire admission and
// retention use one fixed horizon, also reflected in erasure-marker expiry.
const maxDataRetentionDays = 1095
