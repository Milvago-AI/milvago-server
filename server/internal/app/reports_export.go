package app

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5"
	"net/http"
)

func (a *App) exportReports(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if !hasPermission(s.Permissions, permReportsAggregate) {
		return forbidden()
	}
	breakdown := r.URL.Query().Get("breakdown")
	columns := reportExportColumns(breakdown, Edition == "commercial")
	if columns == nil {
		return bad("Invalid breakdown.")
	}
	p, err := a.readPrivacy(r.Context(), tx, s.OrganizationID)
	if err != nil {
		return err
	}
	rows, err := tx.Query(r.Context(), "SELECT week_start::text,report FROM aggregate_reports WHERE expires_at>now() AND k >= $1 ORDER BY week_start DESC LIMIT 53", p.Config.K)
	if err != nil {
		return err
	}
	defer rows.Close()
	var buf bytes.Buffer
	buf.WriteString("\uFEFFsep=;\r\n")
	out := csv.NewWriter(&buf)
	out.Comma = ';'
	out.UseCRLF = true
	header := append([]string{"week"}, columns...)
	if breakdown == "teams" || breakdown == "groups" {
		header[1] = breakdown // The published name of the column predates the totals.
	}
	if err = out.Write(header); err != nil {
		return err
	}
	for rows.Next() {
		var week string
		var raw []byte
		if err = rows.Scan(&week, &raw); err != nil {
			return err
		}
		if err = writeReportCells(out, &buf, week, reportExportFields[breakdown], columns, raw); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	out.Flush()
	if err = out.Error(); err != nil {
		return err
	}
	if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "reports.export", breakdown); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=reports.csv")
	_, err = w.Write(buf.Bytes())
	return err
}

// reportExportFields names the part of a weekly report each breakdown exports.
var reportExportFields = map[string]string{"teams": "cells", "groups": "group_cells",
	"services": "services", "service-members": "service_members"}

func reportExportColumns(breakdown string, sensitivity bool) []string {
	totals := []string{"provider", "prompts", "responses", "blocked"}
	if sensitivity {
		totals = append(totals, "sensitive")
	}
	switch breakdown {
	case "teams":
		return []string{"team", "tool", "provider", "model", "prompts", "responses", "subjects"}
	case "groups":
		return []string{"group", "tool", "provider", "model", "prompts", "responses", "subjects"}
	case "services":
		return totals
	case "service-members":
		return append([]string{"name"}, totals...)
	}
	return nil
}

func writeReportCells(out *csv.Writer, buf *bytes.Buffer, week, field string, columns []string, raw []byte) error {
	var report map[string]json.RawMessage
	if err := json.Unmarshal(raw, &report); err != nil {
		return err
	}
	if report[field] == nil {
		return nil
	}
	var cells []map[string]any
	if err := json.Unmarshal(report[field], &cells); err != nil {
		return err
	}
	for _, cell := range cells {
		line := []string{week}
		for _, k := range columns {
			v := ""
			if cell[k] != nil {
				v = csvSafe(fmt.Sprint(cell[k]))
			}
			line = append(line, v)
		}
		if err := out.Write(line); err != nil {
			return err
		}
		if buf.Len() > 16<<20 {
			return bad("Report export too large.")
		}
	}
	return nil
}
