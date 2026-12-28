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
	if breakdown != "teams" && breakdown != "groups" {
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
	if err = out.Write([]string{"week", breakdown, "tool", "provider", "model", "prompts", "responses", "subjects"}); err != nil {
		return err
	}
	for rows.Next() {
		var week string
		var raw []byte
		if err = rows.Scan(&week, &raw); err != nil {
			return err
		}
		if err = writeReportCells(out, &buf, week, breakdown, raw); err != nil {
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

func writeReportCells(out *csv.Writer, buf *bytes.Buffer, week, breakdown string, raw []byte) error {
	var report map[string]json.RawMessage
	if err := json.Unmarshal(raw, &report); err != nil {
		return err
	}
	field, name := "cells", "team"
	if breakdown == "groups" {
		field, name = "group_cells", "group"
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
		for _, k := range []string{name, "tool", "provider", "model", "prompts", "responses", "subjects"} {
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
