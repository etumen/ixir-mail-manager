package main

import "context"

const maxMailboxQuota = 1 << 30

type mailboxTemplate struct {
	ID, Name      string
	Quota, Active int
}

func (s *store) mailboxTemplates(ctx context.Context, lang string) ([]mailboxTemplate, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,name,quota,active FROM mailbox_templates ORDER BY rowid")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var templates []mailboxTemplate
	for rows.Next() {
		var item mailboxTemplate
		if err := rows.Scan(&item.ID, &item.Name, &item.Quota, &item.Active); err != nil {
			return nil, err
		}
		if item.Name == "" {
			item.Name = tr(lang, item.ID)
		}
		templates = append(templates, item)
	}
	return templates, rows.Err()
}

func (s *store) saveMailboxTemplate(ctx context.Context, item mailboxTemplate) error {
	_, err := s.db.ExecContext(ctx, "UPDATE mailbox_templates SET name=?, quota=?, active=? WHERE id=?", item.Name, item.Quota, item.Active, item.ID)
	return err
}
