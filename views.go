package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func input(name, label, kind, value string, required bool) field {
	return field{Name: name, Label: label, Type: kind, Value: value, Required: required}
}

func selectField(name, label, value string, choices ...string) field {
	f := input(name, label, "select", value, true)
	for i := 0; i < len(choices); i += 2 {
		f.Options = append(f.Options, option{choices[i], choices[i+1]})
	}
	return f
}

func activeField(value string) field {
	return selectField("active", "status", value, "1", "active", "0", "inactive")
}

func (a *app) populate(ctx context.Context, p *page, c settings, q url.Values) {
	if p.Section == "settings" || p.Section == "accounts" {
		templates, err := a.store.mailboxTemplates(ctx, p.Lang)
		if err != nil && !p.Error {
			p.Error, p.Message = true, "templates_unavailable"
		}
		p.MailboxTemplates = templates
	}
	switch p.Section {
	case "overview":
		a.overview(ctx, p, c, q)
	case "domains":
		a.domains(ctx, p, c, q)
	case "accounts":
		a.accounts(ctx, p, c, q)
	case "smtp":
		a.smtpView(ctx, p, c, q)
	case "monitor":
		a.monitor(ctx, p, c)
	case "settings":
		p.Forms = []form{{"integrations", "save", "settings", []field{
			input("mail_url", "mail_url", "url", c.MailURL, false),
			input("mail_key", "mail_key", "password", "", false),
			input("clear_mail", "clear_mail", "checkbox", "", false),
			input("cloud_token", "cloud_token", "password", "", false),
			input("clear_cloud", "clear_cloud", "checkbox", "", false),
			input("smtp_host", "smtp_host", "text", c.SMTPHost, false),
			selectField("lang", "language", c.Lang, "tr", "Türkçe", "en", "English"),
			selectField("theme", "theme", c.Theme, "dark", "dark", "light", "light"),
		}, false}}
	}
}

func metric(value any) string {
	if value == nil {
		return "—"
	}
	return cell(value) + "%"
}

func mib(value any) string {
	n, err := strconv.ParseInt(cell(value), 10, 64)
	if err != nil {
		return ""
	}
	return strconv.FormatInt(n/(1024*1024), 10)
}

func state(lang string, value any) string {
	switch cell(value) {
	case "0", "false":
		return tr(lang, "inactive")
	case "1", "true":
		return tr(lang, "active")
	case "2":
		return tr(lang, "login_disabled")
	default:
		return cell(value)
	}
}

func numberStatus(length int, err error) string {
	if err != nil {
		return "—"
	}
	return strconv.Itoa(length)
}

func textRows(title string, keys []string, values []row, err error) table {
	t := table{Title: title, Columns: keys}
	if err != nil {
		t.Error = friendly(err)
		return t
	}
	for _, value := range values {
		line := make([]string, 0, len(keys))
		for _, key := range keys {
			line = append(line, cell(value[key]))
		}
		t.Rows = append(t.Rows, line)
	}
	return t
}

func (p *page) addTable(t table) {
	filtered := table{Title: t.Title, Columns: t.Columns, Error: t.Error}
	filter := strings.ToLower(strings.TrimSpace(p.Filter))
	for i, line := range t.Rows {
		if filter != "" && !strings.Contains(strings.ToLower(strings.Join(line, " ")), filter) {
			continue
		}
		filtered.Rows = append(filtered.Rows, line)
		if len(t.Links) > 0 {
			filtered.Links = append(filtered.Links, t.Links[i])
		}
		if len(filtered.Rows) == 250 {
			break
		}
	}
	p.Tables = append(p.Tables, filtered)
}

func (a *app) overview(ctx context.Context, p *page, c settings, q url.Values) {
	var host struct{ CPU, Memory struct{ Usage *float64 } }
	var disk row
	var services map[string]row
	var servicesErr error
	var domainCount, accounts, queue = "—", "—", "—"
	var wg sync.WaitGroup
	wg.Go(func() { _ = a.api.mail(ctx, c, "get/status/host", nil, &host) })
	wg.Go(func() { _ = a.api.mail(ctx, c, "get/status/vmail", nil, &disk) })
	wg.Go(func() { servicesErr = a.api.mail(ctx, c, "get/status/containers", nil, &services) })
	wg.Go(func() { d, e := a.api.mailRows(ctx, c, "get/domain/all"); domainCount = numberStatus(len(d), e) })
	wg.Go(func() { d, e := a.api.mailRows(ctx, c, "get/mailbox/reduced"); accounts = numberStatus(len(d), e) })
	wg.Go(func() { d, e := a.api.mailRows(ctx, c, "get/mailq/all"); queue = numberStatus(len(d), e) })
	domain := hostName(q.Get("domain"))
	p.Domain = domain
	var checks []row
	if validHost(domain) {
		wg.Go(func() {
			deadline, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			checks = dnsHealth(deadline, domain, c.SMTPHost)
			var dkim struct {
				Text     string `json:"dkim_txt"`
				Selector string `json:"dkim_selector"`
			}
			if err := a.api.mail(deadline, c, "get/dkim/"+domain, nil, &dkim); err == nil && selectorLabel.MatchString(dkim.Selector) {
				records, err := net.DefaultResolver.LookupTXT(deadline, dkim.Selector+"._domainkey."+domain)
				ok := len(records) == 1 && sameDNSValue(dnsRecord{Content: strings.Join(records, "")}, dnsRecord{Content: txtValue(dkim.Text)})
				checks = append(checks, row{"check": "DKIM", "value": strings.Join(records, " | "), "ok": err == nil && ok})
			} else {
				checks = append(checks, row{"check": "DKIM", "ok": false})
			}
		})
	}
	wg.Wait()
	cpu, ram := "—", "—"
	if host.CPU.Usage != nil {
		cpu = metric(*host.CPU.Usage)
	}
	if host.Memory.Usage != nil {
		ram = metric(*host.Memory.Usage)
	}
	p.Stats = []stat{
		{"domains", domainCount, "mailcow_domains", "globe"},
		{"accounts", accounts, "mailcow_accounts", "mail"},
		{"queue", queue, "waiting_delivery", "layers"},
		{"cpu", cpu, "mailcow_host", "cpu"},
		{"memory", ram, "mailcow_host", "memory"},
		{"disk", cell(disk["used_percent"]), fmt.Sprintf("%s / %s", cell(disk["used"]), cell(disk["total"])), "disk"},
	}
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]row, 0, len(services))
	for _, name := range names {
		item := services[name]
		if item == nil {
			continue
		}
		item["name"] = name
		rows = append(rows, item)
	}
	p.addTable(textRows("services", []string{"name", "state", "started_at"}, rows, servicesErr))
	if len(checks) > 0 {
		for _, check := range checks {
			if check["ok"] == true {
				check["state"] = tr(p.Lang, "healthy")
			} else {
				check["state"] = tr(p.Lang, "check_needed")
			}
		}
		p.addTable(textRows("dns_health", []string{"check", "value", "state"}, checks, nil))
	}
	if domain != "" && checks == nil {
		p.Message, p.Error = "invalid", true
	}
}

func (a *app) domains(ctx context.Context, p *page, c settings, q url.Values) {
	rows, err := a.api.mailRows(ctx, c, "get/domain/all")
	t := table{Title: "registered_domains", Columns: []string{"domain", "description", "mailbox_count", "alias_limit", "status"}}
	if err != nil {
		t.Error = friendly(err)
	}
	selected := q.Get("edit")
	var current row
	for _, r := range rows {
		name := cell(r["domain_name"])
		t.Rows = append(t.Rows, []string{name, cell(r["description"]), cell(r["mboxes_in_domain"]), cell(r["max_num_aliases_for_domain"]), state(p.Lang, r["active"])})
		t.Links = append(t.Links, "/domains?edit="+url.QueryEscape(name)+"#forms")
		if selected == name {
			current = r
		}
	}
	p.addTable(t)
	fields := []field{
		input("domain", "domain", "text", selected, true),
		input("description", "description", "text", "", false),
		input("mailboxes", "mailbox_limit", "number", "", false),
		input("aliases", "alias_limit", "number", "", false),
		input("defquota", "default_quota", "number", "", false),
		input("maxquota", "mailbox_quota_limit", "number", "", false),
		input("quota", "domain_quota", "number", "", false),
		activeField("1"),
	}
	name, action := "new_domain", "domain-add"
	if current != nil {
		fields[0].Type = "fixed"
		fields[1].Value = cell(current["description"])
		fields[2].Value = cell(current["max_num_mboxes_for_domain"])
		fields[3].Value = cell(current["max_num_aliases_for_domain"])
		fields[4].Value = mib(current["def_new_mailbox_quota"])
		fields[5].Value = mib(current["max_quota_for_mbox"])
		fields[6].Value = mib(current["max_quota_for_domain"])
		fields[7].Value = cell(current["active"])
		name, action = "edit_domain", "domain-edit"
	}
	for i := 1; i < len(fields); i++ {
		if fields[i].Value == "—" {
			fields[i].Value = ""
		}
	}
	p.Forms = append(p.Forms, form{name, "save", action, fields, true},
		form{"dns_plan", "review", "dns-preview", []field{input("domain", "domain", "text", selected, true), selectField("policy", "dmarc_policy", "none", "none", "none", "quarantine", "quarantine", "reject", "reject")}, false},
		form{"dkim", "generate", "dkim-add", []field{input("domain", "domain", "text", selected, true)}, true})
}

func (a *app) accounts(ctx context.Context, p *page, c settings, q url.Values) {
	var boxes, aliases []row
	var boxErr, aliasErr error
	var wg sync.WaitGroup
	wg.Go(func() { boxes, boxErr = a.api.mailRows(ctx, c, "get/mailbox/all") })
	wg.Go(func() { aliases, aliasErr = a.api.mailRows(ctx, c, "get/alias/all") })
	wg.Wait()
	selected := q.Get("edit")
	selectedAlias := q.Get("alias")
	var mailbox, alias row
	t := table{Title: "registered_accounts", Columns: []string{"address", "name", "quota_mib", "used_percent", "status"}}
	if boxErr != nil {
		t.Error = friendly(boxErr)
	}
	for _, r := range boxes {
		address := cell(r["username"])
		t.Rows = append(t.Rows, []string{address, cell(r["name"]), mib(r["quota"]), cell(r["percent_in_use"]), state(p.Lang, r["active"])})
		t.Links = append(t.Links, "/accounts?edit="+url.QueryEscape(address)+"#forms")
		if selected == address {
			mailbox = r
		}
	}
	p.addTable(t)
	t = table{Title: "aliases", Columns: []string{"address", "destinations", "status"}}
	if aliasErr != nil {
		t.Error = friendly(aliasErr)
	}
	for _, r := range aliases {
		id := cell(r["id"])
		t.Rows = append(t.Rows, []string{cell(r["address"]), cell(r["goto"]), state(p.Lang, r["active"])})
		link := ""
		if regularAlias(r) {
			link = "/accounts?alias=" + url.QueryEscape(id) + "#forms"
		}
		t.Links = append(t.Links, link)
		if selectedAlias == id && link != "" {
			alias = r
		}
	}
	p.addTable(t)
	fields := []field{input("address", "address", "email", selected, true), input("name", "name", "text", "", true),
		input("quota", "quota_mib", "number", "", false), input("password", "password", "password", "", true), activeField("1")}
	name, action := "new_account", "mailbox-add"
	if mailbox != nil {
		fields[0].Type = "fixed"
		fields[1].Value = cell(mailbox["name"])
		if fields[1].Value == "—" {
			fields[1].Value = ""
		}
		fields[2].Value = mib(mailbox["quota"])
		fields[3].Required = false
		fields[3].Label = "optional_password"
		fields[4].Value = cell(mailbox["active"])
		fields[4].Options = append(fields[4].Options, option{"2", "login_disabled"})
		name, action = "edit_account", "mailbox-edit"
	}
	p.Forms = append(p.Forms, form{name, "save", action, fields, true})
	fields = []field{input("address", "alias_address", "text", "", true), input("destinations", "destinations", "text", "", true), activeField("1")}
	name, action = "new_alias", "alias-add"
	if alias != nil {
		fields[0].Value = cell(alias["address"])
		fields[1].Value = cell(alias["goto"])
		fields[2].Value = cell(alias["active"])
		fields = append(fields, input("id", "id", "hidden", selectedAlias, true))
		name, action = "edit_alias", "alias-edit"
	}
	p.Forms = append(p.Forms, form{name, "save", action, fields, true})
}

func (a *app) smtpView(ctx context.Context, p *page, c settings, q url.Values) {
	p.Forms = []form{
		{"smtp_tls", "check", "smtp-check", []field{selectField("port", "port", "587", "587", "587 · STARTTLS", "465", "465 · TLS")}, false},
		{"test_mail", "send", "smtp-send", []field{selectField("port", "port", "587", "587", "587 · STARTTLS", "465", "465 · TLS"), input("address", "address", "email", "", true), input("password", "app_password", "password", "", true), input("recipient", "recipient", "email", "", true)}, true},
		{"create_app_password", "create", "app-password", []field{input("address", "address", "email", "", true), input("name", "app_name", "text", "", true), input("password", "app_password", "password", "", true)}, true},
	}
	if address, ok := emailAddress(q.Get("mailbox")); ok {
		rows, err := a.api.mailRows(ctx, c, "get/app-passwd/all/"+url.PathEscape(address))
		p.addTable(textRows("app_passwords", []string{"name", "active", "created"}, rows, err))
	}
}

func (a *app) monitor(ctx context.Context, p *page, c settings) {
	var queue, quarantine, logs []row
	var stats row
	var queueErr, quarantineErr, logsErr, statsErr error
	var wg sync.WaitGroup
	wg.Go(func() { queue, queueErr = a.api.mailRows(ctx, c, "get/mailq/all") })
	wg.Go(func() { quarantine, quarantineErr = a.api.mailRows(ctx, c, "get/quarantine/all") })
	wg.Go(func() { logs, logsErr = a.api.mailRows(ctx, c, "get/logs/postfix/100") })
	wg.Go(func() { statsErr = a.api.mail(ctx, c, "get/logs/rspamd-stats", nil, &stats) })
	wg.Wait()
	for _, item := range queue {
		if recipients, ok := item["recipients"].([]any); ok {
			var addresses []string
			for _, recipient := range recipients {
				if parts, ok := recipient.(map[string]any); ok {
					addresses = append(addresses, cell(parts["address"])+" · "+cell(parts["delay_reason"]))
				}
			}
			item["recipients"] = strings.Join(addresses, " | ")
		}
	}
	failures := make([]row, 0, len(logs))
	for _, item := range logs {
		message := strings.ToLower(cell(item["message"]))
		if strings.Contains(message, "status=deferred") || strings.Contains(message, "status=bounced") || strings.Contains(message, "reject:") || strings.Contains(message, "sasl authentication failed") || strings.Contains(message, "warning:") {
			failures = append(failures, item)
		}
	}
	p.addTable(textRows("queue", []string{"queue_id", "queue_name", "sender", "recipients", "arrival_time"}, queue, queueErr))
	p.addTable(textRows("delivery_errors", []string{"time", "program", "priority", "message"}, failures, logsErr))
	p.addTable(textRows("quarantine", []string{"subject", "sender", "rcpt", "action", "score", "created"}, quarantine, quarantineErr))
	var spam []row
	if stats != nil {
		spam = append(spam, stats)
	}
	p.addTable(textRows("spam", []string{"scanned", "learned", "spam_count", "ham_count"}, spam, statsErr))
	t := table{Title: "audit", Columns: []string{"time", "actor", "action", "target", "status"}}
	records, err := a.store.db.QueryContext(ctx, "SELECT time,actor,action,target,status FROM audit ORDER BY id DESC LIMIT 250")
	if err == nil {
		defer records.Close()
		for records.Next() {
			line := make([]string, 5)
			if err = records.Scan(&line[0], &line[1], &line[2], &line[3], &line[4]); err != nil {
				break
			}
			line[2] = tr(p.Lang, line[2])
			line[4] = tr(p.Lang, line[4])
			t.Rows = append(t.Rows, line)
		}
		if err == nil {
			err = records.Err()
		}
	}
	if err != nil {
		t.Error = "provider_error"
	}
	p.addTable(t)
}
