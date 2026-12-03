package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var errBusy = errors.New("busy")

func (a *app) audited(ctx context.Context, action, target string, apply func() error) error {
	id, err := a.store.auditStart(ctx, a.user, action, target)
	if err != nil {
		return err
	}
	err = apply()
	status := "success"
	if err != nil {
		status = "failed"
		// Provider errors never contain request bodies or credentials.
		log.Printf("operation %s failed: %v", action, err)
	}
	if updateErr := a.store.auditFinish(id, status); updateErr != nil {
		log.Printf("audit %d status update failed: %v", id, updateErr)
	}
	return err
}

func (a *app) action(w http.ResponseWriter, r *http.Request) {
	ctx, values := r.Context(), r.PostForm
	operation := values.Get("operation")
	path, writes := actionTarget(operation)
	if path == "" {
		http.NotFound(w, r)
		return
	}
	c, digest, err := a.store.settings(ctx)
	if err != nil {
		http.Error(w, "Configuration unavailable", 503)
		return
	}
	p := a.base(r, c, sectionFor(path))
	p.Target = path
	if writes && !a.writes {
		err = errReadOnly
	} else if writes || operation == "settings" {
		if !a.changeMu.TryLock() {
			err = errBusy
		} else {
			defer a.changeMu.Unlock()
			// Reload inside the write lock so a preceding settings change cannot redirect a pending mutation.
			c, digest, err = a.store.settings(ctx)
			if err == nil {
				err = a.performAction(ctx, operation, values, c, digest, &p)
			}
		}
	} else {
		err = a.performAction(ctx, operation, values, c, digest, &p)
	}
	if err != nil {
		p.Error, p.Message = true, friendly(err)
		var fieldErr fieldValidationError
		if errors.As(err, &fieldErr) && (operation == "mailbox-add" || operation == "mailbox-edit" || operation == "app-password") {
			// Restore non-secret input only; require password re-entry.
			p.Path, p.Target = path, ""
			p.SelectedTemplate = values.Get("mailbox_template")
			q := url.Values{}
			if operation == "mailbox-edit" {
				q.Set("edit", values.Get("address"))
			}
			a.populate(ctx, &p, c, q)
			for i := range p.Forms {
				if p.Forms[i].Action != operation {
					continue
				}
				for j := range p.Forms[i].Fields {
					f := &p.Forms[i].Fields[j]
					switch f.Name {
					case "address", "name", "quota", "active":
						if f.Type != "fixed" {
							f.Value = values.Get(f.Name)
						}
					}
				}
			}
		}
		if r.Header.Get("HX-Request") != "true" {
			p.HTTPStatus = http.StatusUnprocessableEntity
		}
		a.render(w, r, p, "")
		return
	}
	if operation == "dns-preview" || operation == "smtp-check" || operation == "smtp-send" {
		a.render(w, r, p, "")
		return
	}
	redirect(w, r, path+"?result=saved")
}

func actionTarget(operation string) (string, bool) {
	switch operation {
	case "settings", "mailbox-template-save":
		return "/settings", false
	case "domain-add", "domain-edit", "dkim-add", "dns-apply":
		return "/domains", true
	case "dns-preview":
		return "/domains", false
	case "mailbox-add", "mailbox-edit", "alias-add", "alias-edit":
		return "/accounts", true
	case "smtp-check":
		return "/smtp", false
	case "smtp-send", "app-password":
		return "/smtp", true
	default:
		return "", false
	}
}

func (a *app) performAction(ctx context.Context, op string, v url.Values, c settings, digest []byte, p *page) error {
	session := ctx.Value(sessionKey{}).(session)
	domain := hostName(v.Get("domain"))
	switch op {
	case "mailbox-template-save":
		id := v.Get("mailbox_template")
		switch id {
		case "template_staff", "template_support", "template_application":
		default:
			return errInvalid
		}
		name := strings.TrimSpace(v.Get("template_name"))
		if len(name) == 0 || len(name) > 80 || strings.ContainsAny(name, "\r\n") {
			return errInvalid
		}
		if name == tr(c.Lang, id) {
			name = ""
		}
		quota, err := integer(v.Get("quota"), 0, maxMailboxQuota)
		if err != nil {
			return fieldValidationError("invalid_mail_quota")
		}
		active, err := integer(v.Get("active"), 0, 1)
		if err != nil {
			return fieldValidationError("invalid_mail_status")
		}
		return a.audited(ctx, op, id, func() error {
			return a.store.saveMailboxTemplate(ctx, mailboxTemplate{ID: id, Name: name, Quota: quota, Active: active})
		})
	case "settings":
		var err error
		c.MailURL, err = mailEndpoint(strings.TrimSpace(v.Get("mail_url")))
		if err != nil {
			return err
		}
		c.SMTPHost = hostName(v.Get("smtp_host"))
		if c.SMTPHost != "" && !validHost(c.SMTPHost) {
			return errInvalid
		}
		c.Lang, c.Theme = v.Get("lang"), v.Get("theme")
		if (c.Lang != "tr" && c.Lang != "en") || (c.Theme != "light" && c.Theme != "dark") {
			return errInvalid
		}
		for _, entry := range []struct {
			key, clear string
			secret     *string
		}{
			{"mail_key", "clear_mail", &c.MailKey}, {"cloud_token", "clear_cloud", &c.CloudToken},
		} {
			value := strings.TrimSpace(v.Get(entry.key))
			if len(value) > 1024 || strings.ContainsAny(value, "\r\n") {
				return errInvalid
			}
			if v.Get(entry.clear) == "on" {
				*entry.secret = ""
			} else if value != "" {
				*entry.secret = value
			}
		}
		return a.audited(ctx, op, "configuration", func() error { return a.store.saveSettings(ctx, c) })
	case "dns-preview":
		deadline, cancel := context.WithTimeout(ctx, 22*time.Second)
		defer cancel()
		plan, err := a.api.planDNS(deadline, c, digest, domain, v.Get("policy"))
		if err != nil {
			return err
		}
		a.store.cleanup(deadline)
		p.Domain, p.DNSZone, p.Changes = domain, plan.ZoneName, plan.Changes
		p.Message = "dns_no_changes"
		if len(plan.Changes) == 0 {
			return nil
		}
		p.Message = "review_dns"
		if !a.writes {
			return nil
		}
		p.PlanID, err = a.store.savePlan(deadline, session.owner, plan)
		return err
	case "dns-apply":
		deadline, cancel := context.WithTimeout(ctx, 32*time.Second)
		defer cancel()
		plan, err := a.store.takePlan(deadline, v.Get("plan"), session.owner)
		if err != nil {
			return err
		}
		fresh, err := a.api.planDNS(deadline, c, digest, plan.Domain, plan.Policy)
		if err != nil {
			return err
		}
		if !samePlan(plan, fresh) {
			return errStale
		}
		return a.audited(deadline, op, plan.Domain, func() error { return a.api.applyDNS(deadline, c, fresh) })
	case "domain-add", "domain-edit", "dkim-add":
		if !validHost(domain) {
			return errInvalid
		}
		if op == "dkim-add" {
			return a.mailWrite(ctx, c, op, domain, "add/dkim", row{"domains": domain, "key_size": 2048, "dkim_selector": "dkim"})
		}
		description := strings.TrimSpace(v.Get("description"))
		if len(description) > 255 {
			return errInvalid
		}
		active, err := integer(v.Get("active"), 0, 1)
		if err != nil {
			return err
		}
		attr := row{"active": active, "description": description}
		for _, key := range []string{"mailboxes", "aliases", "defquota", "maxquota", "quota"} {
			if v.Get(key) == "" {
				continue
			}
			value, err := integer(v.Get(key), 0, 1<<30)
			if err != nil {
				return err
			}
			attr[key] = value
		}
		if op == "domain-add" {
			attr["domain"] = domain
			attr["key_size"] = 2048
			attr["dkim_selector"] = "dkim"
			attr["restart_sogo"] = 0
			return a.mailWrite(ctx, c, op, domain, "add/domain", attr)
		}
		return a.mailWrite(ctx, c, op, domain, "edit/domain", editPayload(domain, attr))
	case "mailbox-add", "mailbox-edit", "app-password", "smtp-send", "smtp-check":
		address, valid := emailAddress(v.Get("address"))
		password := v.Get("password")
		if op == "smtp-check" {
			tls, err := smtpCheck(ctx, c.SMTPHost, v.Get("port"), "", "", "")
			if err == nil {
				p.Message = "tls_ok"
				p.Domain = tls
			}
			return err
		}
		if !valid {
			return fieldValidationError("invalid_address")
		}
		if len(password) > 1024 {
			return fieldValidationError("invalid_mail_password")
		}
		if op == "smtp-send" {
			recipient, ok := emailAddress(v.Get("recipient"))
			if !ok || password == "" {
				return errInvalid
			}
			return a.audited(ctx, op, recipient, func() error {
				tls, err := smtpCheck(ctx, c.SMTPHost, v.Get("port"), address, password, recipient)
				if err == nil {
					p.Message, p.Domain = "sent", tls
				}
				return err
			})
		}
		name := strings.TrimSpace(v.Get("name"))
		if len(name) < 1 || len(name) > 160 {
			return fieldValidationError("invalid_mail_name")
		}
		if op == "app-password" {
			if !validAdminPassword(password) {
				return fieldValidationError("invalid_mail_password")
			}
			attr := row{"username": address, "app_name": name, "app_passwd": password, "app_passwd2": password, "protocols": []string{"smtp_access"}, "active": 1}
			return a.mailWrite(ctx, c, op, address, "add/app-passwd", attr)
		}
		limit := 1
		if op == "mailbox-edit" {
			limit = 2
		}
		active, err := integer(v.Get("active"), 0, limit)
		if err != nil {
			return fieldValidationError("invalid_mail_status")
		}
		attr := row{"active": active, "name": name}
		if v.Get("quota") != "" {
			quota, err := integer(v.Get("quota"), 0, maxMailboxQuota)
			if err != nil {
				return fieldValidationError("invalid_mail_quota")
			}
			attr["quota"] = quota
		}
		if password != "" || op == "mailbox-add" {
			if !validAdminPassword(password) {
				return fieldValidationError("invalid_mail_password")
			}
			attr["password"] = password
			attr["password2"] = password
		}
		if op == "mailbox-add" {
			local, domain, _ := strings.Cut(address, "@")
			if strings.Contains(local, "@") {
				return fieldValidationError("invalid_address")
			}
			attr["domain"], attr["local_part"] = hostName(domain), local
			return a.mailWrite(ctx, c, op, address, "add/mailbox", attr)
		}
		return a.mailWrite(ctx, c, op, address, "edit/mailbox", editPayload(address, attr))
	case "alias-add", "alias-edit":
		address, ok := emailAddress(v.Get("address"))
		if !ok && strings.HasPrefix(v.Get("address"), "@") {
			domain := hostName(strings.TrimPrefix(v.Get("address"), "@"))
			address, ok = "@"+domain, validHost(domain)
		}
		raw := strings.Split(v.Get("destinations"), ",")
		if !ok || len(raw) > 30 {
			return errInvalid
		}
		var destinations []string
		for _, target := range raw {
			target, ok := emailAddress(target)
			if !ok || strings.EqualFold(address, target) {
				return errInvalid
			}
			destinations = append(destinations, target)
		}
		active, err := integer(v.Get("active"), 0, 1)
		if err != nil {
			return err
		}
		attr := row{"address": address, "goto": strings.Join(destinations, ","), "active": active}
		if op == "alias-add" {
			return a.mailWrite(ctx, c, op, address, "add/alias", attr)
		}
		id, err := strconv.ParseUint(v.Get("id"), 10, 64)
		if err != nil || id == 0 {
			return errInvalid
		}
		item := strconv.FormatUint(id, 10)
		var existing row
		if err := a.api.mail(ctx, c, "get/alias/"+item, nil, &existing); err != nil {
			return err
		}
		if cell(existing["id"]) != item || !regularAlias(existing) {
			return errInvalid
		}
		return a.mailWrite(ctx, c, op, address, "edit/alias", editPayload(item, attr))
	}
	return errInvalid
}

func editPayload(item string, attr row) row {
	return row{"items": []string{item}, "attr": attr}
}

func (a *app) mailWrite(ctx context.Context, c settings, op, target, path string, input row) error {
	if c.MailURL == "" || c.MailKey == "" {
		return errSetup
	}
	return a.audited(ctx, op, target, func() error { return a.api.mail(ctx, c, path, input, nil) })
}

func regularAlias(item row) bool {
	if group := cell(item["group_id"]); group != "—" && group != "0" {
		return false
	}
	for _, destination := range strings.Split(cell(item["goto"]), ",") {
		if _, ok := emailAddress(destination); !ok {
			return false
		}
	}
	return true
}
