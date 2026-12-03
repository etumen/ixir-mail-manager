package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestMailboxTemplateWorkflow(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ixir.db")
	key := make([]byte, 32)
	db, err := openStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer db.db.Close()

	f := &fixture{writes: map[string][]json.RawMessage{}}
	fake := httptest.NewTLSServer(http.HandlerFunc(f.provider))
	defer fake.Close()
	if err := db.saveSettings(ctx, settings{MailURL: fake.URL, MailKey: testMailKey, Lang: "tr", Theme: "dark"}); err != nil {
		t.Fatal(err)
	}

	a := newApp(db, "admin", testAdminPass, true, true)
	a.api.client = fake.Client()
	handler := a.routes()
	cookie, csrf := authenticate(t, handler)
	view := func(path string) string {
		t.Helper()
		res := browserRequest(handler, "GET", path, nil, cookie, false)
		if res.Code != http.StatusOK {
			t.Fatalf("%s returned %d", path, res.Code)
		}
		return res.Body.String()
	}
	save := url.Values{
		"operation": {"mailbox-template-save"}, "mailbox_template": {"template_staff"},
		"template_name": {"Teknik Ekip"}, "quota": {"6144"}, "active": {"0"},
	}

	mustContain(t, view("/settings"), "Posta Kutusu Şablonları")
	defaults := view("/accounts")
	for _, option := range []string{
		`value="template_staff" data-quota="5120" data-active="1"`,
		`value="template_support" data-quota="10240" data-active="1"`,
		`value="template_application" data-quota="256" data-active="1"`,
	} {
		mustContain(t, defaults, option)
	}
	if strings.Contains(view("/accounts?edit=noreply%40example.org"), "data-mailbox-template") {
		t.Fatal("mailbox editing offered a creation template")
	}

	if res := browserRequest(handler, "POST", "/action", save, cookie, false); res.Code != http.StatusForbidden {
		t.Fatalf("template save without CSRF returned %d", res.Code)
	}
	save.Set("csrf", csrf)
	if res := browserRequest(handler, "POST", "/action", save, cookie, false); res.Code != http.StatusSeeOther {
		t.Fatalf("template save returned %d", res.Code)
	}
	if len(f.written("/api/v1/edit/mailbox")) > 0 || len(f.written("/api/v1/add/mailbox")) > 0 {
		t.Fatal("template save modified Mailcow")
	}
	mustContain(t, view("/accounts"), `value="template_staff" data-quota="6144" data-active="0"`)
	mustContain(t, view("/settings"), `value="Teknik Ekip"`)

	account := url.Values{
		"operation": {"mailbox-add"}, "csrf": {csrf}, "mailbox_template": {"template_staff"},
		"address": {"team@example.org"}, "name": {"Team"}, "password": {"short"}, "quota": {"8192"}, "active": {"1"},
	}
	bad := browserRequest(handler, "POST", "/action", account, cookie, false)
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid mailbox returned %d", bad.Code)
	}
	mustContain(t, bad.Body.String(), `value="template_staff" data-quota="6144" data-active="0" selected`)
	mustContain(t, bad.Body.String(), `name="quota" value="8192"`)
	account.Set("password", testMailboxPass)
	if res := browserRequest(handler, "POST", "/action", account, cookie, false); res.Code != http.StatusSeeOther {
		t.Fatalf("mailbox creation returned %d", res.Code)
	}
	writes := f.written("/api/v1/add/mailbox")
	if len(writes) != 1 {
		t.Fatalf("Mailcow received %d mailbox writes", len(writes))
	}
	mustContain(t, string(writes[0]), `"quota":8192`)
	mustContain(t, string(writes[0]), `"active":1`)
	if strings.Contains(string(writes[0]), "template_staff") {
		t.Fatal("local template ID reached Mailcow")
	}

	if err := db.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	templates, err := reopened.mailboxTemplates(ctx, "en")
	if err != nil || len(templates) != 3 || templates[0].Name != "Teknik Ekip" || templates[0].Quota != 6144 || templates[0].Active != 0 || templates[1].Name != "Support" {
		t.Fatalf("reopened templates: %+v, %v", templates, err)
	}
}
