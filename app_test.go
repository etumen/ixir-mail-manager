package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const exampleDomain = "example.org"
const testAdminPass = "test password for localhost only"
const testMailKey = "mock-mail-key"
const testCloudToken = "mock-cloud-token"
const testMailboxPass = "synthetic-mailbox-password"

type fixture struct {
	mu          sync.Mutex
	writes      map[string][]json.RawMessage
	existing    []dnsRecord
	denyMailbox bool
}

func (f *fixture) written(path string) []json.RawMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]json.RawMessage(nil), f.writes[path]...)
}

func (f *fixture) provider(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	var result any
	path := r.URL.Path
	cloud := strings.HasPrefix(path, "/client/v4/")
	if (cloud && r.Header.Get("Authorization") != "Bearer "+testCloudToken) || (!cloud && r.Header.Get("X-API-Key") != testMailKey) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == "POST" {
		var body json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			return
		}
		f.writes[path] = append(f.writes[path], body)
		if cloud {
			result = map[string]any{"posts": []any{}, "patches": []any{}}
		} else {
			result = []row{{"type": "success"}}
			if f.denyMailbox && path == "/api/v1/add/mailbox" {
				result = []row{{"type": "danger", "msg": testMailboxPass}}
			}
		}
	} else {
		switch {
		case path == "/client/v4/zones":
			result = []row{{"id": strings.Repeat("a", 32), "name": r.URL.Query().Get("name")}}
		case strings.HasSuffix(path, "/dns_records"):
			records := []dnsRecord{}
			for _, record := range f.existing {
				if record.Name == r.URL.Query().Get("name") {
					records = append(records, record)
				}
			}
			result = records
		case path == "/api/v1/get/status/host":
			result = row{"cpu": row{"usage": 13.4}, "memory": row{"usage": 19}}
		case path == "/api/v1/get/status/vmail":
			result = row{"type": "info", "used_percent": "7%", "used": "7G", "total": "100G"}
		case path == "/api/v1/get/status/containers":
			result = row{"postfix-mailcow": row{"state": "running"}}
		case path == "/api/v1/get/domain/all":
			result = []row{{"domain_name": exampleDomain, "description": "Example team", "active": 1, "mboxes_in_domain": 1}}
		case path == "/api/v1/get/mailbox/all" || path == "/api/v1/get/mailbox/reduced":
			result = []row{{"username": "noreply@" + exampleDomain, "name": "Test sender", "active": 1, "quota": 1073741824}}
		case path == "/api/v1/get/alias/all":
			result = []row{{"id": 1, "address": "test@" + exampleDomain, "goto": "noreply@" + exampleDomain, "active": 1}}
		case path == "/api/v1/get/alias/1":
			result = row{"id": 1, "address": "test@" + exampleDomain, "goto": "noreply@" + exampleDomain, "active": 1}
		case path == "/api/v1/get/dkim/"+exampleDomain:
			result = row{"dkim_selector": "dkim", "dkim_txt": `"v=DKIM1; p=AB" "CD"`}
		case path == "/api/v1/get/mailq/all":
			result = []row{{"queue_id": "queue123", "sender": "noreply@" + exampleDomain, "recipients": []row{{"address": "recipient@example.com", "delay_reason": "connection delayed"}}}}
		case path == "/api/v1/get/logs/postfix/100":
			result = []row{{"time": "1796330000", "message": "status=deferred (connection delayed)"}}
		case path == "/api/v1/get/logs/rspamd-stats":
			result = row{"scanned": 47, "learned": 4, "spam_count": 6, "ham_count": 41}
		case path == "/api/v1/get/quarantine/all":
			result = []row{{"subject": "Synthetic message", "score": 14.2}}
		default:
			result = row{}
		}
	}
	if cloud {
		result = row{"success": true, "result": result, "result_info": row{"total_pages": 1}}
	}
	_ = json.NewEncoder(w).Encode(result)
}

func browserRequest(handler http.Handler, method, path string, form url.Values, cookie *http.Cookie, partial bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if partial {
		req.Header.Set("HX-Request", "true")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func mustContain(t *testing.T, source, fragment string) {
	t.Helper()
	if !strings.Contains(source, fragment) {
		t.Fatalf("missing %q in response", fragment)
	}
}

func authenticate(t *testing.T, h http.Handler) (*http.Cookie, string) {
	t.Helper()
	login := browserRequest(h, "POST", "/login", url.Values{"username": {"admin"}, "password": {testAdminPass}}, nil, false)
	if login.Code != 303 {
		t.Fatalf("login returned %d", login.Code)
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("unexpected session cookie")
	}
	res := browserRequest(h, "GET", "/settings", nil, cookies[0], false)
	csrf := regexp.MustCompile(`name="csrf" value="([a-zA-Z0-9_-]+)"`).FindStringSubmatch(res.Body.String())
	if res.Code != 200 || len(csrf) != 2 {
		t.Fatalf("settings returned %d, CSRF missing", res.Code)
	}
	return cookies[0], csrf[1]
}

func TestManagementWorkflow(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "secure", "ixir.db")
	db, err := openStore(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer db.db.Close()
	var sqlite string
	if err := db.db.QueryRow("SELECT sqlite_version()").Scan(&sqlite); err != nil || sqlite != "3.54.1" {
		t.Fatalf("SQLite version %q, err %v", sqlite, err)
	}
	f := &fixture{writes: map[string][]json.RawMessage{}, existing: []dnsRecord{
		{ID: strings.Repeat("b", 32), Type: "TXT", Name: exampleDomain, Content: `"v=spf1 ~all"`, TTL: 300},
		{ID: strings.Repeat("c", 32), Type: "TXT", Name: exampleDomain, Content: `"google-site-verification=opaque"`, TTL: 300},
	}}
	fake := httptest.NewTLSServer(http.HandlerFunc(f.provider))
	defer fake.Close()
	a := newApp(db, "admin", testAdminPass, true, true)
	a.api = providers{client: fake.Client(), cloudURL: fake.URL + "/client/v4"}
	handler := a.routes()
	if res := browserRequest(handler, "GET", "/domains", nil, nil, false); res.Code != 303 {
		t.Fatalf("private route returned %d", res.Code)
	}
	cookie, csrf := authenticate(t, handler)
	submit := func(op string, values url.Values, partial bool) *httptest.ResponseRecorder {
		values.Set("operation", op)
		values.Set("csrf", csrf)
		return browserRequest(handler, "POST", "/action", values, cookie, partial)
	}
	missing := browserRequest(handler, "POST", "/action", url.Values{"operation": {"settings"}}, cookie, false)
	if missing.Code != 403 {
		t.Fatalf("missing CSRF returned %d", missing.Code)
	}
	settingsBody := url.Values{"mail_url": {fake.URL}, "smtp_host": {"mail.example.org"}, "mail_key": {testMailKey}, "cloud_token": {testCloudToken}, "lang": {"en"}, "theme": {"light"}}
	if res := submit("settings", settingsBody, false); res.Code != 303 {
		t.Fatalf("settings returned %d", res.Code)
	}
	var sealed []byte
	if err := db.db.QueryRow("SELECT data FROM configuration").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(testMailKey)) || bytes.Contains(sealed, []byte(testCloudToken)) {
		t.Fatal("credentials stored in cleartext")
	}
	for route, want := range map[string]string{
		"/": "13.4%", "/domains": "Example team", "/accounts": "Test sender", "/smtp": "SMTP and TLS connection", "/monitor": "Synthetic message", "/settings": `data-theme="light"`,
	} {
		res := browserRequest(handler, "GET", route, nil, cookie, false)
		if res.Code != 200 {
			t.Fatalf("%s returned %d", route, res.Code)
		}
		mustContain(t, res.Body.String(), want)
		if strings.Contains(res.Body.String(), testMailKey) || strings.Contains(res.Body.String(), testCloudToken) {
			t.Fatalf("rendered a provider secret on %s", route)
		}
	}
	if res := browserRequest(handler, "GET", "/accounts?q=not-an-account", nil, cookie, true); res.Code != 200 || strings.Contains(res.Body.String(), "Test sender") || strings.Contains(res.Body.String(), "<!doctype") {
		t.Fatal("filter did not return a matching fragment")
	}
	domain := url.Values{"domain": {exampleDomain}, "active": {"1"}, "description": {"Example"}}
	if res := submit("domain-add", domain, false); res.Code != 303 {
		t.Fatalf("domain creation returned %d", res.Code)
	}
	mustContain(t, string(f.written("/api/v1/add/domain")[0]), `"restart_sogo":0`)
	account := url.Values{"address": {"noreply@" + exampleDomain}, "active": {"1"}, "name": {"Sender"}, "password": {testMailboxPass}, "quota": {"128"}}
	for _, invalid := range []struct{ field, value, message string }{
		{"address", "invalid", "Invalid email address"},
		{"name", "", "Name must contain"},
		{"quota", "-1", "Quota (MiB)"},
		{"active", "3", "Invalid status"},
		{"password", "1234567", "Password must contain at least 8 characters"},
	} {
		values := url.Values{}
		for k, v := range account {
			values[k] = append([]string(nil), v...)
		}
		values.Set(invalid.field, invalid.value)
		res := submit("mailbox-add", values, false)
		if res.Code != 422 {
			t.Fatalf("%s returned %d", invalid.field, res.Code)
		}
		mustContain(t, res.Body.String(), invalid.message)
		mustContain(t, res.Body.String(), `minlength="8"`)
		if strings.Contains(res.Body.String(), testMailboxPass) || strings.Contains(res.Body.String(), "1234567") && invalid.field == "password" {
			t.Fatal("password leaked")
		}
	}
	if len(f.written("/api/v1/add/mailbox")) != 0 {
		t.Fatal("invalid mailbox reached provider")
	}
	account.Set("password", "Ab1!cd23")
	if res := submit("mailbox-add", account, false); res.Code != 303 {
		t.Fatalf("mailbox creation returned %d", res.Code)
	}
	mustContain(t, string(f.written("/api/v1/add/mailbox")[0]), `"quota":128`)
	delete(account, "password")
	if res := submit("mailbox-edit", account, false); res.Code != 303 {
		t.Fatalf("mailbox edit returned %d", res.Code)
	}
	if strings.Contains(string(f.written("/api/v1/edit/mailbox")[0]), "password") {
		t.Fatal("mailbox edit reset omitted password")
	}
	account.Set("password", "Ab1!cd23")
	if res := submit("app-password", account, false); res.Code != 303 {
		t.Fatalf("app password returned %d", res.Code)
	}
	mustContain(t, string(f.written("/api/v1/add/app-passwd")[0]), `"protocols":["smtp_access"]`)
	alias := url.Values{"id": {"1"}, "address": {"test@" + exampleDomain}, "destinations": {"recipient@example.net, next@example.net"}, "active": {"1"}}
	for _, action := range []string{"alias-add", "alias-edit"} {
		if res := submit(action, alias, false); res.Code != 303 {
			t.Fatalf("%s returned %d", action, res.Code)
		}
	}
	account.Set("password", testMailboxPass)
	f.mu.Lock()
	f.denyMailbox = true
	f.mu.Unlock()
	denied := submit("mailbox-add", account, false)
	if denied.Code != 422 || strings.Contains(denied.Body.String(), testMailboxPass) {
		t.Fatal("Mailcow logical failure leaked its payload or was treated as success")
	}

	dnsValues := url.Values{"domain": {exampleDomain}, "policy": {"none"}}
	preview := func() string {
		t.Helper()
		res := submit("dns-preview", dnsValues, true)
		if res.Code != 200 {
			t.Fatalf("DNS preview returned %d", res.Code)
		}
		mustContain(t, res.Body.String(), "v=spf1 ~all")
		mustContain(t, res.Body.String(), "v=DKIM1; p=ABCD")
		match := regexp.MustCompile(`name="plan" value="([a-zA-Z0-9_-]+)"`).FindStringSubmatch(res.Body.String())
		if len(match) != 2 {
			t.Fatal("DNS confirmation token missing")
		}
		return match[1]
	}
	batch := "/client/v4/zones/" + strings.Repeat("a", 32) + "/dns_records/batch"
	old := preview()
	if len(f.written(batch)) != 0 {
		t.Fatal("preview issued a write")
	}
	if _, err := db.takePlan(ctx, old, []byte("different-session")); !errors.Is(err, errStale) {
		t.Fatalf("different session consumed plan: %v", err)
	}
	f.mu.Lock()
	f.existing[0].TTL = 600
	f.mu.Unlock()
	if res := submit("dns-apply", url.Values{"plan": {old}}, false); res.Code != 422 || len(f.written(batch)) != 0 {
		t.Fatal("stale DNS preview reached Cloudflare")
	}
	fresh := preview()
	if res := submit("dns-apply", url.Values{"plan": {fresh}}, false); res.Code != 303 {
		t.Fatalf("confirmed DNS update returned %d", res.Code)
	}
	var changes map[string][]dnsRecord
	if err := json.Unmarshal(f.written(batch)[0], &changes); err != nil {
		t.Fatal(err)
	}
	if len(changes["posts"]) != 3 || len(changes["patches"]) != 1 || changes["patches"][0].TTL != 600 || changes["patches"][0].Content != `"v=spf1 mx -all"` {
		t.Fatalf("unexpected DNS batch: %s", f.written(batch)[0])
	}
	if res := submit("dns-apply", url.Values{"plan": {fresh}}, false); res.Code != 422 || len(f.written(batch)) != 1 {
		t.Fatal("replayed DNS confirmation reached Cloudflare")
	}
	f.mu.Lock()
	f.existing = append(f.existing, dnsRecord{ID: strings.Repeat("d", 32), Type: "TXT", Name: exampleDomain, Content: "v=spf1 -all"})
	f.mu.Unlock()
	if res := submit("dns-preview", dnsValues, false); res.Code != 422 {
		t.Fatalf("duplicate SPF preview returned %d", res.Code)
	}
	a.writes = false
	if res := submit("domain-add", domain, false); res.Code != 422 || len(f.written("/api/v1/add/domain")) != 1 {
		t.Fatal("read-only mode allowed a mutation")
	}
	var count int
	if err := db.db.QueryRow("SELECT count(*) FROM audit WHERE status='failed'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("failed action audit: %d, %v", count, err)
	}
	if res := browserRequest(handler, "POST", "/logout", url.Values{"csrf": {csrf}}, cookie, false); res.Code != 303 {
		t.Fatal("logout failed")
	}
	if res := browserRequest(handler, "GET", "/settings", nil, cookie, false); res.Code != 303 {
		t.Fatal("session still active after logout")
	}
}
