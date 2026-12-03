package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
)

func TestAdminPasswordChange(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	path := filepath.Join(t.TempDir(), "ixir.db")
	s, err := openStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.db.Close() }()
	a := newApp(s, "admin", testAdminPass, true, false)
	if err := a.initAdminCredential(ctx, testAdminPass, key); err != nil {
		t.Fatal(err)
	}
	h := a.routes()
	cookie, csrf := authenticate(t, h)
	other, _ := authenticate(t, h)
	settings := browserRequest(h, "GET", "/settings", nil, cookie, false)
	mustContain(t, settings.Body.String(), "Yönetici şifresini değiştir")
	mustContain(t, settings.Body.String(), `minlength="8"`)
	const next = "31415926"
	change := func(old, next, confirm, proof string) int {
		values := url.Values{"current_password": {old}, "new_password": {next}, "confirm_password": {confirm}, "csrf": {proof}}
		res := browserRequest(h, "POST", "/settings/password", values, cookie, false)
		if bytes.Contains(res.Body.Bytes(), []byte(testAdminPass)) || bytes.Contains(res.Body.Bytes(), []byte("31415926")) {
			t.Fatal("password rendered in response")
		}
		return res.Code
	}
	if got := change(testAdminPass, next, next, "bad-csrf"); got != 403 {
		t.Fatalf("CSRF returned %d", got)
	}
	if got := change(testAdminPass, "1234567", "1234567", csrf); got != 422 {
		t.Fatalf("short password returned %d", got)
	}
	if got := change(testAdminPass, next, "12345678", csrf); got != 422 {
		t.Fatalf("mismatch returned %d", got)
	}
	if got := change("incorrect", next, next, csrf); got != 401 {
		t.Fatalf("wrong current password returned %d", got)
	}
	if got := change(testAdminPass, next, next, csrf); got != 303 {
		t.Fatalf("valid change returned %d", got)
	}
	for _, c := range []*http.Cookie{cookie, other} {
		if res := browserRequest(h, "GET", "/settings", nil, c, false); res.Code != 303 {
			t.Fatal("old session survived password change")
		}
	}
	login := func(h http.Handler, password string) int {
		return browserRequest(h, "POST", "/login", url.Values{"username": {"admin"}, "password": {password}}, nil, false).Code
	}
	if login(h, testAdminPass) != 401 || login(h, next) != 303 {
		t.Fatal("new credential not enforced")
	}
	var salt, digest, tag []byte
	if err := s.db.QueryRow("SELECT salt,digest,bootstrap_tag FROM admin_credential").Scan(&salt, &digest, &tag); err != nil {
		t.Fatal(err)
	}
	if len(digest) != 32 || len(salt) < 16 || len(tag) != 32 || bytes.Contains(digest, []byte(next)) {
		t.Fatal("invalid credential representation")
	}
	var audits int
	if err := s.db.QueryRow("SELECT count(*) FROM audit WHERE action='admin-password-change' AND status='success'").Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("password change audit: %d, %v", audits, err)
	}
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = openStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	restarted := newApp(s, "admin", testAdminPass, true, false)
	if err := restarted.initAdminCredential(ctx, testAdminPass, key); err != nil {
		t.Fatal(err)
	}
	if login(restarted.routes(), testAdminPass) != 401 || login(restarted.routes(), next) != 303 {
		t.Fatal("password change did not survive restart")
	}
	const recovery = "replacement-bootstrap-pass"
	recovered := newApp(s, "admin", recovery, true, false)
	if err := recovered.initAdminCredential(ctx, recovery, key); err != nil {
		t.Fatal(err)
	}
	if login(recovered.routes(), next) != 401 || login(recovered.routes(), recovery) != 303 {
		t.Fatal("bootstrap credential recovery failed")
	}
}

func TestAdminPasswordRateLimit(t *testing.T) {
	key := make([]byte, 32)
	s, err := openStore(filepath.Join(t.TempDir(), "ixir.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.db.Close()
	a := newApp(s, "admin", testAdminPass, true, false)
	if err := a.initAdminCredential(context.Background(), testAdminPass, key); err != nil {
		t.Fatal(err)
	}
	h := a.routes()
	c, csrf := authenticate(t, h)
	values := url.Values{"current_password": {"wrong"}, "new_password": {"31415926"}, "confirm_password": {"31415926"}, "csrf": {csrf}}
	for i := 0; i < 5; i++ {
		if got := browserRequest(h, "POST", "/settings/password", values, c, false).Code; got != 401 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	if res := browserRequest(h, "POST", "/settings/password", values, c, false); res.Code != 429 || res.Header().Get("Retry-After") != "60" {
		t.Fatal("password change limit missing")
	}
	if got := browserRequest(h, "POST", "/login", url.Values{"username": {"admin"}, "password": {testAdminPass}}, nil, false).Code; got != 429 {
		t.Fatal("login and password change do not share limits")
	}
}
