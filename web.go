package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*.html web/static/*
var assets embed.FS

type page struct {
	Title, Section, Lang, Theme, CSRF, User, Message, Filter, Domain, DNSZone, PlanID, Target, Path string
	MailboxTemplates                                                                                []mailboxTemplate
	SelectedTemplate                                                                                string
	Config                                                                                          settings
	ReadWrite, Error                                                                                bool
	Stats                                                                                           []stat
	Tables                                                                                          []table
	Forms                                                                                           []form
	Changes                                                                                         []dnsChange
	HTTPStatus                                                                                      int
}

type stat struct{ Label, Value, Detail, Icon string }
type table struct {
	Title   string
	Columns []string
	Rows    [][]string
	Links   []string
	Error   string
}
type option struct{ Value, Label string }
type field struct {
	Name, Label, Type, Value string
	Required                 bool
	Options                  []option
}
type form struct {
	Title, Button, Action string
	Fields                []field
	Mutates               bool
}

type app struct {
	store                      *store
	api                        providers
	template                   *template.Template
	user                       string
	salt, password, sessionKey []byte
	secure, writes             bool
	changeMu                   sync.Mutex
	authMu                     sync.Mutex
	authWindow                 time.Time
	authCount, authFailures    int
	attempts                   map[string]int
}

func newApp(store *store, user, password string, secure, writes bool) *app {
	salt := []byte(randomToken())
	digest, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		panic(err)
	}
	funcs := template.FuncMap{"t": tr, "version": func() string { return version }}
	return &app{store: store, api: newProviders(), template: template.Must(template.New("").Funcs(funcs).ParseFS(assets, "web/*.html")),
		user: user, salt: salt, password: digest, sessionKey: []byte(randomToken()), secure: secure, writes: writes, attempts: map[string]int{}}
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(assets, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := a.store.db.PingContext(r.Context()); err != nil {
			http.Error(w, "Unavailable", 503)
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /login", a.login)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("POST /logout", a.auth(a.logout))
	mux.HandleFunc("POST /settings/password", a.auth(a.changeAdminPassword))
	for _, path := range []string{"/", "/domains", "/accounts", "/smtp", "/monitor", "/settings"} {
		// Exact root matching keeps unknown paths as 404.
		pattern := path
		if path == "/" {
			pattern = "/{$}"
		}
		mux.HandleFunc("GET "+pattern, a.auth(a.view))
	}
	mux.HandleFunc("POST /action", a.auth(a.action))
	guarded := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if a.secure {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		}
		guarded.ServeHTTP(w, r)
	})
}

func (a *app) render(w http.ResponseWriter, r *http.Request, p page, name string) {
	var output bytes.Buffer
	if name == "" {
		name = "layout"
		if r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-History-Restore-Request") != "true" {
			name = "content"
		}
	}
	w.Header().Add("Vary", "HX-Request, HX-History-Restore-Request")
	if err := a.template.ExecuteTemplate(&output, name, p); err != nil {
		log.Printf("render: %v", err)
		http.Error(w, "Internal server error", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if p.HTTPStatus != 0 {
		w.WriteHeader(p.HTTPStatus)
	}
	w.Write(output.Bytes())
}

func redirect(w http.ResponseWriter, r *http.Request, path string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", path)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (a *app) sessionHash(token string) []byte {
	mac := hmac.New(sha256.New, a.sessionKey)
	mac.Write([]byte(token))
	return mac.Sum(nil)
}

func (a *app) cookie(w http.ResponseWriter, token string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "ixir_session", Value: token, Path: "/", MaxAge: age, HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode})
}

type session struct {
	owner []byte
	csrf  string
}
type sessionKey struct{}

func (a *app) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("ixir_session")
		if err != nil || len(cookie.Value) != 43 {
			redirect(w, r, "/login")
			return
		}
		s := session{owner: a.sessionHash(cookie.Value)}
		err = a.store.db.QueryRowContext(r.Context(), "SELECT csrf FROM sessions WHERE hash=? AND expires>?", s.owner, time.Now().Unix()).Scan(&s.csrf)
		if err != nil {
			redirect(w, r, "/login")
			return
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil || !hmac.Equal([]byte(s.csrf), []byte(r.PostForm.Get("csrf"))) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, s)))
	}
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	c, _, _ := a.store.settings(r.Context())
	lang := c.Lang
	if lang == "" {
		lang = "tr"
	}
	p := page{Lang: lang, Theme: c.Theme, Title: "signin"}
	if r.Method == http.MethodGet {
		if r.URL.Query().Get("result") == "password_changed" {
			p.Message = "password_changed"
		}
		a.render(w, r, p, "login")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", 400)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	a.authMu.Lock()
	defer a.authMu.Unlock()
	now := time.Now()
	if !a.allowAuthAttempt(ip, now) {
		w.Header().Set("Retry-After", "60")
		p.Message, p.Error, p.HTTPStatus = "rate", true, http.StatusTooManyRequests
		a.render(w, r, p, "login")
		return
	}
	password := r.PostForm.Get("password")
	var matched bool
	if len(password) <= 1024 {
		digest, _ := pbkdf2.Key(sha256.New, password, a.salt, 600000, 32)
		matched = hmac.Equal(digest, a.password) && r.PostForm.Get("username") == a.user
	}
	if !matched {
		a.recordAuthFailure(ip)
		p.Message, p.Error, p.HTTPStatus = "bad_login", true, http.StatusUnauthorized
		a.render(w, r, p, "login")
		return
	}
	delete(a.attempts, ip)
	a.store.cleanup(r.Context())
	if prior, err := r.Cookie("ixir_session"); err == nil {
		a.store.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE hash=?", a.sessionHash(prior.Value))
	}
	token, csrf := randomToken(), randomToken()
	const ttl = 8 * time.Hour
	_, err := a.store.db.ExecContext(r.Context(), "INSERT INTO sessions VALUES(?,?,?)", a.sessionHash(token), csrf, now.Add(ttl).Unix())
	if err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	a.cookie(w, token, int(ttl.Seconds()))
	redirect(w, r, "/")
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	s := r.Context().Value(sessionKey{}).(session)
	if _, err := a.store.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE hash=?", s.owner); err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	a.cookie(w, "", -1)
	redirect(w, r, "/login")
}

func (a *app) base(r *http.Request, c settings, section string) page {
	s := r.Context().Value(sessionKey{}).(session)
	// Pass only public settings into templates.
	c.MailKey = ""
	c.CloudToken = ""
	return page{Title: section, Section: section, Path: r.URL.Path, Lang: c.Lang, Theme: c.Theme, CSRF: s.csrf, User: a.user, Config: c, ReadWrite: a.writes, Filter: r.URL.Query().Get("q")}
}

func sectionFor(path string) string {
	switch path {
	case "/domains":
		return "domains"
	case "/accounts":
		return "accounts"
	case "/smtp":
		return "smtp"
	case "/monitor":
		return "monitor"
	case "/settings":
		return "settings"
	default:
		return "overview"
	}
}

func (a *app) view(w http.ResponseWriter, r *http.Request) {
	c, _, err := a.store.settings(r.Context())
	if err != nil {
		http.Error(w, "Configuration unavailable", 503)
		return
	}
	p := a.base(r, c, sectionFor(r.URL.Path))
	if result := r.URL.Query().Get("result"); result == "saved" {
		p.Message = result
	}
	a.populate(r.Context(), &p, c, r.URL.Query())
	a.render(w, r, p, "")
}

func cell(value any) string {
	switch value := value.(type) {
	case nil:
		return "—"
	case string:
		if value != "" {
			return value
		}
		return "—"
	case bool:
		if value {
			return "✓"
		}
		return "—"
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	default:
		return fmt.Sprint(value)
	}
}

type fieldValidationError string

func (e fieldValidationError) Error() string { return string(e) }

func friendly(err error) string {
	var fieldErr fieldValidationError
	if errors.As(err, &fieldErr) {
		return string(fieldErr)
	}
	switch {
	case errors.Is(err, errBusy):
		return "busy"
	case errors.Is(err, errSetup):
		return "configure"
	case errors.Is(err, errInvalid):
		return "invalid"
	case errors.Is(err, errReadOnly):
		return "read_only"
	case errors.Is(err, errConflict):
		return "dns_conflict"
	case errors.Is(err, errStale):
		return "stale"
	default:
		return "provider_error"
	}
}

func integer(s string, min, max int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max {
		return 0, errInvalid
	}
	return n, nil
}
