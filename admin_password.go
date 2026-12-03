package main

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"time"
	"unicode/utf8"
)

func validAdminPassword(password string) bool {
	return utf8.ValidString(password) && utf8.RuneCountInString(password) >= 8 && len(password) <= 1024
}

func (a *app) initAdminCredential(ctx context.Context, bootstrap string, key []byte) error {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("ixir/admin-bootstrap/v1\\x00"))
	mac.Write([]byte(a.user))
	mac.Write([]byte{0})
	mac.Write([]byte(bootstrap))
	tag := mac.Sum(nil)
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var storedTag, salt, digest []byte
	err = tx.QueryRowContext(ctx, "SELECT bootstrap_tag,salt,digest FROM admin_credential WHERE id=1").Scan(&storedTag, &salt, &digest)
	if err == nil && hmac.Equal(tag, storedTag) {
		if len(salt) < 16 || len(digest) != 32 {
			return errors.New("invalid administrator credential")
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		a.salt, a.password = salt, digest
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO admin_credential VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET bootstrap_tag=excluded.bootstrap_tag,salt=excluded.salt,digest=excluded.digest", tag, a.salt, a.password); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions"); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM dns_plans"); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *app) allowAuthAttempt(ip string, now time.Time) bool {
	if now.Sub(a.authWindow) >= time.Minute {
		a.authWindow = now
		a.authCount, a.authFailures = 0, 0
		clear(a.attempts)
	}
	if a.authCount >= 60 || a.authFailures >= 20 || a.attempts[ip] >= 5 {
		return false
	}
	a.authCount++
	return true
}

func (a *app) recordAuthFailure(ip string) {
	a.attempts[ip]++
	a.authFailures++
}

func (a *app) passwordError(w http.ResponseWriter, r *http.Request, message string, code int) {
	c, _, err := a.store.settings(r.Context())
	if err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	p := a.base(r, c, "settings")
	p.Message, p.Error, p.HTTPStatus = message, true, code
	a.populate(r.Context(), &p, c, r.URL.Query())
	a.render(w, r, p, "")
}

func (a *app) changeAdminPassword(w http.ResponseWriter, r *http.Request) {
	current, next := r.PostForm.Get("current_password"), r.PostForm.Get("new_password")
	if !validAdminPassword(next) || next != r.PostForm.Get("confirm_password") {
		a.passwordError(w, r, "password_mismatch", http.StatusUnprocessableEntity)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	a.authMu.Lock()
	defer a.authMu.Unlock()
	now := time.Now()
	if !a.allowAuthAttempt(ip, now) {
		w.Header().Set("Retry-After", "60")
		a.passwordError(w, r, "rate", http.StatusTooManyRequests)
		return
	}
	var matched bool
	if len(current) <= 1024 {
		digest, err := pbkdf2.Key(sha256.New, current, a.salt, 600000, 32)
		matched = err == nil && hmac.Equal(digest, a.password)
	}
	if !matched {
		a.recordAuthFailure(ip)
		a.passwordError(w, r, "password_current_invalid", http.StatusUnauthorized)
		return
	}
	salt := []byte(randomToken())
	digest, err := pbkdf2.Key(sha256.New, next, salt, 600000, 32)
	if err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	ctx := r.Context()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	defer tx.Rollback()
	s := ctx.Value(sessionKey{}).(session)
	var exists int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM sessions WHERE hash=? AND expires>?", s.owner, now.Unix()).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		redirect(w, r, "/login")
		return
	}
	if err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	result, err := tx.ExecContext(ctx, "UPDATE admin_credential SET salt=?,digest=? WHERE id=1", salt, digest)
	if err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		http.Error(w, "Unavailable", 503)
		return
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions"); err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM dns_plans"); err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO audit(time,actor,action,target,status) VALUES(?,?,?,?,?)", now.UTC().Format(time.RFC3339), a.user, "admin-password-change", a.user, "success"); err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	if err = tx.Commit(); err != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	a.salt, a.password = salt, digest
	delete(a.attempts, ip)
	a.cookie(w, "", -1)
	redirect(w, r, "/login?result=password_changed")
}
