package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type settings struct {
	MailURL, MailKey, CloudToken, SMTPHost, Lang, Theme string
}

type store struct {
	db   *sql.DB
	aead cipher.AEAD
}

func openStore(path string, key []byte) (*store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	url := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"}
	db, err := sql.Open("sqlite", url.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS admin_credential (id INTEGER PRIMARY KEY CHECK(id=1), bootstrap_tag BLOB NOT NULL, salt BLOB NOT NULL, digest BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS configuration (id INTEGER PRIMARY KEY CHECK(id=1), data BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS sessions (hash BLOB PRIMARY KEY, csrf TEXT NOT NULL, expires INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS dns_plans (id TEXT PRIMARY KEY, owner BLOB NOT NULL, data BLOB NOT NULL, expires INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, time TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS mailbox_templates (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  quota INTEGER NOT NULL CHECK(quota >= 0),
  active INTEGER NOT NULL CHECK(active IN (0,1))
 );
 INSERT INTO mailbox_templates(id,quota,active) VALUES
  ('template_staff',5120,1), ('template_support',10240,1), ('template_application',256,1)
 ON CONFLICT(id) DO NOTHING;
 `)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &store{db, aead}, nil
}

func randomToken() string {
	var data [32]byte
	rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}

func tokenHash(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func (s *store) settings(ctx context.Context) (settings, []byte, error) {
	var sealed []byte
	var config settings
	err := s.db.QueryRowContext(ctx, "SELECT data FROM configuration WHERE id=1").Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return settings{Lang: "tr", Theme: "dark"}, nil, nil
	}
	if err != nil {
		return config, nil, err
	}
	size := s.aead.NonceSize()
	if len(sealed) < size {
		return config, nil, errors.New("invalid encrypted settings")
	}
	plain, err := s.aead.Open(nil, sealed[:size], sealed[size:], []byte("ixir/configuration/v1"))
	if err != nil {
		return config, nil, errors.New("cannot decrypt settings")
	}
	err = json.Unmarshal(plain, &config)
	return config, tokenHash(string(sealed)), err
}

func (s *store) saveSettings(ctx context.Context, config settings) error {
	plain, err := json.Marshal(config)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	rand.Read(nonce)
	sealed := s.aead.Seal(nonce, nonce, plain, []byte("ixir/configuration/v1"))
	_, err = s.db.ExecContext(ctx, "INSERT INTO configuration VALUES(1,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data", sealed)
	return err
}

func (s *store) cleanup(ctx context.Context) {
	now := time.Now().Unix()
	s.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires<=?", now)
	s.db.ExecContext(ctx, "DELETE FROM dns_plans WHERE expires<=?", now)
}

func (s *store) auditStart(ctx context.Context, actor, action, target string) (int64, error) {
	result, err := s.db.ExecContext(ctx, "INSERT INTO audit(time,actor,action,target,status) VALUES(?,?,?,?,?)",
		time.Now().UTC().Format(time.RFC3339), actor, action, target, "pending")
	if err != nil {
		return 0, fmt.Errorf("audit write: %w", err)
	}
	return result.LastInsertId()
}

func (s *store) auditFinish(id int64, status string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "UPDATE audit SET status=? WHERE id=?", status, id)
	return err
}
