package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "v0.10.0"

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func env(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func readSecret(name string) (string, error) {
	if path := os.Getenv(name + "_FILE"); path != "" {
		data, err := os.ReadFile(path)
		return strings.TrimRight(string(data), "\r\n"), err
	}
	return os.Getenv(name), nil
}

func run() error {
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	listen := env("IXIR_LISTEN", "127.0.0.1:8080")
	secure := os.Getenv("IXIR_LOCAL_HTTP") != "1"
	if !secure {
		host, _, err := net.SplitHostPort(listen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return errors.New("IXIR_LOCAL_HTTP requires a loopback listen address")
		}
	}
	password, err := readSecret("IXIR_ADMIN_PASSWORD")
	if err != nil || !validAdminPassword(password) {
		return errors.New("IXIR_ADMIN_PASSWORD must contain at least 8 characters and at most 1024 bytes")
	}
	encodedKey, err := readSecret("IXIR_ENCRYPTION_KEY")
	if err != nil {
		return errors.New("cannot read IXIR_ENCRYPTION_KEY")
	}
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		return errors.New("IXIR_ENCRYPTION_KEY must be 32 base64-encoded bytes")
	}
	store, err := openStore(env("IXIR_DB", "./data/ixir.db"), key)
	if err != nil {
		return err
	}
	defer store.db.Close()
	app := newApp(store, env("IXIR_ADMIN_USER", "admin"), password, secure, os.Getenv("IXIR_ALLOW_WRITES") == "1")
	if err := app.initAdminCredential(context.Background(), password, key); err != nil {
		return err
	}
	server := &http.Server{
		Addr: listen, Handler: app.routes(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 50 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	log.Printf("Ixir Mail Manager %s · %s", version, listen)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(deadline)
	}
}
