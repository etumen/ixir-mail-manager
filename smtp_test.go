package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSMTPDelivery(t *testing.T) {
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certServer.Close()
	cert := certServer.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, implicit := range []bool{false, true} {
		name := "STARTTLS"
		if implicit {
			name = "implicit TLS"
		}
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			result := make(chan error, 1)
			go func() { result <- smtpFixture(listener, certServer.TLS.Certificates[0], implicit) }()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			config := &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, MinVersion: tls.VersionTLS12}
			version, err := smtpSession(ctx, listener.Addr().String(), config, implicit, "test@example.org", "test-smtp-pass", "dest@example.org")
			if err != nil || !strings.HasPrefix(version, "TLS ") {
				t.Fatalf("delivery via %s: %q, %v", name, version, err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func smtpFixture(listener net.Listener, cert tls.Certificate, encrypted bool) error {
	raw, err := listener.Accept()
	if err != nil {
		return err
	}
	defer raw.Close()
	if err := raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	var conn net.Conn = raw
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if encrypted {
		conn = tls.Server(raw, config)
	}
	reader := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "220 localhost test SMTP\r\n"); err != nil {
		return err
	}
	sent := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		command, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		response := ""
		switch command {
		case "EHLO":
			response = "250-localhost\r\n250 STARTTLS\r\n"
			if encrypted {
				response = "250-localhost\r\n250 AUTH PLAIN\r\n"
			}
		case "STARTTLS":
			if encrypted {
				return errors.New("unnecessary STARTTLS")
			}
			if _, err := io.WriteString(conn, "220 go ahead\r\n"); err != nil {
				return err
			}
			conn = tls.Server(raw, config)
			reader = bufio.NewReader(conn)
			encrypted = true
			continue
		case "AUTH":
			if !encrypted {
				return errors.New("attempted login before TLS")
			}
			response = "235 authenticated\r\n"
		case "MAIL", "RCPT":
			response = "250 accepted\r\n"
		case "DATA":
			if _, err := io.WriteString(conn, "354 go ahead\r\n"); err != nil {
				return err
			}
			var message strings.Builder
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return err
				}
				if line == ".\r\n" {
					break
				}
				message.WriteString(line)
			}
			if !strings.Contains(message.String(), "To: dest@example.org\r\n") {
				return errors.New("test message missing recipient header")
			}
			sent = true
			response = "250 queued\r\n"
		case "QUIT":
			_, err := io.WriteString(conn, "221 bye\r\n")
			if !sent {
				return errors.New("SMTP session closed before sending test mail")
			}
			return err
		default:
			return fmt.Errorf("unexpected SMTP command %q", command)
		}
		if _, err := io.WriteString(conn, response); err != nil {
			return err
		}
	}
}
