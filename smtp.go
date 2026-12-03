package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

func emailAddress(value string) (string, bool) {
	value = strings.TrimSpace(value)
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || len(value) > 254 || strings.ContainsAny(value, "\r\n") {
		return "", false
	}
	local, domain, found := strings.Cut(value, "@")
	if !found || local == "" || !validHost(hostName(domain)) {
		return "", false
	}
	return value, true
}

func smtpCheck(ctx context.Context, host, port, username, password, recipient string) (string, error) {
	if !validHost(host) || (port != "587" && port != "465") {
		return "", errInvalid
	}
	endpoint := net.JoinHostPort(host, port)
	config := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	return smtpSession(ctx, endpoint, config, port == "465", username, password, recipient)
}

func smtpSession(ctx context.Context, endpoint string, config *tls.Config, implicit bool, username, password, recipient string) (string, error) {
	host := config.ServerName
	deadline := time.Now().Add(8 * time.Second)
	conn, err := (&net.Dialer{Deadline: deadline}).DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return "", errors.New("SMTP connection failed")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", errors.New("SMTP deadline failed")
	}
	if implicit {
		conn = tls.Client(conn, config)
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return "", errors.New("SMTP greeting or TLS failed")
	}
	defer client.Close()
	if !implicit {
		if err := client.StartTLS(config); err != nil {
			return "", errors.New("SMTP STARTTLS failed")
		}
	}
	tlsState, ok := client.TLSConnectionState()
	if !ok || len(tlsState.VerifiedChains) == 0 {
		return "", errors.New("SMTP certificate was not verified")
	}
	if recipient != "" {
		if _, ok := emailAddress(username); !ok || len(password) < 1 || len(password) > 1024 {
			return "", errInvalid
		}
		if _, ok := emailAddress(recipient); !ok {
			return "", errInvalid
		}
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			return "", errors.New("SMTP authentication failed")
		}
		if err := client.Mail(username); err != nil {
			return "", errors.New("SMTP sender refused")
		}
		if err := client.Rcpt(recipient); err != nil {
			return "", errors.New("SMTP recipient refused")
		}
		writer, err := client.Data()
		if err != nil {
			return "", errors.New("SMTP DATA failed")
		}
		message := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: Ixir Mail Manager SMTP test\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nIxir Mail Manager SMTP delivery test.\r\n", username, recipient, time.Now().Format(time.RFC1123Z))
		if _, err := writer.Write([]byte(message)); err != nil {
			return "", errors.New("SMTP message write failed")
		}
		if err := writer.Close(); err != nil {
			return "", errors.New("SMTP acceptance failed")
		}
	}
	// After DATA is accepted, a failed QUIT does not undo delivery.
	_ = client.Quit()
	return tls.VersionName(tlsState.Version) + " · " + tlsState.ServerName, nil
}
