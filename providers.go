package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type providers struct {
	client   *http.Client
	cloudURL string
}

func newProviders() providers {
	return providers{
		client:   &http.Client{Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		cloudURL: "https://api.cloudflare.com/client/v4",
	}
}

var errSetup = errors.New("setup")
var errInvalid = errors.New("invalid")
var errConflict = errors.New("conflict")
var errStale = errors.New("stale")
var errReadOnly = errors.New("readonly")

type providerError struct {
	service string
	status  int
}

func (e providerError) Error() string { return fmt.Sprintf("%s HTTP %d", e.service, e.status) }

func (p providers) request(ctx context.Context, method, endpoint, service, header, key string, input, output any) error {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	req.Header.Set(header, key)
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: transport error", service)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return providerError{service, res.StatusCode}
	}
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit {
		return fmt.Errorf("%s: invalid response size", service)
	}
	if err := json.Unmarshal(raw, output); err != nil {
		return fmt.Errorf("%s: invalid JSON response", service)
	}
	return nil
}

type mcMessage struct {
	Type string `json:"type"`
}
type row map[string]any

func (p providers) mail(ctx context.Context, c settings, path string, input, output any) error {
	if c.MailURL == "" || c.MailKey == "" {
		return errSetup
	}
	endpoint := c.MailURL + "/api/v1/" + path
	if input == nil {
		var raw json.RawMessage
		if err := p.request(ctx, "GET", endpoint, "Mailcow", "X-API-Key", c.MailKey, nil, &raw); err != nil {
			return err
		}
		var message mcMessage
		if json.Unmarshal(raw, &message) == nil && (message.Type == "error" || message.Type == "danger" || message.Type == "warning") {
			return errors.New("Mailcow refused the request")
		}
		if err := json.Unmarshal(raw, output); err != nil {
			return errors.New("unexpected Mailcow response")
		}
		return nil
	}
	var raw json.RawMessage
	if err := p.request(ctx, "POST", endpoint, "Mailcow", "X-API-Key", c.MailKey, input, &raw); err != nil {
		return err
	}
	var messages []mcMessage
	if json.Unmarshal(raw, &messages) != nil {
		var one mcMessage
		if json.Unmarshal(raw, &one) != nil {
			return errors.New("unexpected Mailcow write response")
		}
		messages = []mcMessage{one}
	}
	success := false
	for _, msg := range messages {
		switch msg.Type {
		case "success":
			success = true
		case "info": // Informational messages can accompany a successful write.
		default:
			return errors.New("Mailcow rejected the change or reported a warning")
		}
	}
	if !success {
		return errors.New("Mailcow did not confirm the change")
	}
	return nil
}

func (p providers) mailRows(ctx context.Context, c settings, path string) ([]row, error) {
	var raw json.RawMessage
	if err := p.mail(ctx, c, path, nil, &raw); err != nil {
		return nil, err
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("{}")) {
		return nil, nil
	}
	var rows []row
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, errors.New("unexpected Mailcow list")
	}
	return rows, nil
}

type cloudResult struct {
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
	Info    struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

func (p providers) cloud(ctx context.Context, c settings, path string, input, output any) (int, error) {
	if c.CloudToken == "" {
		return 0, errSetup
	}
	method := "GET"
	if input != nil {
		method = "POST"
	}
	var result cloudResult
	if err := p.request(ctx, method, p.cloudURL+path, "Cloudflare", "Authorization", "Bearer "+c.CloudToken, input, &result); err != nil {
		return 0, err
	}
	if !result.Success {
		return 0, errors.New("Cloudflare refused the request")
	}
	if output != nil && json.Unmarshal(result.Result, output) != nil {
		return 0, errors.New("unexpected Cloudflare result")
	}
	return result.Info.TotalPages, nil
}

func mailEndpoint(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", errInvalid
	}
	return "https://" + u.Host, nil
}
