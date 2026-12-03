package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var cloudID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var txtBoundary = regexp.MustCompile(`"\s*"`)
var selectorLabel = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,63}$`)

func hostName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func validHost(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

type dnsRecord struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority int    `json:"priority,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
}

type dnsChange struct {
	Before *dnsRecord
	After  dnsRecord
}
type dnsPlan struct {
	Zone, ZoneName, Domain, Policy string
	ConfigDigest                   []byte
	Changes                        []dnsChange
}

func (p providers) zone(ctx context.Context, c settings, domain string) (string, string, error) {
	labels := strings.Split(domain, ".")
	for i := 0; i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		var zones []struct{ ID, Name string }
		if _, err := p.cloud(ctx, c, "/zones?name="+url.QueryEscape(name)+"&status=active", nil, &zones); err != nil {
			return "", "", err
		}
		if len(zones) == 0 {
			continue
		}
		if len(zones) == 1 && zones[0].Name == name && cloudID.MatchString(zones[0].ID) {
			return zones[0].ID, name, nil
		}
		return "", "", errConflict
	}
	return "", "", errors.New("Cloudflare zone not found")
}

func (p providers) records(ctx context.Context, c settings, zone, name string) ([]dnsRecord, error) {
	var all []dnsRecord
	for page := 1; page <= 10; page++ {
		var records []dnsRecord
		more, err := p.cloud(ctx, c, fmt.Sprintf("/zones/%s/dns_records?name=%s&per_page=100&page=%d", zone, url.QueryEscape(name), page), nil, &records)
		if err != nil {
			return nil, err
		}
		all = append(all, records...)
		if page >= more {
			return all, nil
		}
	}
	return nil, errConflict
}

func txtValue(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "\"") && strings.HasSuffix(s, "\"") {
		// Mailcow and DNS providers may quote and split TXT records.
		return txtBoundary.ReplaceAllString(s[1:len(s)-1], "")
	}
	return s
}

func sameDNSValue(a, b dnsRecord) bool {
	if a.Type == "MX" {
		return hostName(a.Content) == hostName(b.Content) && a.Priority == b.Priority
	}
	left, right := txtValue(a.Content), txtValue(b.Content)
	if strings.HasPrefix(right, "v=DKIM1") {
		left = strings.Join(strings.Fields(left), "")
		right = strings.Join(strings.Fields(right), "")
	}
	return left == right
}

func (p providers) planDNS(ctx context.Context, c settings, digest []byte, domain, policy string) (dnsPlan, error) {
	plan := dnsPlan{Domain: domain, Policy: policy, ConfigDigest: digest}
	if !validHost(domain) || !validHost(c.SMTPHost) || (policy != "none" && policy != "quarantine" && policy != "reject") {
		return plan, errInvalid
	}
	if c.CloudToken == "" {
		return plan, errSetup
	}
	var dkim struct {
		Text     string `json:"dkim_txt"`
		Selector string `json:"dkim_selector"`
	}
	if err := p.mail(ctx, c, "get/dkim/"+url.PathEscape(domain), nil, &dkim); err != nil {
		return plan, err
	}
	dkimText := txtValue(dkim.Text)
	if !selectorLabel.MatchString(dkim.Selector) || !strings.HasPrefix(dkimText, "v=DKIM1;") || len(dkimText) > 2000 {
		return plan, errors.New("Mailcow DKIM key is missing")
	}
	zone, zoneName, err := p.zone(ctx, c, domain)
	if err != nil {
		return plan, err
	}
	plan.Zone, plan.ZoneName = zone, zoneName
	values := []dnsRecord{
		{Type: "MX", Name: domain, Content: c.SMTPHost, Priority: 10, TTL: 1},
		{Type: "TXT", Name: domain, Content: "v=spf1 mx -all", TTL: 1},
		{Type: "TXT", Name: dkim.Selector + "._domainkey." + domain, Content: dkimText, TTL: 1},
		{Type: "TXT", Name: "_dmarc." + domain, Content: "v=DMARC1; p=" + policy, TTL: 1},
	}
	prefixes := []string{"", "v=spf1", "v=dkim1", "v=dmarc1"}
	cached := map[string][]dnsRecord{}
	for index, wanted := range values {
		existing, ok := cached[wanted.Name]
		if !ok {
			existing, err = p.records(ctx, c, zone, wanted.Name)
			if err != nil {
				return plan, err
			}
			cached[wanted.Name] = existing
		}
		matches := make([]dnsRecord, 0, 1)
		for _, record := range existing {
			if !strings.EqualFold(record.Name, wanted.Name) {
				continue
			}
			if record.Type == "CNAME" {
				return plan, errConflict
			}
			if record.Type != wanted.Type {
				continue
			}
			if prefix := prefixes[index]; prefix != "" && !strings.HasPrefix(strings.ToLower(txtValue(record.Content)), prefix) {
				continue
			}
			matches = append(matches, record)
		}
		if len(matches) > 1 {
			return plan, errConflict
		}
		change := dnsChange{After: wanted}
		if len(matches) == 1 {
			if sameDNSValue(matches[0], wanted) {
				continue
			}
			if !cloudID.MatchString(matches[0].ID) {
				return plan, errConflict
			}
			change.Before = &matches[0]
			change.After.TTL = matches[0].TTL
		}
		plan.Changes = append(plan.Changes, change)
	}
	return plan, nil
}

func (p providers) applyDNS(ctx context.Context, c settings, plan dnsPlan) error {
	body := map[string][]dnsRecord{}
	for _, change := range plan.Changes {
		record := change.After
		if record.Type == "TXT" {
			record.Content = strconv.Quote(record.Content)
		}
		if change.Before == nil {
			body["posts"] = append(body["posts"], record)
			continue
		}
		record.ID = change.Before.ID
		body["patches"] = append(body["patches"], record)
	}
	if len(body) == 0 {
		return nil
	}
	_, err := p.cloud(ctx, c, "/zones/"+plan.Zone+"/dns_records/batch", body, nil)
	return err
}

func (s *store) savePlan(ctx context.Context, owner []byte, plan dnsPlan) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	id := randomToken()
	_, err = s.db.ExecContext(ctx, "INSERT INTO dns_plans VALUES(?,?,?,?)", id, owner, raw, time.Now().Add(10*time.Minute).Unix())
	return id, err
}

func (s *store) takePlan(ctx context.Context, id string, owner []byte) (dnsPlan, error) {
	var plan dnsPlan
	var raw []byte
	err := s.db.QueryRowContext(ctx, "DELETE FROM dns_plans WHERE id=? AND owner=? AND expires>? RETURNING data", id, owner, time.Now().Unix()).Scan(&raw)
	if err != nil {
		return plan, errStale
	}
	err = json.Unmarshal(raw, &plan)
	return plan, err
}

func samePlan(a, b dnsPlan) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}

func dnsHealth(ctx context.Context, domain, mxHost string) []row {
	if !validHost(domain) {
		return nil
	}
	results := make([]row, 3)
	mx, err := net.DefaultResolver.LookupMX(ctx, domain)
	var names []string
	match := false
	for _, entry := range mx {
		names = append(names, fmt.Sprintf("%d %s", entry.Pref, entry.Host))
		if hostName(entry.Host) == mxHost {
			match = true
		}
	}
	sort.Strings(names)
	results[0] = row{"check": "MX", "value": strings.Join(names, ", "), "ok": err == nil && match}
	for index, check := range []struct{ name, host, prefix string }{{"SPF", domain, "v=spf1"}, {"DMARC", "_dmarc." + domain, "v=dmarc1"}} {
		records, err := net.DefaultResolver.LookupTXT(ctx, check.host)
		var matches []string
		for _, record := range records {
			if strings.HasPrefix(strings.ToLower(record), check.prefix) {
				matches = append(matches, record)
			}
		}
		results[index+1] = row{"check": check.name, "value": strings.Join(matches, " | "), "ok": err == nil && len(matches) == 1}
	}
	return results
}
