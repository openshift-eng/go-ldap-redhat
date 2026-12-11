package ldap_redhat

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"

	"github.com/go-ldap/ldap/v3"
)

// NewSearcherContext tries configured servers in order. A failed connection,
// TLS handshake or bind is closed before trying the next server. Cancellation
// stops the attempt; callers should not enable LDAP protocol debug logging.
func NewSearcherContext(ctx context.Context, config Config) (*Searcher, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if config.ConnectTimeout < 0 || config.RequestTimeout < 0 {
		return nil, errors.New("LDAP timeouts must not be negative")
	}
	s := &Searcher{Config: config}
	if len(config.LdapServers) == 0 {
		return s, nil
	}
	var roots *x509.CertPool
	if config.CAFile != "" {
		pem, err := os.ReadFile(config.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read LDAP CA: %w", err)
		}
		roots, err = x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("LDAP CA file contains no certificates")
		}
	}
	var failures []error
	for i, server := range config.LdapServers {
		conn, err := connectServer(ctx, config, server, roots)
		if err == nil {
			s.Conn = conn
			return s, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Do not include URLs (which might contain credentials) or bind diagnostics.
		failures = append(failures, fmt.Errorf("LDAP server %d: %w", i+1, err))
	}
	return nil, errors.Join(failures...)
}

func connectServer(ctx context.Context, cfg Config, server string, roots *x509.CertPool) (*ldap.Conn, error) {
	if cfg.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout)
		defer cancel()
	}
	u, err := url.Parse(server)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("invalid LDAP URL (expected ldap or ldaps without user info)")
	}
	port := u.Port()
	if port == "" {
		port = "389"
		if u.Scheme == "ldaps" {
			port = "636"
		}
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { raw.Close(); close(done) })
	defer func() {
		if !stop() {
			<-done
		}
	}()
	success := false
	defer func() {
		if !success {
			raw.Close()
		}
	}()
	tlsCfg := &tls.Config{RootCAs: roots, ServerName: cfg.TLSServerName, MinVersion: tls.VersionTLS12}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = u.Hostname()
	}
	// Preserve historical behavior: LDAPS without an explicit TLS override verified
	// certificates even when the zero-value VerifySSL was false.
	tlsCfg.InsecureSkipVerify = !cfg.VerifySSL && (u.Scheme != "ldaps" || cfg.TLSServerName != "")
	// A supplied CA is an explicit request for verified TLS.
	if cfg.CAFile != "" {
		tlsCfg.InsecureSkipVerify = false
	}
	var transport net.Conn = raw
	if u.Scheme == "ldaps" {
		secure := tls.Client(raw, tlsCfg)
		if err = secure.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("TLS: %w", err)
		}
		transport = secure
	}
	conn := ldap.NewConn(transport, u.Scheme == "ldaps")
	conn.Start()
	fail := func(err error) (*ldap.Conn, error) {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if cfg.UseStartTLS {
		if err = conn.StartTLS(tlsCfg); err != nil {
			return fail(fmt.Errorf("StartTLS: %w", err))
		}
	}
	if cfg.Username != "" && cfg.Password != "" {
		if err = conn.Bind(cfg.Username, cfg.Password); err != nil {
			return fail(errors.New("LDAP bind failed"))
		}
	}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	success = true
	return conn, nil
}

// SearchUsers reads a complete directory result using RFC 2696 paging. The
// filter is an LDAP expression supplied by the caller; escape interpolated
// values with ldap.EscapeFilter. No records are returned on partial failure.
// Default filter selects UUID-bearing POSIX users, matching EnMaaS's script.
func (s *Searcher) SearchUsers(ctx context.Context, filter string) ([]UserRecord, error) {
	if filter == "" {
		filter = "(&(objectClass=posixAccount)(rhatUUID=*))"
	}
	base := s.Config.BaseDN
	if base == "" {
		base = "ou=users,dc=redhat,dc=com"
	}
	size := s.Config.PageSize
	if size == 0 {
		size = 500
	}
	result, err := s.search(ctx, ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, userAttributes, nil), size)
	if err != nil {
		return nil, err
	}
	users := make([]UserRecord, 0, len(result.Entries))
	for _, entry := range result.Entries {
		users = append(users, entryToUserRecord(entry))
	}
	return users, nil
}

func (s *Searcher) search(ctx context.Context, req *ldap.SearchRequest, size uint32) (*ldap.SearchResult, error) {
	if s.Conn == nil || s.Conn.IsClosing() {
		return nil, errors.New("LDAP connection not established")
	}
	if s.Config.RequestTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Config.RequestTimeout)
		defer cancel()
	}
	result := &ldap.SearchResult{}
	seen := map[string]bool{}
	var cookie []byte
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page := *req
		page.Controls = append([]ldap.Control(nil), req.Controls...)
		if size > 0 {
			control := ldap.NewControlPaging(size)
			control.SetCookie(cookie)
			page.Controls = append(page.Controls, control)
		}
		response := s.Conn.SearchAsync(ctx, &page, 0)
		var paging *ldap.ControlPaging
		for response.Next() {
			if entry := response.Entry(); entry != nil {
				result.Entries = append(result.Entries, entry)
			}
			if ref := response.Referral(); ref != "" {
				result.Referrals = append(result.Referrals, ref)
			}
			for _, control := range response.Controls() {
				if p, ok := control.(*ldap.ControlPaging); ok {
					paging = p
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := response.Err(); err != nil {
			return nil, err
		}
		if s.Conn.IsClosing() {
			return nil, errors.New("LDAP connection closed during search")
		}
		if size == 0 {
			return result, nil
		}
		if len(result.Referrals) > 0 {
			return nil, errors.New("LDAP paged search returned referrals; directory result is incomplete")
		}
		if paging == nil {
			return nil, errors.New("LDAP server did not return a paging control")
		}
		cookie = append([]byte(nil), paging.Cookie...)
		if len(cookie) == 0 {
			return result, nil
		}
		if seen[string(cookie)] {
			return nil, errors.New("LDAP server repeated a paging cookie")
		}
		seen[string(cookie)] = true
	}
}
