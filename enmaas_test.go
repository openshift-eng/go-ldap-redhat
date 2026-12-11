package ldap_redhat

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

func reply(c net.Conn, id int64, tag ber.Tag, children ...*ber.Packet) {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	for _, child := range children {
		op.AppendChild(child)
	}
	p.AppendChild(op)
	c.Write(p.Bytes())
}
func done(c net.Conn, id int64, code int, cookie *string) {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	for i := 0; i < 2; i++ {
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	}
	p.AppendChild(op)
	if cookie != nil {
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
		control := ldap.NewControlPaging(500)
		control.SetCookie([]byte(*cookie))
		controls.AppendChild(control.Encode())
		p.AppendChild(controls)
	}
	c.Write(p.Bytes())
}
func entry(c net.Conn, id int64, attrs map[string]string) {
	a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for k, v := range attrs {
		item := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		item.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, ""))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
		item.AppendChild(values)
		a.AppendChild(item)
	}
	reply(c, id, ldap.ApplicationSearchResultEntry, ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid=test,cn=users,cn=accounts,dc=ipa,dc=redhat,dc=com", ""), a)
}
func serve(t *testing.T, ln net.Listener, handle func(net.Conn, int64, *ber.Packet)) string {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					p, err := ber.ReadPacket(c)
					if err != nil {
						return
					}
					id := p.Children[0].Value.(int64)
					switch p.Children[1].Tag {
					case ldap.ApplicationBindRequest:
						reply(c, id, ldap.ApplicationBindResponse, ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""), ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""), ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
					case ldap.ApplicationSearchRequest:
						handle(c, id, p)
					case ldap.ApplicationUnbindRequest:
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}
func server(t *testing.T, handle func(net.Conn, int64, *ber.Packet)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return "ldap://" + serve(t, ln, handle)
}
func searcher(t *testing.T, url string) *Searcher {
	t.Helper()
	s, err := NewSearcher(Config{LdapServers: []string{url}, ConnectTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestEnMaaSUUIDAndAIRBatchCompatibility(t *testing.T) {
	filters := make(chan string, 3)
	u := server(t, func(c net.Conn, id int64, p *ber.Packet) {
		filter, _ := ldap.DecompileFilter(p.Children[1].Children[6])
		filters <- filter
		entry(c, id, map[string]string{"uid": "alice", "mail": "ALICE@example.test", "rhatUUID": "abc", "title": "Old title", "rhatJobTitle": "IPA title", "givenName": "Alice", "rhatOrganization": "Engineering", "rhatDeactivated": "FALSE"})
		done(c, id, 0, nil)
	})
	s := searcher(t, u)
	got, err := s.GetUsers(context.Background(), []Identifier{{IDTEmail, "alice@example.test"}, {IDTUUID, "ABC"}, {IDTUID, "alice"}, {IDTUID, "missing"}})
	if err != nil || len(got) != 4 || got[0].UID != "alice" || got[1].UID != "alice" || got[2].UID != "alice" || got[3].UID != "" {
		t.Fatalf("batch: %+v %v", got, err)
	}
	if got[0].Title != "Old title" || got[0].RhatJobTitle != "IPA title" || got[0].GivenName != "Alice" || got[0].RhatOrganization != "Engineering" || got[0].RhatDeactivated != "FALSE" {
		t.Fatalf("fields: %+v", got[0])
	}
	<-filters
	_, err = s.GetUser(context.Background(), Identifier{IDTUUID, "*)(uid=*)"})
	if err != nil {
		t.Fatal(err)
	}
	if f := <-filters; f != "(rhatUUID=\\2a\\29\\28uid=\\2a\\29)" {
		t.Fatalf("unescaped filter %q", f)
	}
}
func TestEnMaaSManagerBaseAndLegacyDefault(t *testing.T) {
	for _, base := range []string{"", "cn=users,cn=accounts,dc=ipa,dc=redhat,dc=com"} {
		t.Run(base, func(t *testing.T) {
			filters := make(chan string, 1)
			u := server(t, func(c net.Conn, id int64, p *ber.Packet) {
				f, _ := ldap.DecompileFilter(p.Children[1].Children[6])
				filters <- f
				done(c, id, 0, nil)
			})
			s := searcher(t, u)
			s.Config.ManagerBaseDN = base
			_, err := s.FindDirectReports(context.Background(), "alice")
			if err != nil {
				t.Fatal(err)
			}
			want := base
			if want == "" {
				want = "ou=users,dc=redhat,dc=com"
			}
			if got := <-filters; got != "(&(manager=uid=alice,"+want+"))" {
				t.Fatal(got)
			}
		})
	}
}
func TestEnMaaSPagingAndPartialFailures(t *testing.T) {
	for _, mode := range []string{"success", "failure", "missing-control", "repeated-cookie"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			u := server(t, func(c net.Conn, id int64, p *ber.Packet) {
				n := calls.Add(1)
				entry(c, id, map[string]string{"uid": "user", "rhatUUID": "id"})
				cookie := "next"
				if n > 1 {
					cookie = ""
				}
				switch mode {
				case "failure":
					if n > 1 {
						done(c, id, ldap.LDAPResultSizeLimitExceeded, nil)
						return
					}
				case "missing-control":
					done(c, id, 0, nil)
					return
				case "repeated-cookie":
					cookie = "next"
				}
				done(c, id, 0, &cookie)
			})
			s := searcher(t, u)
			users, err := s.SearchUsers(context.Background(), "")
			if mode == "success" {
				if err != nil || len(users) != 2 || calls.Load() != 2 {
					t.Fatalf("%v %v calls=%d", users, err, calls.Load())
				}
			} else if err == nil || users != nil {
				t.Fatalf("partial result accepted: %v %v", users, err)
			}
		})
	}
}
func TestEnMaaSCancellationAndRequestTimeout(t *testing.T) {
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	defer close(release)
	u := server(t, func(c net.Conn, id int64, p *ber.Packet) { arrived <- struct{}{}; <-release })
	s := searcher(t, u)
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan error, 1)
	go func() { _, err := s.GetUser(ctx, Identifier{IDTUID, "alice"}); out <- err }()
	<-arrived
	cancel()
	select {
	case err := <-out:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation ignored")
	}
	s.Config.RequestTimeout = 25 * time.Millisecond
	_, err := s.GetUser(context.Background(), Identifier{IDTUID, "alice"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
}
func TestEnMaaSConnectionFailover(t *testing.T) {
	// First server accepts TCP but never responds to Bind. Per-server timeout
	// must close it and allow the healthy second server to be used.
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	go func() {
		c, err := first.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, 4096)
			for {
				if _, err = c.Read(buf); err != nil {
					return
				}
			}
		}
	}()
	second := server(t, func(c net.Conn, id int64, p *ber.Packet) { done(c, id, 0, nil) })
	s, err := NewSearcher(Config{LdapServers: []string{"ldap://" + first.Addr().String(), second}, Username: "test", Password: "not-a-secret", ConnectTimeout: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.FindDirectReports(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
}
func TestEnMaaSCustomCA(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	certificate := certServer.TLS.Certificates[0]
	certServer.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, ln, func(c net.Conn, id int64, p *ber.Packet) { done(c, id, 0, nil) })
	cfg := Config{LdapServers: []string{"ldaps://" + addr}, CAFile: ca, VerifySSL: true, ConnectTimeout: time.Second}
	s, err := NewSearcher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	cfg.TLSServerName = "wrong.example.test"
	if s, err = NewSearcher(cfg); err == nil {
		s.Close()
		t.Fatal("hostname mismatch accepted")
	}
	cfg.CAFile = ""
	cfg.TLSServerName = ""
	if s, err = NewSearcher(cfg); err == nil {
		s.Close()
		t.Fatal("untrusted CA accepted")
	}
}
func TestEnMaaSInvalidCAAndCanceledConnect(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "bad.pem")
	os.WriteFile(ca, []byte("invalid"), 0600)
	_, err := NewSearcher(Config{LdapServers: []string{"ldap://127.0.0.1:1"}, CAFile: ca})
	if err == nil || !strings.Contains(err.Error(), "certificates") {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = NewSearcherContext(ctx, Config{})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestEnMaaSYAMLConfiguration(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte("environments:\n  stage:\n    ldap_servers: [ldaps://example.test]\n    manager_base_dn: cn=users,cn=accounts,dc=ipa,dc=redhat,dc=com\n    ca_file: /secrets/ca.pem\n    tls_server_name: example.test\n    connect_timeout: 3s\n    request_timeout: 20s\n    page_size: 250\n")
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := tryLoadYAMLFile(p, "stage")
	if cfg == nil || cfg.ConnectTimeout != 3*time.Second || cfg.RequestTimeout != 20*time.Second || cfg.PageSize != 250 || cfg.CAFile != "/secrets/ca.pem" || cfg.TLSServerName != "example.test" || !strings.HasPrefix(cfg.ManagerBaseDN, "cn=users") {
		t.Fatalf("config: %+v", cfg)
	}
}
func TestEnMaaSAttributeMapping(t *testing.T) {
	attrs := map[string][]string{"givenName": {"A"}, "c": {"US"}, "co": {"USA"}, "title": {"legacy"}, "rhatJobTitle": {"new"}, "rhatOrganization": {"org"}, "rhatGeo": {"geo"}, "rhatOfficeLocation": {"office"}, "rhatWorkerId": {"worker"}, "rhatSupervisorWorkerId": {"supervisor"}, "rhatEmployeeSubType": {"subtype"}, "rhatPersonType": {"person"}, "rhatDeactivated": {"FALSE"}}
	r := entryToUserRecord(ldap.NewEntry("uid=a", attrs))
	values := map[string]string{"givenName": r.GivenName, "c": r.CountryCode, "co": r.Country, "title": r.Title, "rhatJobTitle": r.RhatJobTitle, "rhatOrganization": r.RhatOrganization, "rhatGeo": r.RhatGeo, "rhatOfficeLocation": r.RhatOfficeLocation, "rhatWorkerId": r.RhatWorkerID, "rhatSupervisorWorkerId": r.RhatSupervisorWorkerID, "rhatEmployeeSubType": r.RhatEmployeeSubType, "rhatPersonType": r.RhatPersonType, "rhatDeactivated": r.RhatDeactivated}
	for attr, got := range values {
		if got != attrs[attr][0] {
			t.Errorf("%s got %s", attr, got)
		}
	}
	if r.DN != "uid=a" {
		t.Fatal(r.DN)
	}
	if empty := entryToUserRecord(ldap.NewEntry("", nil)); empty.RhatDeactivated != "" || empty.GivenName != "" {
		t.Fatal("missing attributes should stay empty")
	}
}
func TestEnMaaSRecursiveFailureAndCycle(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{false: "cycle", true: "failure"}[failure], func(t *testing.T) {
			var calls atomic.Int32
			u := server(t, func(c net.Conn, id int64, p *ber.Packet) {
				n := calls.Add(1)
				if failure && n > 1 {
					done(c, id, ldap.LDAPResultUnavailable, nil)
					return
				}
				entry(c, id, map[string]string{"uid": "alice"})
				done(c, id, 0, nil)
			})
			s := searcher(t, u)
			users, err := s.FindDirectReports(context.Background(), "boss", ReportSearchOptions{Recursive: true})
			if failure {
				if err == nil || users != nil {
					t.Fatalf("partial tree: %v %v", users, err)
				}
			} else if err != nil || len(users) != 1 || calls.Load() != 2 {
				t.Fatalf("cycle: %v %v calls=%d", users, err, calls.Load())
			}
		})
	}
}

func TestEnMaaSStartTLSWithCustomCA(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	certificate := certServer.TLS.Certificates[0]
	certServer.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverDone := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer c.Close()
		p, err := ber.ReadPacket(c)
		if err != nil {
			serverDone <- err
			return
		}
		if p.Children[1].Tag != ldap.ApplicationExtendedRequest {
			serverDone <- errors.New("expected StartTLS")
			return
		}
		reply(c, p.Children[0].Value.(int64), ldap.ApplicationExtendedResponse, ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""), ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""), ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		secure := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
		serverDone <- secure.Handshake()
		buf := make([]byte, 4096)
		secure.Read(buf)
	}()
	s, err := NewSearcher(Config{LdapServers: []string{"ldap://" + ln.Addr().String()}, CAFile: ca, UseStartTLS: true, VerifySSL: true, ConnectTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err = <-serverDone; err != nil {
		t.Fatal(err)
	}
}
