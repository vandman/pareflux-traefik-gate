// SPDX-License-Identifier: Apache-2.0
// FR: Vérifie les frontières HTTP de sécurité avec de vrais services en boucle locale.
// EN: Verifies security HTTP boundaries with real loopback services.
// Called by: go test; Calls: Gate initialization and local HTTP servers.
package pareflux_traefik_gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// securityHTTPBouncer initializes the production clients with a disposable engine.
// FR: Le nettoyage annule aussi les requêtes en cours et les connexions inactives.
// EN: Cleanup also cancels outstanding queries and idle connections.
// Called by: security HTTP tests; Calls: New.
func securityHTTPBouncer(t *testing.T, upstream string) *Bouncer {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	cfg := CreateConfig()
	cfg.Enabled = true
	cfg.CrowdsecLapiHost = u.Host
	cfg.CrowdsecLapiKey = "audit-dummy-key"
	cfg.MetricsUpdateIntervalSeconds = 0
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h, err := New(ctx, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), cfg, "security-http")
	if err != nil {
		t.Fatal(err)
	}
	return h.(*Bouncer)
}

// TestSecurityRedirects rejects cross-origin redirects for both security clients.
// FR: La destination ne reçoit ni appel ni clef et son HTTP 200 ne valide pas AppSec.
// EN: The destination receives neither calls nor keys and its HTTP 200 cannot validate AppSec.
// Called by: go test; Calls: real production clients, appsecQuery, crowdsecQuery.
func TestSecurityRedirects(t *testing.T) {
	var calls atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); io.WriteString(w, "null") }))
	defer sink.Close()
	target, _ := url.Parse(sink.URL)
	target.Host = "localhost:" + target.Port()
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.String(), status) }))
			defer upstream.Close()
			b := securityHTTPBouncer(t, upstream.URL)
			if _, err := crowdsecQuery(b, upstream.URL, nil); err == nil {
				t.Fatal("LAPI redirect accepted")
			}
			u, _ := url.Parse(upstream.URL)
			b.appsecScheme, b.appsecHost, b.appsecPath = u.Scheme, u.Host, "/"
			b.appsecKey = "audit-dummy-key"
			if err := appsecQuery(b, "192.0.2.1", httptest.NewRequest("GET", "http://protected.example/", nil)); err == nil {
				t.Fatal("AppSec redirect accepted")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("redirect destination was contacted")
	}
}

// TestLiveCancellation stops an already running LAPI query when its visitor leaves.
// FR: Le service amont constate l'annulation sans attendre le délai HTTP.
// EN: The upstream observes cancellation without waiting for the HTTP timeout.
// Called by: go test; Calls: liveDecision and server request context.
func TestLiveCancellation(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done(); close(stopped) }))
	defer upstream.Close()
	b := securityHTTPBouncer(t, upstream.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := liveDecision(ctx, b, "192.0.2.1"); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("query did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("query did not stop")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("upstream not canceled")
	}
}

// TestTrustedClientStillInspected exempts trusted addresses from IP bans only.
// FR: Un refus AppSec reste appliqué aux clients approuvés sans consultation LAPI.
// EN: AppSec denials still apply to trusted clients without a LAPI lookup.
// Called by: go test; Calls: New and real local security endpoints.
func TestTrustedClientStillInspected(t *testing.T) {
	var lapiCalls, inspections atomic.Int64
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lapiCalls.Add(1)
		io.WriteString(w, `[{"type":"ban","duration":"1h"}]`)
	}))
	defer lapi.Close()
	appsec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inspections.Add(1)
		if r.Header.Get("X-Audit-Deny") == "true" {
			w.WriteHeader(403)
		} else {
			w.WriteHeader(200)
		}
	}))
	defer appsec.Close()
	lapiURL, _ := url.Parse(lapi.URL)
	appsecURL, _ := url.Parse(appsec.URL)
	cfg := CreateConfig()
	cfg.Enabled = true
	cfg.CrowdsecLapiHost = lapiURL.Host
	cfg.CrowdsecLapiKey = "audit-dummy-key"
	cfg.MetricsUpdateIntervalSeconds = 0
	cfg.ClientTrustedIPs = []string{"192.0.2.1"}
	cfg.CrowdsecAppsecEnabled = true
	cfg.CrowdsecAppsecHost = appsecURL.Host
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h, err := New(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }), cfg, "trusted-appsec")
	if err != nil {
		t.Fatal(err)
	}
	for _, deny := range []bool{false, true} {
		r := httptest.NewRequest("GET", "http://protected.example/", nil)
		r.RemoteAddr = "192.0.2.1:1234"
		if deny {
			r.Header.Set("X-Audit-Deny", "true")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		expected := 200
		if deny {
			expected = 403
		}
		if w.Code != expected {
			t.Fatalf("trusted client status=%d want=%d", w.Code, expected)
		}
	}
	if inspections.Load() != 2 || lapiCalls.Load() != 0 {
		t.Fatal("trusted IP did not bypass only IP decisions")
	}
}

// TestLiveQueryCapacity bounds upstream concurrency and allows independent waiter cancellation.
// FR: Les visiteurs d'une même IP partagent une consultation, sans consommer un second emplacement.
// EN: Visitors sharing an IP share one query without consuming another slot.
// Called by: go test; Calls: liveDecision, ServeHTTP and bounded blocking HTTP transport.
func TestLiveQueryCapacity(t *testing.T) {
	started := make(chan struct{}, maxLiveQueries+1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	b := securityTransportBouncer(t, func(r *http.Request) (*http.Response, error) {
		started <- struct{}{}
		select {
		case <-release:
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("null")), Request: r}, nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	done := make(chan error, maxLiveQueries)
	for n := 0; n < maxLiveQueries; n++ {
		go func(n int) {
			_, err := liveDecision(context.Background(), b, fmt.Sprintf("192.0.2.%d", n+1))
			done <- err
		}(n)
	}
	for n := 0; n < maxLiveQueries; n++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("queries did not start")
		}
	}
	if _, err := liveDecision(context.Background(), b, "198.51.100.1"); !errors.Is(err, errLiveCapacity) {
		t.Fatalf("capacity not enforced: %v", err)
	}
	req := httptest.NewRequest("GET", "http://protected.example/", nil)
	req.RemoteAddr = "198.51.100.1:1234"
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" || atomic.LoadInt64(&b.engine.blockedRequests) != 0 {
		t.Fatal("capacity refusal policy changed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := liveDecision(ctx, b, "192.0.2.1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shared waiter did not cancel independently: %v", err)
	}
	select {
	case <-started:
		t.Fatal("same IP launched another query")
	default:
	}
	// FR: Libère les appels avant le nettoyage du moteur. EN: Release calls before engine cleanup.
	releaseAll()
	for n := 0; n < maxLiveQueries; n++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("query did not finish")
		}
	}
}

// securityTestTransport replaces only HTTP I/O while retaining production request handling.
// FR: Le transport déterministe vérifie annulations et délais sans socket.
// EN: The deterministic transport verifies cancellation and timeouts without sockets.
// Called by: maintenance tests; Calls: the supplied transport function.
type securityTestTransport func(*http.Request) (*http.Response, error)

// RoundTrip implements the HTTP transport contract for fixtures.
// FR: La fonction fournie respecte le contexte de requête.
// EN: The supplied function follows the request context.
// Called by: http.Client; Calls: securityTestTransport.
func (f securityTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// securityTransportBouncer creates production clients with an isolated fake endpoint.
// FR: Chaque moteur reste distinct ; l'initialisation live n'effectue aucun appel réseau.
// EN: Each engine remains isolated; live initialization performs no network call.
// Called by: maintenance tests; Calls: securityHTTPBouncer.
func securityTransportBouncer(t *testing.T, transport securityTestTransport) *Bouncer {
	t.Helper()
	b := securityHTTPBouncer(t, fmt.Sprintf("http://security-%d.example", time.Now().UnixNano()))
	b.httpClient.Transport = transport
	return b
}

// TestLiveHTTPAttribution preserves refusal status while identifying the actual source.
// FR: Une décision ban/captcha valide et une erreur LAPI restent distinctes dans le vrai handler.
// EN: Valid ban/captcha decisions and LAPI errors remain distinct in the real handler.
// Called by: go test; Calls: securityTransportBouncer, ServeHTTP.
func TestLiveHTTPAttribution(t *testing.T) {
	for _, mode := range []string{"live", "none"} {
		for _, tc := range []struct {
			name, body, reason string
			status             int
			timeout, captcha   bool
		}{
			{name: "clean-null", body: "null"},
			{name: "clean-empty", body: "[]"},
			{name: "captcha", body: `[{"type":"captcha","duration":"1h"}]`, captcha: true},
			{name: "ban", body: `[{"type":"ban","duration":"1h"}]`, reason: "LAPI"},
			{name: "captcha-fallback", body: `[{"type":"captcha","duration":"1h"}]`, reason: "LAPI"},
			{name: "bad-json", body: `invalid`, reason: "TECHNICAL_ISSUE"},
			{name: "bad-duration", body: `[{"type":"ban","duration":"invalid"}]`, reason: "TECHNICAL_ISSUE"},
			{name: "unavailable", status: 503, reason: "TECHNICAL_ISSUE"},
			{name: "upstream-timeout", timeout: true, reason: "TECHNICAL_ISSUE"},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				b := securityTransportBouncer(t, func(r *http.Request) (*http.Response, error) {
					if tc.timeout {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					status := tc.status
					if status == 0 {
						status = 200
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body)), Request: r}, nil
				})
				b.crowdsecMode = mode
				b.banTemplate = template.Must(template.New("reason").Parse("{{.RemediationReason}}"))
				b.remediationStatusCode = 451
				b.remediationCustomHeader = "X-Test-Remediation"
				nextCalls := 0
				b.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalls++; w.WriteHeader(204) })
				if tc.captcha {
					path := filepath.Join(t.TempDir(), "captcha.html")
					if err := os.WriteFile(path, []byte("captcha {{.SiteKey}}"), 0600); err != nil {
						t.Fatal(err)
					}
					if err := b.captchaClient.New(b.log, b.cacheClient, b.httpClient, "hcaptcha", "", "", "", "", "fixture-site", "fixture-secret", b.remediationCustomHeader, path, 60); err != nil {
						t.Fatal(err)
					}
				}
				if tc.timeout {
					b.httpClient.Timeout = 20 * time.Millisecond
				}
				req := httptest.NewRequest("GET", "http://protected.example/", nil)
				req.RemoteAddr = "192.0.2.1:1234"
				w := httptest.NewRecorder()
				b.ServeHTTP(w, req)
				wantStatus, wantBody, wantMarker, wantNext, wantDropped := 451, tc.reason, "ban", 0, int64(1)
				if tc.body == "null" || tc.body == "[]" {
					wantStatus, wantBody, wantMarker, wantNext, wantDropped = 204, "", "", 1, 0
				}
				if tc.captcha {
					wantStatus, wantBody, wantMarker = 200, "captcha fixture-site", "captcha"
				}
				wantRequestMarker := ""
				if wantMarker == "ban" {
					wantRequestMarker = "ban"
				}
				if w.Code != wantStatus || strings.TrimSpace(w.Body.String()) != wantBody || w.Header().Get("X-Test-Remediation") != wantMarker || req.Header.Get("X-Test-Remediation") != wantRequestMarker || nextCalls != wantNext || atomic.LoadInt64(&b.engine.blockedRequests) != wantDropped {
					t.Fatalf("status=%d body=%q marker=%q request-marker=%q next=%d dropped=%d", w.Code, w.Body.String(), w.Header().Get("X-Test-Remediation"), req.Header.Get("X-Test-Remediation"), nextCalls, atomic.LoadInt64(&b.engine.blockedRequests))
				}
			})
		}
	}
}

// TestLiveHTTPCancellation does not attribute a departing visitor to CrowdSec.
// FR: Annulation et échéance visiteur n'écrivent ni réponse, ni marqueur et ne comptent aucun refus.
// EN: Visitor cancellation and expiry write no response or marker and count no refusal.
// Called by: go test; Calls: securityTransportBouncer, ServeHTTP, visitor contexts.
func TestLiveHTTPCancellation(t *testing.T) {
	for _, mode := range []string{"live", "none"} {
		for _, deadline := range []bool{false, true} {
			t.Run(mode+"/"+fmt.Sprint(deadline), func(t *testing.T) {
				started := make(chan struct{})
				b := securityTransportBouncer(t, func(r *http.Request) (*http.Response, error) {
					close(started)
					<-r.Context().Done()
					return nil, r.Context().Err()
				})
				b.crowdsecMode = mode
				b.remediationCustomHeader = "X-Test-Remediation"
				ctx, cancel := context.WithCancel(context.Background())
				if deadline {
					cancel()
					ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
				}
				defer cancel()
				req := httptest.NewRequest("GET", "http://protected.example/", nil).WithContext(ctx)
				req.RemoteAddr = "192.0.2.1:1234"
				w := httptest.NewRecorder()
				w.Code = 0
				done := make(chan struct{})
				go func() { b.ServeHTTP(w, req); close(done) }()
				select {
				case <-started:
				case <-time.After(3 * time.Second):
					t.Fatal("lookup not started")
				}
				if !deadline {
					cancel()
				}
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("handler did not stop")
				}
				if w.Code != 0 || w.Body.Len() != 0 || w.Header().Get("X-Test-Remediation") != "" || req.Header.Get("X-Test-Remediation") != "" || atomic.LoadInt64(&b.engine.blockedRequests) != 0 {
					t.Fatalf("canceled visitor produced response or dropped count: status=%d dropped=%d", w.Code, atomic.LoadInt64(&b.engine.blockedRequests))
				}
			})
		}
	}
}

// TestUnsupportedLiveDecisionWarnsWithoutChangingOutcome preserves refusal and cache semantics.
// FR: Un type inconnu reste refusé et le journal attribue correctement le mode live.
// EN: An unknown type stays refused and its log correctly identifies the live query.
// Called by: go test; Calls: securityTransportBouncer, queryLiveDecision, cache Get.
func TestUnsupportedLiveDecisionWarnsWithoutChangingOutcome(t *testing.T) {
	b := securityTransportBouncer(t, func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`[{"type":"unsupported","duration":"1h"}]`)), Request: r}, nil
	})
	var logs bytes.Buffer
	b.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	value, err := queryLiveDecision(context.Background(), b, "192.0.2.29")
	if value != "" || !errors.Is(err, errLiveBanned) {
		t.Fatalf("outcome changed: value=%q error=%v", value, err)
	}
	cached, cacheErr := b.cacheClient.Get("192.0.2.29")
	if cached != "" || cacheErr == nil {
		t.Fatalf("cache outcome changed: value=%q error=%v", cached, cacheErr)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "queryLiveDecision:unknownType unsupported") || strings.Contains(logs.String(), "handleStreamCache") {
		t.Fatal("incorrect warning", logs.String())
	}
}
