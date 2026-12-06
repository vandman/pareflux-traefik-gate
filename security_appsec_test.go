// SPDX-License-Identifier: Apache-2.0
// FR: Reproduit les contournements de protocole, les corps excessifs et l'annulation d'inspection.
// EN: Reproduces protocol bypasses, oversized bodies and inspection cancellation.
// Called by: go test; Calls: AppSec fixture, request contexts, memory accounting.
package pareflux_traefik_gate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/vandman/pareflux-traefik-gate/pkg/configuration"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestAppsecRejectsSpoofedStreamingHeaders requires protocol-valid upgrades for body exemptions.
// FR: Un simple en-tête ne doit plus rendre un corps invisible.
// EN: A single header must no longer hide a body.
// Called by: go test; Calls: shouldInspectAppsecBody.
func TestAppsecRejectsSpoofedStreamingHeaders(t *testing.T) {
	b := &Bouncer{appsecBodyLimit: 1024}
	for _, header := range []string{"Upgrade", "Content-Type"} {
		r := httptest.NewRequest("POST", "http://example/", strings.NewReader("attack"))
		r.Header.Set(header, map[string]string{"Upgrade": "websocket", "Content-Type": "application/grpc"}[header])
		if !shouldInspectAppsecBody(b, r) {
			t.Fatal("spoof bypassed body inspection", header)
		}
	}
	r := httptest.NewRequest("GET", "http://example/", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "keep-alive, Upgrade")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "MDEyMzQ1Njc4OWFiY2RlZg==")
	if shouldInspectAppsecBody(b, r) {
		t.Fatal("valid bodyless websocket handshake buffered")
	}
}

// TestAppsecLimitCancellationAndCapacity keeps reservations until replay closes and rejects unsafe loads.
// FR: Contrôle le refus, la restitution mémoire et la propagation d'une annulation cliente.
// EN: Checks rejection, memory release and propagation of client cancellation.
// Called by: go test; Calls: appsecQuery, replay Close, HTTP context.
func TestAppsecLimitCancellationAndCapacity(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(200) }))
	defer upstream.Close()
	b := testAppsecBouncer(t, upstream.URL, 4)
	before := atomic.LoadInt64(&inspectionBytes)
	r := httptest.NewRequest("POST", "http://example/", bytes.NewReader([]byte("12345")))
	if err := appsecQuery(b, "192.0.2.1", r); !errors.Is(err, errBodyTooLarge) {
		t.Fatal("oversized body accepted", err)
	}
	if atomic.LoadInt64(&inspectionBytes) != before {
		t.Fatal("reservation leaked after body rejection")
	}
	r = httptest.NewRequest("POST", "http://example/", strings.NewReader("1234"))
	if err := appsecQuery(b, "192.0.2.1", r); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(&inspectionBytes) <= before {
		t.Fatal("reservation released before replay")
	}
	releaseInspectionBody(r)
	releaseInspectionBody(r)
	waitInspectionBytes(t, before)
	if atomic.LoadInt64(&inspectionBytes) != before {
		t.Fatal("replay accounting incorrect")
	}
	if !reserveInspection(maxInspectionBytes) {
		t.Fatal("cannot reserve test budget")
	}
	r = httptest.NewRequest("POST", "http://example/", strings.NewReader("x"))
	err := appsecQuery(b, "192.0.2.1", r)
	atomic.AddInt64(&inspectionBytes, -maxInspectionBytes)
	if !errors.Is(err, errInspectionCapacity) {
		t.Fatal("budget exhaustion accepted", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = httptest.NewRequest("POST", "http://example/", strings.NewReader("x")).WithContext(ctx)
	if err := appsecQuery(b, "192.0.2.1", r); !errors.Is(err, context.Canceled) {
		t.Fatal("client cancellation ignored", err)
	}
}

// TestAppsecReadBudgetInterruptsSlowBody verifies the read itself belongs to the inspection deadline.
// FR: Le délai ne commence pas seulement après le préchargement du corps.
// EN: The deadline does not start only after preloading the body.
// Called by: go test; Calls: pipe Close on context cancellation.
func TestAppsecReadBudgetInterruptsSlowBody(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	b := &Bouncer{appsecBodyLimit: 1024, appsecTimeout: 30 * time.Millisecond}
	r := httptest.NewRequest("POST", "http://example/", reader)
	start := time.Now()
	if err := appsecQuery(b, "192.0.2.1", r); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("slow body did not expire", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("body deadline exceeded")
	}
}

// TestUploadExceptionIsScoped keeps sensitive routes strict while allowing declared upload methods.
// FR: Une route, un domaine ou une méthode différents ne bénéficient pas de l'exception.
// EN: Different routes, hosts or methods do not inherit the exception.
// Called by: go test; Calls: compileBodyExceptions, partialBodyAllowed.
func TestUploadExceptionIsScoped(t *testing.T) {
	rules, err := compileBodyExceptions([]configuration.AppsecBodyException{{Host: "registry.example", PathRegexp: "^/v2/.*/blobs/uploads/", Methods: []string{"PATCH", "PUT"}}})
	if err != nil {
		t.Fatal(err)
	}
	b := &Bouncer{appsecBodyExceptions: rules}
	for _, tc := range []struct {
		method, url string
		allow       bool
	}{{"PATCH", "https://registry.example/v2/team/repo/blobs/uploads/id", true}, {"POST", "https://registry.example/users/sign_in", false}, {"GET", "https://registry.example/v2/team/repo/blobs/uploads/id", false}, {"PATCH", "https://other.example/v2/team/repo/blobs/uploads/id", false}, {"PATCH", "https://registry.example/v2/a/../../users/sign_in", false}} {
		r := httptest.NewRequest(tc.method, tc.url, nil)
		if b.partialBodyAllowed(r) != tc.allow {
			t.Fatal("incorrect upload policy", tc)
		}
	}
}

// TestAppsecOutageGraceSurvivesTraffic avoids consuming the whole grace in a busy second.
// FR: La grâce finit après le délai et le seuil ; un refus de sécurité ne bénéficie jamais de cette grâce.
// EN: Grace ends after both time and failure thresholds; security denials never receive grace.
// Called by: go test; Calls: appsecQuery with real HTTP failures.
func TestAppsecOutageGraceSurvivesTraffic(t *testing.T) {
	var status atomic.Int64
	status.Store(503)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(status.Load())) }))
	defer upstream.Close()
	b := testAppsecBouncer(t, upstream.URL, 1024)
	b.engine = &engineState{lastAppsecSuccess: time.Now().Unix()}
	b.updateMaxFailure = 3
	b.failureGraceSeconds = 60
	b.appsecUnreachableBlock = true
	b.appsecFailureBlock = true
	for n := 0; n < 20; n++ {
		if err := appsecQuery(b, "192.0.2.1", httptest.NewRequest("GET", "http://example/", nil)); err != nil {
			t.Fatal("traffic exhausted time grace", err)
		}
	}
	atomic.StoreInt64(&b.engine.lastAppsecSuccess, time.Now().Add(-time.Minute-time.Second).Unix())
	if err := appsecQuery(b, "192.0.2.1", httptest.NewRequest("GET", "http://example/", nil)); err == nil {
		t.Fatal("expired grace remained open")
	}
	atomic.StoreInt64(&b.engine.lastAppsecSuccess, time.Now().Unix())
	status.Store(403)
	if err := appsecQuery(b, "192.0.2.1", httptest.NewRequest("GET", "http://example/", nil)); err == nil {
		t.Fatal("security denial received outage grace")
	}
}

// TestEntrypointAndRouterInspectOnce verifies shared policies do not consume the request twice.
// FR: La protection d'entrypoint ne double pas l'inspection d'un routeur déjà protégé.
// EN: Entrypoint protection does not duplicate inspection on an already protected router.
// Called by: go test; Calls: New, ServeHTTP and a counting AppSec fixture.
func TestEntrypointAndRouterInspectOnce(t *testing.T) {
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	endpoint, _ := url.Parse(upstream.URL)
	cfg := CreateConfig()
	cfg.Enabled = true
	cfg.CrowdsecMode = "appsec"
	cfg.CrowdsecLapiKey = "fixture"
	cfg.CrowdsecAppsecEnabled = true
	cfg.CrowdsecAppsecHost = endpoint.Host
	cfg.CrowdsecAppsecScheme = "http"
	cfg.MetricsUpdateIntervalSeconds = 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { data, _ := io.ReadAll(r.Body); w.Write(data) })
	inner, err := New(ctx, backend, cfg, "router")
	if err != nil {
		t.Fatal(err)
	}
	outer, err := New(ctx, inner, cfg, "entrypoint")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "http://example/", strings.NewReader("body preserved"))
	r.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	outer.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "body preserved" || calls.Load() != 1 {
		t.Fatalf("status=%d body=%q inspections=%d", w.Code, w.Body.String(), calls.Load())
	}
}

// waitInspectionBytes waits for native pipe writers to relinquish their buffer references.
// FR: La libération est asynchrone et doit rester indépendante du backend.
// EN: Release is asynchronous and must remain independent of the backend.
// Called by: regression tests; Calls: atomic accounting.
func waitInspectionBytes(t *testing.T, expected int64) {
	t.Helper()
	until := time.Now().Add(time.Second)
	for atomic.LoadInt64(&inspectionBytes) != expected && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if got := atomic.LoadInt64(&inspectionBytes); got != expected {
		t.Fatalf("reserved=%d expected=%d", got, expected)
	}
}

// TestInspectionPrefixReleaseAndClientQuota reproduces small bodies and slow upload tails.
// FR: Le préfixe libère mémoire et quota avant de lire la suite ou d'attendre la réponse.
// EN: Prefix consumption frees memory and quota before reading the tail or awaiting the response.
// Called by: go test; Calls: appsecQuery, native replay, per-client quota.
func TestInspectionPrefixReleaseAndClientQuota(t *testing.T) {
	waitInspectionBytes(t, 0)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(200) }))
	defer upstream.Close()
	b := testAppsecBouncer(t, upstream.URL, 1<<20)
	r := httptest.NewRequest("POST", "http://example/", strings.NewReader("tiny"))
	if err := appsecQuery(b, "192.0.2.1", r); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&inspectionBytes); got != 4 {
		t.Fatalf("small body reserves %d bytes", got)
	}
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		t.Fatal(err)
	}
	waitInspectionBytes(t, 0)
	releaseInspectionBody(r)

	// FR: La suite du corps reste bloquée alors que le préfixe est déjà consommé.
	// EN: The body tail stays stalled while the prefix is already consumed.
	b.appsecBodyLimit = 4
	b.appsecBodyLimitAction = "partial"
	reader, writer := io.Pipe()
	r = httptest.NewRequest("POST", "http://example/", reader)
	go func() { _, _ = writer.Write([]byte("12345")) }()
	if err := appsecQuery(b, "192.0.2.1", r); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(r.Body, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	waitInspectionBytes(t, 0)
	writer.Close()
	releaseInspectionBody(r)
	releases := []func(){}
	for n := 0; n < 4; n++ {
		release, ok := acquireInspectionClient("2001:db8::1", 4)
		if !ok {
			t.Fatal("quota prematurely exhausted")
		}
		releases = append(releases, release)
	}
	if _, ok := acquireInspectionClient("2001:db8::99", 4); ok {
		t.Fatal("IPv6 rotation bypassed quota")
	}
	other, ok := acquireInspectionClient("2001:db8:0:1::1", 4)
	if !ok {
		t.Fatal("unrelated client blocked")
	}
	other()
	for _, release := range releases {
		release()
		release()
	}
}

// TestConnectedTimeoutAndPayloadFailureNeverReceiveGrace keeps slow or failing payloads closed.
// FR: Une connexion établie et un HTTP 500 ne prouvent pas une panne d'infrastructure.
// EN: An established connection and HTTP 500 do not prove an infrastructure outage.
// Called by: go test; Calls: real delayed AppSec HTTP fixture.
func TestConnectedTimeoutAndPayloadFailureNeverReceiveGrace(t *testing.T) {
	for _, status := range []int{200, 500} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			if status == 200 {
				time.Sleep(80 * time.Millisecond)
			}
			w.WriteHeader(status)
		}))
		b := testAppsecBouncer(t, upstream.URL, 1024)
		b.appsecTimeout = 20 * time.Millisecond
		b.engine = &engineState{lastAppsecSuccess: time.Now().Unix()}
		b.failureGraceSeconds = 60
		b.appsecUnreachableBlock = false
		b.appsecFailureBlock = false
		r := httptest.NewRequest("POST", "http://example/", strings.NewReader("test"))
		if err := appsecQuery(b, "192.0.2.1", r); !errors.Is(err, errInspectionUnavailable) {
			t.Fatalf("unsafe grace status=%d error=%v", status, err)
		}
		releaseInspectionBody(r)
		upstream.Close()
	}
	waitInspectionBytes(t, 0)
}

// deadlineRecorder captures supported HTTP read deadlines without exposing socket internals.
// FR: Vérifie qu'aucune échéance nulle ne supprime la protection du proxy.
// EN: Verifies no zero deadline removes proxy protection.
// Called by: deadline regression test; Calls: httptest.ResponseRecorder.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

// SetReadDeadline records each deadline supplied through ResponseController.
// FR: Le double de test simule uniquement une capacité HTTP réellement prise en charge.
// EN: The test double only simulates a supported HTTP capability.
// Called by: ResponseController; Calls: append.
func (r *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	r.deadlines = append(r.deadlines, deadline)
	return nil
}

// TestInspectionRestoresFiniteReadDeadline prevents slow upload tails becoming unlimited.
// FR: La durée totale du corps reste finie après la fin de l'inspection.
// EN: The total body read duration remains finite after inspection completes.
// Called by: go test; Calls: handleNextServeHTTP with a supported response controller.
func TestInspectionRestoresFiniteReadDeadline(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(200) }))
	defer upstream.Close()
	b := testAppsecBouncer(t, upstream.URL, 1024)
	b.appsecEnabled = true
	b.appsecReadTimeout = time.Minute
	b.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(200) })
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	b.handleNextServeHTTP(w, httptest.NewRequest("POST", "http://example/", strings.NewReader("test")), "192.0.2.1")
	if len(w.deadlines) != 2 || w.deadlines[0].IsZero() || w.deadlines[1].IsZero() || !w.deadlines[1].After(w.deadlines[0]) {
		t.Fatal("finite deadline lost", w.deadlines)
	}
	waitInspectionBytes(t, 0)
}

// TestDefaultInspectionPreservesReadDeadline checks both supported and unsupported writers.
// FR: Une requête acceptée avec le réglage par défaut conserve les échéances du serveur.
// EN: An accepted request with the default setting preserves server deadlines.
// Called by: go test; Calls: CreateConfig, handleNextServeHTTP, waitInspectionBytes.
func TestDefaultInspectionPreservesReadDeadline(t *testing.T) {
	cfg := CreateConfig()
	if cfg.CrowdsecAppsecReadTimeoutSeconds != 0 || cfg.HTTPTimeoutSeconds != 10 {
		t.Fatal("unexpected timeout defaults")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(200) }))
	defer upstream.Close()
	for _, supported := range []bool{true, false} {
		b := testAppsecBouncer(t, upstream.URL, 1024)
		b.appsecEnabled = true
		b.appsecReadTimeout = time.Duration(cfg.CrowdsecAppsecReadTimeoutSeconds) * time.Second
		b.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(200) })
		recorder := httptest.NewRecorder()
		deadlines := &deadlineRecorder{ResponseRecorder: recorder}
		var w http.ResponseWriter = recorder
		if supported {
			w = deadlines
		}
		b.handleNextServeHTTP(w, httptest.NewRequest("POST", "http://example/", strings.NewReader("test")), "192.0.2.1")
		if recorder.Code != 200 || len(deadlines.deadlines) != 0 {
			t.Fatalf("supported=%t status=%d deadlines=%v", supported, recorder.Code, deadlines.deadlines)
		}
		waitInspectionBytes(t, 0)
	}
}

// TestStalledNetworkInspectionReleasesQuotas checks real HTTP body mutexes and HTTP/2 streams.
// FR: Le client ne termine pas son corps avant la restitution des lecteurs et quotas.
// EN: The client does not finish its body before readers and quotas are released.
// Called by: go test; Calls: handleNextServeHTTP, httptest TLS server, native HTTP transport.
func TestStalledNetworkInspectionReleasesQuotas(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, explicit := range []time.Duration{0, time.Minute} {
			t.Run(fmt.Sprintf("http2=%t/explicit=%s", h2, explicit), func(t *testing.T) {
				waitInspectionBytes(t, 0)
				b := &Bouncer{appsecEnabled: true, appsecBodyLimit: 1024, appsecTimeout: 80 * time.Millisecond, appsecReadTimeout: explicit, appsecMaxConcurrentPerClient: 4}
				b.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("stalled prefix reached backend") })
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b.handleNextServeHTTP(w, r, "192.0.2.21") }))
				server.EnableHTTP2 = h2
				server.StartTLS()
				defer server.Close()
				var response *http.Response
				if !h2 {
					// FR: Le pair brut reste ouvert après le refus, sans annulation automatique du transport client.
					// EN: The raw peer remains open after refusal, without automatic client transport cancellation.
					conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
						t.Fatal(err)
					}
					if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: example\r\nContent-Length: 1024\r\n\r\nx"); err != nil {
						t.Fatal(err)
					}
					response, err = http.ReadResponse(bufio.NewReader(conn), nil)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					client := server.Client()
					client.Timeout = 2 * time.Second
					reader, writer := io.Pipe()
					defer writer.Close()
					request, err := http.NewRequest("POST", server.URL, reader)
					if err != nil {
						t.Fatal(err)
					}
					request.ContentLength = 1024
					go func() { _, _ = writer.Write([]byte("x")) }()
					response, err = client.Do(request)
					if err != nil {
						t.Fatal(err)
					}
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusRequestTimeout || (response.ProtoMajor == 2) != h2 {
					t.Fatalf("status=%d protocol=%s", response.StatusCode, response.Proto)
				}
				waitInspectionBytes(t, 0)

				until := time.Now().Add(time.Second)
				for {
					inspectionClients.Lock()
					remaining := len(inspectionClients.counts)
					inspectionClients.Unlock()
					if remaining == 0 && len(inspectionReads) == 0 {
						break
					}
					if time.Now().After(until) {
						t.Fatalf("retained readers=%d client quotas=%d", len(inspectionReads), remaining)
					}
					time.Sleep(time.Millisecond)
				}
			})
		}
	}
}

// TestDefaultInspectionPreservesShorterServerDeadline checks accepted partial uploads over HTTP/1 and HTTP/2.
// FR: Une échéance serveur courte interrompt la suite du corps après inspection dans les deux protocoles.
// EN: A short server deadline interrupts the body tail after inspection in both protocols.
// Called by: go test; Calls: handleNextServeHTTP, native HTTP transports, server body reader.
func TestDefaultInspectionPreservesShorterServerDeadline(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%t", h2), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(200) }))
			defer upstream.Close()
			b := testAppsecBouncer(t, upstream.URL, 4)
			b.appsecEnabled = true
			b.appsecReadTimeout = 0
			b.appsecTimeout = time.Second
			b.appsecBodyLimitAction = "partial"
			readError := make(chan error, 1)
			b.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, err := io.Copy(io.Discard, r.Body)
				readError <- err
				w.WriteHeader(200)
			})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b.handleNextServeHTTP(w, r, "192.0.2.22") }))
			server.Config.ReadTimeout = 250 * time.Millisecond
			server.EnableHTTP2 = h2
			if h2 {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			started := time.Now()
			requestDone := make(chan error, 1)
			if h2 {
				reader, writer := io.Pipe()
				defer writer.Close()
				request, err := http.NewRequest("POST", server.URL, reader)
				if err != nil {
					t.Fatal(err)
				}
				request.ContentLength = 6
				client := server.Client()
				client.Timeout = 2 * time.Second
				go func() {
					response, err := client.Do(request)
					if err == nil {
						if response.ProtoMajor != 2 || response.StatusCode != 200 {
							t.Errorf("status=%d protocol=%s", response.StatusCode, response.Proto)
						}
						response.Body.Close()
					}
					requestDone <- err
				}()
				if _, err := io.WriteString(writer, "12345"); err != nil {
					t.Fatal(err)
				}
			} else {
				conn, err := net.Dial("tcp", server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: example\r\nContent-Length: 6\r\n\r\n12345"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-readError:
				if err == nil {
					t.Fatal("stalled tail unexpectedly completed")
				}
				if elapsed := time.Since(started); elapsed < 150*time.Millisecond || elapsed > time.Second {
					t.Fatal("server deadline replaced", elapsed)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server deadline extended")
			}
			if h2 {
				if err := <-requestDone; err != nil {
					t.Fatal(err)
				}
			}
			waitNetworkInspectionRelease(t)
		})
	}
}

// waitNetworkInspectionRelease waits for reader, memory and client accounting to return to baseline.
// FR: La libération doit se terminer pendant que le pair de test reste ouvert.
// EN: Cleanup must finish while the test peer remains open.
// Called by: network regression tests; Calls: atomic counters, client quota mutex.
func waitNetworkInspectionRelease(t *testing.T) {
	t.Helper()
	until := time.Now().Add(time.Second)
	for {
		inspectionClients.Lock()
		clients := len(inspectionClients.counts)
		inspectionClients.Unlock()
		bytes := atomic.LoadInt64(&inspectionBytes)
		readers := len(inspectionReads)
		if bytes == 0 && readers == 0 && clients == 0 {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("retained readers=%d bytes=%d clients=%d", readers, bytes, clients)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestPartialInspectionUpstreamTimeoutReleasesStalledTail preserves 503 and completes cleanup before peer closure.
// FR: Un timeout AppSec après préfixe partiel interrompt aussi la fermeture du corps réseau original.
// EN: An AppSec timeout after a partial prefix also interrupts original network body closure.
// Called by: go test; Calls: handleNextServeHTTP, real HTTP AppSec and raw client.
func TestPartialInspectionUpstreamTimeoutReleasesStalledTail(t *testing.T) {
	for _, explicit := range []time.Duration{0, time.Minute} {
		t.Run(explicit.String(), func(t *testing.T) {
			inspected := make(chan struct{})
			release := make(chan struct{})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); close(inspected); <-release }))
			defer upstream.Close()
			defer close(release)
			b := testAppsecBouncer(t, upstream.URL, 4)
			b.appsecEnabled = true
			b.appsecBodyLimitAction = "partial"
			b.appsecTimeout = 80 * time.Millisecond
			b.appsecReadTimeout = explicit
			b.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("failed inspection reached backend") })
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b.handleNextServeHTTP(w, r, "192.0.2.23"); close(done) }))
			defer server.Close()
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: example\r\nContent-Length: 1024\r\n\r\n12345"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-inspected:
			case <-time.After(time.Second):
				t.Fatal("AppSec never received prefix")
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusServiceUnavailable {
				t.Fatal("upstream timeout status changed", response.StatusCode)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("replay close blocked on stalled tail")
			}
			waitNetworkInspectionRelease(t)
		})
	}
}

// inspectionReadProbe signals the next original-body read after the first byte arrived.
// FR: Le test annule pendant la lecture réseau de la suite du préfixe.
// EN: The test cancels during the network read of the remaining prefix.
// Called by: cancellation regression; Calls: original request body Read and Close.
type inspectionReadProbe struct {
	io.ReadCloser
	started chan struct{}
	reads   int
}

// Read reports the second read entry without replacing the real network body reader.
// FR: Le premier octet est réellement lu avant le signal d'admission de la lecture suivante.
// EN: The first byte is actually read before signaling entry into the next read.
// Called by: readInspectionBody; Calls: original body Read; returns its byte count and error.
func (p *inspectionReadProbe) Read(data []byte) (int, error) {
	if p.reads == 1 {
		close(p.started)
	}
	p.reads++
	return p.ReadCloser.Read(data)
}

// TestNetworkInspectionCancellationReleasesOpenPeer cancels a real body read while its client remains connected.
// FR: L'annulation intervient après admission du lecteur, sans fermer la connexion cliente.
// EN: Cancellation occurs after reader admission without closing the client connection.
// Called by: go test; Calls: handleNextServeHTTP, context cancellation, raw client.
func TestNetworkInspectionCancellationReleasesOpenPeer(t *testing.T) {
	cancelReady := make(chan context.CancelFunc, 1)
	readStarted := make(chan struct{})
	b := &Bouncer{appsecEnabled: true, appsecBodyLimit: 1024, appsecTimeout: time.Second, appsecMaxConcurrentPerClient: 4}
	b.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("canceled inspection reached backend") })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		r.Body = &inspectionReadProbe{ReadCloser: r.Body, started: readStarted}
		cancelReady <- cancel
		b.handleNextServeHTTP(w, r.WithContext(ctx), "192.0.2.24")
	}))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: example\r\nContent-Length: 1024\r\n\r\nx"); err != nil {
		t.Fatal(err)
	}
	cancel := <-cancelReady
	select {
	case <-readStarted:
	case <-time.After(time.Second):
		t.Fatal("network body read never started")
	}
	cancel()
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusRequestTimeout {
		t.Fatal("cancellation status changed", response.StatusCode)
	}
	waitNetworkInspectionRelease(t)
}
