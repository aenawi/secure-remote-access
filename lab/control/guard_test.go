// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Hashem Aldhaheri

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Who may drive the control server
//
// The reader's own page, and the reader's own terminal. Not another tab, not a
// site that has pointed its domain at 127.0.0.1, and not a page on another port
// of localhost. Each case below is the request a browser or curl actually sends
// in that situation, headers and all.
// ---------------------------------------------------------------------------

// reached stands in for the whole API: it answers 200 and says so, which is how
// a test tells "got through the guard" from "refused by it".
var reached = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("reached"))
})

func send(h http.Handler, method, target, host string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(`{"id":"reset"}`))
	r.Host = host
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestGuardLetsTheLabsOwnPageAndATerminalThrough(t *testing.T) {
	h := guard(reached, false)
	for _, tc := range []struct {
		name, method, target, host string
		headers                    map[string]string
	}{
		{"the page pressing a switch", "POST", "/api/set", "localhost:8099",
			map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost:8099",
				"Content-Type": "application/json"}},
		{"the page opening the wire", "GET", "/api/stream/hud?capture=evil-box", "localhost:8099",
			map[string]string{"Sec-Fetch-Site": "same-origin"}},
		{"the address typed into the bar", "GET", "/api/audit", "localhost:8099",
			map[string]string{"Sec-Fetch-Site": "none"}},
		{"the page over 127.0.0.1", "POST", "/api/preset", "127.0.0.1:8099",
			map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://127.0.0.1:8099"}},
		{"curl from make audit", "GET", "/api/audit", "localhost:8099", nil},
		{"curl applying a preset", "POST", "/api/preset", "localhost:8099", nil},
		{"the container's own health check", "GET", "/api/meta", "127.0.0.1:8099", nil},
		{"another site loading the page's own stylesheet", "GET", "/style.css", "localhost:8099",
			map[string]string{"Sec-Fetch-Site": "cross-site"}},
	} {
		if w := send(h, tc.method, tc.target, tc.host, tc.headers); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s, want it let through", tc.name, w.Code, strings.TrimSpace(w.Body.String()))
		}
	}
}

func TestGuardRefusesEveryOtherPage(t *testing.T) {
	h := guard(reached, false)
	for _, tc := range []struct {
		name, method, target, host string
		headers                    map[string]string
	}{
		// The plain-text POST: no preflight, so before this nothing stopped it.
		{"another site posting a reset", "POST", "/api/action", "localhost:8099",
			map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://example.com",
				"Content-Type": "text/plain;charset=UTF-8"}},
		{"another port on localhost", "POST", "/api/set", "localhost:8099",
			map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "http://localhost:3000"}},
		// A GET that starts a process: an <img> tag can send this one.
		{"another site starting a capture", "GET", "/api/stream/hud?capture=evil-box", "localhost:8099",
			map[string]string{"Sec-Fetch-Site": "cross-site"}},
		// A browser too old for Sec-Fetch-Site still sends Origin.
		{"an old browser, by Origin", "POST", "/api/probe", "localhost:8099",
			map[string]string{"Origin": "https://example.com"}},
		// DNS rebinding: the request is same-origin as far as the browser can
		// tell, and the Host header is the only thing that gives it away.
		{"a rebound domain reading the state", "GET", "/api/state", "rebind.example.com:8099",
			map[string]string{"Sec-Fetch-Site": "same-origin"}},
		{"a rebound domain posting", "POST", "/api/set", "rebind.example.com:8099",
			map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://rebind.example.com:8099"}},
	} {
		if w := send(h, tc.method, tc.target, tc.host, tc.headers); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s, want 403", tc.name, w.Code, strings.TrimSpace(w.Body.String()))
		}
	}
}

func TestGuardAcceptsAnyHostOnlyWhenTheReadmeWasRead(t *testing.T) {
	h := guard(reached, true)
	if w := send(h, "GET", "/api/state", "192.168.1.20:8099", nil); w.Code != http.StatusOK {
		t.Errorf("an off-loopback publish that was chosen on purpose was refused: %d", w.Code)
	}
	// What it gives up is the Host check, and nothing else.
	if w := send(h, "POST", "/api/action", "192.168.1.20:8099",
		map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
		t.Errorf("-i-have-read-the-readme let another site through too: %d", w.Code)
	}
}

func TestLoopbackHost(t *testing.T) {
	for _, h := range []string{
		"localhost", "localhost:8099", "LOCALHOST:8099", "localhost.", "lab.localhost:8099",
		"127.0.0.1", "127.0.0.1:8099", "127.0.0.2:8099", "[::1]:8099", "[::1]",
	} {
		if !loopbackHost(h) {
			t.Errorf("loopbackHost(%q) = false, want true", h)
		}
	}
	for _, h := range []string{
		"", "example.com", "rebind.example.com:8099", "localhost.example.com",
		"127.0.0.1.nip.io:8099", "0.0.0.0:8099", "192.168.1.20:8099", "[::]:8099",
	} {
		if loopbackHost(h) {
			t.Errorf("loopbackHost(%q) = true, want false", h)
		}
	}
}

func TestTheFourActionsArePostOnly(t *testing.T) {
	h := routes(NewController(nil, t.TempDir()))
	for _, path := range []string{"/api/set", "/api/probe", "/api/action", "/api/preset"} {
		// A GET falls through to the embedded files, which have nothing at
		// these paths. What matters is that no action handler answered it.
		r := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d %s, want 404 from the file server", path, w.Code, strings.TrimSpace(w.Body.String()))
		}
	}

	// And a POST still reaches its handler: an attack nobody defined is
	// answered by RunAttack, as JSON, without touching Docker.
	r := httptest.NewRequest("POST", "/api/action", strings.NewReader(`{"id":"nonsense"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "no attack called nonsense") {
		t.Errorf("POST /api/action: %d %s, want RunAttack's answer", w.Code, strings.TrimSpace(w.Body.String()))
	}
}
