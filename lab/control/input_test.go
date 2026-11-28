// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Hashem Aldhaheri

package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// What the API is told, before any of it reaches Docker or a shell
//
// The control server holds the Docker socket, and Docker answers for every
// container on the host, not only the lab's. So a name in a request has to be
// one of the lab's machines, and a value that ends up on a command line has to
// be exactly what the switch offers.
//
// Every controller below is built with no Docker client at all. That is the
// assertion as much as the result is: a refusal that came after a Docker call
// would have panicked on the nil client before it could be checked.
// ---------------------------------------------------------------------------

func TestIsPort(t *testing.T) {
	for _, s := range []string{"1", "22", "443", "8080", "65535"} {
		if !isPort(s) {
			t.Errorf("isPort(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"", "0", "65536", "-22", "+22", "022", " 22", "22 ", "0x16", "2e1",
		"22;touch /tmp/pwned", "22 && id", "$(id)", "`id`", "22\nid",
	} {
		if isPort(s) {
			t.Errorf("isPort(%q) = true, want false", s)
		}
	}
}

func TestProbeRefusesAPortThatIsNotANumber(t *testing.T) {
	c := NewController(nil, t.TempDir())
	res := c.Probe(context.Background(), "lab-ubuntu", "lab-vps", "22; touch /tmp/pwned")
	if res.OK {
		t.Fatal("a probe with a shell command for a port came back OK")
	}
	if res.Rung != 1 {
		t.Errorf("rung = %d, want 1: nothing was sent, so nothing got further", res.Rung)
	}
	if !strings.Contains(res.Why, "port") {
		t.Errorf("why %q does not say the port was the problem", res.Why)
	}
	if len(res.Cmds) != 0 {
		t.Errorf("a refused probe reported commands it never ran: %q", res.Cmds)
	}
}

func TestMachineInPath(t *testing.T) {
	for _, tc := range []struct {
		path  string
		id    string
		named bool
	}{
		{"machines.lab-vps.online", "lab-vps", true},
		{"machines.evil-box.onTailnet", "evil-box", true},
		{"links.lab-roam.udpBlocked", "lab-roam", true},
		// The id is what each case trims it to, so a dot inside it stays in.
		{"links.lab-vps.x.up", "lab-vps.x", true},
		{"acl.def", "", false},
		{"vps.passwordAuth", "", false},
	} {
		id, named := machineInPath(tc.path)
		if id != tc.id || named != tc.named {
			t.Errorf("machineInPath(%q) = %q, %v; want %q, %v", tc.path, id, named, tc.id, tc.named)
		}
	}
}

func TestSetRefusesAContainerThatIsNotALabMachine(t *testing.T) {
	c := NewController(nil, t.TempDir())
	for _, tc := range []struct {
		path  string
		value any
	}{
		{"machines.some-other-project-db-1.online", false},
		{"machines.some-other-project-db-1.online", true},
		{"links.some-other-project-db-1.up", false},
		{"links.some-other-project-db-1.loss", float64(10)},
		{"links.some-other-project-db-1.delay", float64(100)},
		{"links.some-other-project-db-1.udpBlocked", true},
		{"links.lab-vps.x.up", false},
		{"machines..online", false},
	} {
		res := c.Set(context.Background(), tc.path, tc.value)
		if res.OK {
			t.Errorf("Set(%q) came back OK", tc.path)
			continue
		}
		if !strings.Contains(res.Why, "no machine called") {
			t.Errorf("Set(%q): why %q does not say the machine was the problem", tc.path, res.Why)
		}
	}
}

func TestSetRefusesAPolicyWordTheSwitchDoesNotOffer(t *testing.T) {
	c := NewController(nil, t.TempDir())
	before := c.Snapshot().ACL.Def

	for _, v := range []any{"deny\n{", "allow", "", true} {
		if res := c.Set(context.Background(), "acl.def", v); res.OK {
			t.Errorf("acl.def = %#v came back OK", v)
		}
	}
	if got := c.Snapshot().ACL.Def; got != before {
		t.Errorf("a refused default action was kept anyway: %q, was %q", got, before)
	}

	if res := c.Set(context.Background(), "acl.grants.everyone", true); res.OK {
		t.Error("a grant nobody defined came back OK")
	}
	if _, kept := c.Snapshot().ACL.Grants["everyone"]; kept {
		t.Error("a refused grant was written into the state anyway")
	}
}

func TestCaptureArgs(t *testing.T) {
	for _, tc := range []struct {
		iface, filter string
	}{
		{"", "udp port 41641"},
		{"eth0", "tcp port 22"},
		{"tailscale0", "udp"},
		{"eth1", "tcp[13] & 2 != 0"},
		{"any", "not port 22"},
	} {
		if _, _, why := captureArgs(tc.iface, tc.filter); why != "" {
			t.Errorf("captureArgs(%q, %q) refused: %s", tc.iface, tc.filter, why)
		}
	}
	for _, tc := range []struct {
		iface, filter string
	}{
		{"-w", "udp"},
		{"eth0;id", "udp"},
		{"eth0 id", "udp"},
		{"a234567890123456", "udp"}, // sixteen: one more than IFNAMSIZ allows
		{"eth0", "-w/etc/cron.d/x"},
		{"eth0", "-r/etc/shadow"},
		{"eth0", strings.Repeat("a", 300)},
	} {
		if _, _, why := captureArgs(tc.iface, tc.filter); why == "" {
			t.Errorf("captureArgs(%q, %q) was let through", tc.iface, tc.filter)
		}
	}
}

func TestTheStreamRefusesWhatItCannotSafelyHandOn(t *testing.T) {
	c := NewController(nil, t.TempDir())
	ctx := context.Background()

	for _, tc := range []struct {
		name, url, contains string
		run                 func(*Controller, context.Context, chan<- Event, string)
	}{
		{"a capture of another project's container",
			"/api/stream/hud?capture=some-other-project-db-1", "no machine called",
			func(c *Controller, ctx context.Context, out chan<- Event, url string) {
				c.captureFeed(ctx, out, httptest.NewRequest("GET", url, nil), "some-other-project-db-1")
			}},
		{"a capture whose filter is a tcpdump option",
			"/api/stream/hud?capture=evil-box&filter=-w/etc/cron.d/x", "tcpdump option",
			func(c *Controller, ctx context.Context, out chan<- Event, url string) {
				c.captureFeed(ctx, out, httptest.NewRequest("GET", url, nil), "evil-box")
			}},
		{"a log tail of another project's container",
			"/api/stream/hud?logs=some-other-project-db-1", "no machine called",
			func(c *Controller, ctx context.Context, out chan<- Event, url string) {
				c.logFeed(ctx, out, httptest.NewRequest("GET", url, nil), "some-other-project-db-1")
			}},
	} {
		out := make(chan Event, 4)
		tc.run(c, ctx, out, tc.url)
		select {
		case ev := <-out:
			m, _ := ev.Data.(map[string]string)
			if ev.Type != "note" || !strings.Contains(m["line"], tc.contains) {
				t.Errorf("%s: got %s %q, want a note saying %q", tc.name, ev.Type, m["line"], tc.contains)
			}
		default:
			t.Errorf("%s: refused without saying why", tc.name)
		}
	}
}
