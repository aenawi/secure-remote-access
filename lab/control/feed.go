// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Hashem Aldhaheri

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// The feed
//
// One wire out of this server — /api/stream/hud — carrying every live thing
// that happens in the lab as a typed event. It replaces four separate SSE
// endpoints, each of which a consumer opened for itself and parsed for itself.
//
// The reason is not tidiness. Four streams means four places that know how to
// read the lab, so a widget somebody else writes has to pick the right one and
// parse it correctly before it can draw anything, and a recording of what
// happened has to be stitched together from four files whose clocks nobody
// reconciled. One ordered wire is a thing you can hand to a stranger, and a
// thing you can write to a file and play back later with no Docker at all.
//
// So the shape below is chosen for those two readers rather than for the page
// that exists today:
//
//   - Every event is the same envelope. A consumer that does not recognise a
//     type can skip it by reading one field, rather than by failing to parse.
//   - Every event carries its own sequence and its own timestamp. Replay needs
//     both: the order events happened in, and how long apart.
//   - Every event goes out as a `data:` line that is complete on its own. A
//     `.jsonl` file of those lines, one per line, is the recording — there is
//     no framing to reconstruct.
//
// Nothing here changes what is drawn. The board still renders an action from
// the reply to the POST that ran it; the feed carries the same Result so that
// a recording is complete, and so that a widget can watch one without being
// the thing that pressed the button.
// ---------------------------------------------------------------------------

// Event is the envelope. Every line on the wire is one of these, and the
// `data:` payload of every SSE frame is exactly this object.
//
// Seq is a position on one wire, not a global identity: two readers connected
// at the same time each count their own frames from 1, because what a replay
// needs is the order the events reached it. At is Unix milliseconds — the
// deltas between events are the thing replay does arithmetic on, and a
// timestamp that has to be parsed before it can be subtracted is a timestamp
// that will be parsed wrongly by somebody.
type Event struct {
	Seq  int64  `json:"seq"`
	At   int64  `json:"at"`
	Type string `json:"type"`
	Data any    `json:"data"`
}

// FeedTypes is every type name the feed emits, and it is served in the opening
// `hello` so a consumer can find out what this build carries rather than
// guessing from a version number.
//
// The three at the end are only present when they were asked for: packet and
// log cost a process inside a container, so they run when a query parameter
// names a machine and not otherwise.
var FeedTypes = []string{
	"hello",    // once, at open: what this wire carries and what was subscribed
	"state",    // the full State snapshot, on change
	"status",   // `tailscale status`, on change
	"netcheck", // `tailscale netcheck`, on change
	"stat",     // []Stats, one sample per running container, every tick
	"verdict",  // a Result from /api/action, /api/set or /api/preset
	"flow",     // a Result from /api/probe: a measured path between two machines
	"packet",   // one line of tcpdump, if capture= named a machine
	"log",      // one line of tailscaled.log, if logs= named a machine
	"note",     // a source saying something about itself, not about the lab
}

// feedResult is what a verdict or a flow carries. A bare Result does not say
// what produced it, and the set-piece a replay has to pick is chosen by id —
// so the id travels with the Result rather than being inferred from its shape.
type feedResult struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // action | set | preset | probe
	// Value is what a set asked for, and only a set carries one. The Result
	// says what the lab did, and for a switch that does not say which way it
	// went: "ufw updated" reads the same either way, and the state that settles
	// it is polled, so it lands up to three seconds after the verdict. The map
	// in ui/map.html plays a flip the moment its verdict arrives, so the
	// verdict carries the question as well as the answer.
	Value  any    `json:"value,omitempty"`
	Result Result `json:"result"`
}

// Page is everything about the page that cannot change while the server runs:
// the payload /api/meta serves, the theme store, and the widget registry.
//
// It rides in the opening hello, which looks like three endpoints duplicated
// onto the wire and is the opposite of that. A recording is a `.jsonl` of this
// wire and nothing else, and the thing that plays one back is a page with no
// server behind it to ask — so a recording carrying only events is a recording
// that cannot say which machines the board should cut cells for, which actions
// have a set-piece, or where the cards go. The first line has to be enough on
// its own, because by the time anybody reads it there is nothing else.
//
// Written once at startup and then only read, so it needs no lock: the UI is
// //go:embed-ed and nothing can add a theme to a running binary.
type Page struct {
	Meta    map[string]any `json:"meta"`
	Themes  []Theme        `json:"themes"`
	Widgets []Widget       `json:"widgets"`
}

// SetPage records what the binary embedded, for the hello to carry. Called
// once, from routes(), because that is where the walk of the embedded UI
// already happens and a second walk would be a second answer.
//
// Every field is made non-nil on the way in. `null` and `[]` are different
// things to a consumer written in a hurry, and the one that arrives as null is
// the one that throws in a player nobody can attach a debugger to.
func (c *Controller) SetPage(p Page) {
	if p.Meta == nil {
		p.Meta = map[string]any{}
	}
	if p.Themes == nil {
		p.Themes = []Theme{}
	}
	if p.Widgets == nil {
		p.Widgets = []Widget{}
	}
	c.page = &p
}

// pageOrEmpty is what a hello carries. Never nil and never null-valued: a
// player reads hello.page.meta without checking, and a Controller built
// directly by a test has never been told what the page is made of.
func (c *Controller) pageOrEmpty() Page {
	if c.page == nil {
		return Page{Meta: map[string]any{}, Themes: []Theme{}, Widgets: []Widget{}}
	}
	return *c.page
}

// ---------------------------------------------------------------------------
// The hub: events that belong to the lab rather than to one reader
// ---------------------------------------------------------------------------

// Feed broadcasts the events that are not any one reader's. Everything a
// reader can produce for itself — a poll of `tailscale status`, a tcpdump it
// asked for — is produced per connection; what goes through here is the things
// that happened *to the lab*, which is every Result the API returned.
//
// A subscriber that cannot keep up loses events. That is deliberate and it is
// the only safe direction: the alternative is /api/action blocking on a
// browser tab that has been backgrounded, which would make a stalled reader
// into a stalled lab. Dropped counts what was lost, so a consumer can say so
// rather than quietly showing a gap.
type Feed struct {
	mu      sync.Mutex
	subs    map[int]chan Event
	nextSub int
	dropped atomic.Int64
}

// feedBuffer is how far behind a reader may fall before it starts losing
// events. Sized for the burst an attack produces — a Result, a state change
// and a stats tick land within a few milliseconds of each other — with enough
// room left that an ordinary hiccup costs nothing.
const feedBuffer = 256

func NewFeed() *Feed { return &Feed{subs: map[int]chan Event{}} }

// Publish stamps an event with the time and hands it to every subscriber. Seq
// is left at zero: it is a position on a wire, and the wire assigns it.
func (f *Feed) Publish(kind string, data any) {
	ev := Event{At: time.Now().UnixMilli(), Type: kind, Data: data}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ch := range f.subs {
		select {
		case ch <- ev:
		default:
			f.dropped.Add(1)
		}
	}
}

// Subscribe returns a channel of broadcast events and the function that stops
// it. The channel is never closed — a reader leaves by calling the returned
// function and then not reading, and closing under a concurrent Publish is a
// panic waiting for a slow afternoon.
func (f *Feed) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, feedBuffer)
	f.mu.Lock()
	id := f.nextSub
	f.nextSub++
	f.subs[id] = ch
	f.mu.Unlock()

	return ch, func() {
		f.mu.Lock()
		delete(f.subs, id)
		f.mu.Unlock()
	}
}

// Dropped is how many events have been lost to subscribers that could not keep
// up, since the server started.
func (f *Feed) Dropped() int64 { return f.dropped.Load() }

// Subscribers is how many readers are attached.
func (f *Feed) Subscribers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subs)
}

// PublishResult puts a Result on the feed under the type its kind implies: a
// probe measured a path between two machines, which is a flow; everything else
// is a verdict about the lab's configuration or an attack against it.
//
// Called from the API handlers rather than from deeper down on purpose. What
// ran is a fact about the request, not about the function that served it, and
// the id is the thing a replay needs most.
func (c *Controller) PublishResult(kind, id string, res Result) {
	if c.feed == nil {
		return
	}
	t := "verdict"
	if kind == "probe" {
		t = "flow"
	}
	c.feed.Publish(t, feedResult{ID: id, Kind: kind, Result: res})
}

// PublishSet is PublishResult for a switch, with the value it was asked for.
//
// The value comes off a request body, so only a scalar goes on the wire: a
// bool, a number, or a string short enough to be an option. Anything else is
// left off rather than echoed into every reader's stream and every recording,
// and the reader falls back to the state, as it does for a recording made
// before this field existed.
func (c *Controller) PublishSet(path string, value any, res Result) {
	if c.feed == nil {
		return
	}
	c.feed.Publish("verdict", feedResult{ID: path, Kind: "set", Value: setValue(value), Result: res})
}

func setValue(v any) any {
	switch x := v.(type) {
	case bool, float64:
		return x
	case string:
		if len(x) <= 64 {
			return x
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// The wire
// ---------------------------------------------------------------------------

// feedPollInterval is how often the polled sources are re-read. Three seconds,
// which is what the status and stats streams used before this file existed:
// `tailscale status` is an exec into a container and the lab is a laptop.
const feedPollInterval = 3 * time.Second

// StreamHUD serves the feed.
//
// Everything that can be produced is produced by its own goroutine writing
// into one channel, and one writer takes them off that channel and puts them
// on the wire. That is what makes the sequence mean something: the order is
// decided in a single place, so two events cannot be numbered by two
// goroutines racing over the same counter.
//
// Query parameters name the on-demand sources, because a capture costs a
// process inside a container and the reader is the only one who knows whether
// anybody is looking at it:
//
//	/api/stream/hud
//	/api/stream/hud?capture=evil-box
//	/api/stream/hud?capture=evil-box&iface=eth0&filter=udp+port+41641
//	/api/stream/hud?logs=lab-ubuntu&logsAll=1
//
// There is no server-side subscription state and nothing to POST: a reader
// that wants a capture reconnects with the parameter. That keeps a recording
// honest — the URL says what was being watched — and it keeps this handler a
// function of its request, which is the only version of it that is testable
// without a browser.
func (c *Controller) StreamHUD(w http.ResponseWriter, r *http.Request) {
	s, ok := newSSE(w)
	if !ok {
		return
	}

	// Cancelled when the reader goes away *or* when this handler returns, so
	// every producer below stops without being told twice.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	out := make(chan Event, feedBuffer)
	global, unsubscribe := c.feed.Subscribe()
	defer unsubscribe()

	capture := r.URL.Query().Get("capture")
	logs := r.URL.Query().Get("logs")

	var wg sync.WaitGroup
	start := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}

	start(func() { c.pollFeed(ctx, out) })
	if capture != "" {
		start(func() { c.captureFeed(ctx, out, r, capture) })
	}
	if logs != "" {
		start(func() { c.logFeed(ctx, out, r, logs) })
	}

	// The producers hold the only senders on `out`; when they are all done
	// nothing further can arrive, and the writer below can stop looking.
	go func() { wg.Wait(); close(out) }()

	// First line on the wire, before anything is measured: what this build
	// carries and what this connection asked for. A recording that starts with
	// this can be read by something written against a different build.
	var seq int64
	write := func(ev Event) {
		seq++
		ev.Seq = seq
		if ev.At == 0 {
			ev.At = time.Now().UnixMilli()
		}
		s.send(ev.Type, ev)
	}

	sources := []string{"state", "status", "netcheck", "stat", "verdict", "flow"}
	if capture != "" {
		sources = append(sources, "packet")
	}
	if logs != "" {
		sources = append(sources, "log")
	}
	write(Event{Type: "hello", Data: map[string]any{
		"types":   FeedTypes,
		"sources": sources,
		"capture": capture,
		"logs":    logs,
		// The three things the page is made of, so a recording of this wire is
		// a recording somebody can watch with no server to ask. See Page.
		"page":     c.pageOrEmpty(),
		"pollMs":   feedPollInterval.Milliseconds(),
		"dropped":  c.feed.Dropped(),
		"readers":  c.feed.Subscribers(),
		"serverAt": time.Now().UnixMilli(),
	}})

	for {
		select {
		case <-ctx.Done():
			return
		case ev, open := <-out:
			if !open {
				// Every producer finished — a capture of a machine that is not
				// running ends this way, and so does a log tail whose file went
				// away. Hold the connection open for the broadcast events, which
				// have no producer of their own to finish.
				out = nil
				continue
			}
			write(ev)
		case ev := <-global:
			write(ev)
		}
	}
}

// emit puts one event on the connection's channel, and gives up if the reader
// has gone. Every producer goes through here, so none of them can outlive the
// request by blocking on a send nobody will ever receive.
func emit(ctx context.Context, out chan<- Event, kind string, data any) bool {
	select {
	case out <- Event{At: time.Now().UnixMilli(), Type: kind, Data: data}:
		return true
	case <-ctx.Done():
		return false
	}
}

func emitLine(ctx context.Context, out chan<- Event, kind, text string) bool {
	return emit(ctx, out, kind, map[string]string{"line": text})
}

// emitNote is a source saying something about itself rather than about the lab:
// the command it is about to run, or the reason it stopped.
//
// It carries which source it came from, and that field is not decoration. When
// these were four streams, a note could only have come from the stream it
// arrived on, so the capture pane printed the tcpdump banner and the log pane
// printed the tail banner and neither had to be told. On one wire both panes
// see both notes, and a capture pane headed `tail -f /var/log/tailscaled.log`
// is a pane lying about where its lines came from.
func emitNote(ctx context.Context, out chan<- Event, source, text string) bool {
	return emit(ctx, out, "note", map[string]string{"source": source, "line": text})
}

// ---------------------------------------------------------------------------
// The polled sources: status, netcheck, state, stats
// ---------------------------------------------------------------------------

// pollFeed reads the four things that have to be asked for rather than pushed.
//
// status, netcheck and state are diffed and only sent when they changed, which
// is what the status stream did: three seconds of an unchanged `tailscale
// status` is not news, and a recording full of it is a recording nobody will
// read. stat is sent every tick regardless, because a counter that did not
// move is the measurement, not the absence of one.
func (c *Controller) pollFeed(ctx context.Context, out chan<- Event) {
	var lastStatus, lastNet, lastState string

	tick := time.NewTicker(feedPollInterval)
	defer tick.Stop()

	for {
		if text := c.statusText(ctx); text != lastStatus {
			lastStatus = text
			if !emit(ctx, out, "status", map[string]string{"text": text}) {
				return
			}
		}
		if text := c.netcheckText(ctx); text != lastNet {
			lastNet = text
			if !emit(ctx, out, "netcheck", map[string]string{"text": text}) {
				return
			}
		}

		c.Observe(ctx)
		if b, _ := json.Marshal(c.Snapshot()); string(b) != lastState {
			lastState = string(b)
			if !emit(ctx, out, "state", json.RawMessage(b)) {
				return
			}
		}

		var stats []Stats
		for _, m := range Catalog {
			if !c.lab.Running(ctx, m.ID) {
				continue
			}
			if st, err := c.lab.Stats(ctx, m.ID); err == nil {
				stats = append(stats, st)
			}
		}
		if !emit(ctx, out, "stat", stats) {
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// ---------------------------------------------------------------------------
// The on-demand sources: tcpdump, and the tailscaled log
// ---------------------------------------------------------------------------

// captureFeed is the live capture, straight off the wire. One packet event per
// real frame — the motion a set-piece draws from this is measured, not
// invented, and that is the property the note above the tray is claiming.
// captureArgs checks the two capture parameters that reach tcpdump's command
// line, and says why when one will not do. An empty iface stays empty: the
// caller picks the machine's own.
func captureArgs(iface, filter string) (string, string, string) {
	if iface != "" && !isIface(iface) {
		return "", "", fmt.Sprintf("no interface called %q: an interface name is up to fifteen "+
			"letters, digits, dots, dashes, underscores or colons", iface)
	}
	if strings.HasPrefix(filter, "-") {
		return "", "", fmt.Sprintf("%q is a tcpdump option, not a capture filter. A filter is an "+
			"expression such as \"udp port 41641\"", filter)
	}
	if len(filter) > 256 {
		return "", "", "that capture filter is longer than anything this lab needs"
	}
	return iface, filter, ""
}

// isIface reports whether s could be a Linux interface name: at most fifteen
// characters, which is IFNAMSIZ less its terminator, from letters, digits and
// ._:- and not starting with a dash.
func isIface(s string) bool {
	if s == "" || len(s) > 15 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("._:-", r):
		default:
			return false
		}
	}
	return true
}

func (c *Controller) captureFeed(ctx context.Context, out chan<- Event, r *http.Request, machine string) {
	// All three of machine, iface and filter come off the URL, and this is a
	// GET: any page can make a browser fetch it. The machine goes to Docker,
	// which answers for every container on the host rather than only the
	// lab's, so it has to be one of the lab's. And tcpdump reads options from
	// anywhere on its command line, so a filter of `-w/some/path` was not a
	// filter at all: it wrote a capture file wherever tcpdump's own user
	// could. Measured, not assumed — `?capture=lab-vps&filter=-w/tmp/x.pcap`
	// left /tmp/x.pcap on lab-vps, owned by tcpdump.
	if _, ok := machineByID(machine); !ok {
		emitNote(ctx, out, "capture", "no machine called "+machine+" in this lab, so there is nothing to listen to.")
		return
	}
	iface, filter, why := captureArgs(q(r, "iface", ""), q(r, "filter", "udp port 41641"))
	if why != "" {
		emitNote(ctx, out, "capture", why)
		return
	}
	if !c.lab.Running(ctx, machine) {
		emitNote(ctx, out, "capture", machine+" is not running, so there is nothing to listen to.")
		return
	}

	if iface == "" {
		if machine == "evil-box" {
			iface = c.ifaceOn(ctx, "evil-box", c.lab.IPOn(ctx, "evil-box", "lan-ubuntu"))
		} else {
			iface = "eth0"
		}
	}

	emitNote(ctx, out, "capture", fmt.Sprintf("%s # tcpdump -l -n -X -i %s '%s'", machine, iface, filter))
	// `--` ends tcpdump's options, so what follows is read as the filter even
	// if captureArgs ever lets something past that starts with a dash.
	argv := []string{"tcpdump", "-l", "-n", "-X", "-i", iface, "--", filter}

	err := c.lab.ExecStream(ctx, machine, argv, func(line string) {
		emitLine(ctx, out, "packet", line)
	})
	if err != nil && ctx.Err() == nil {
		emitNote(ctx, out, "capture", "capture ended: "+err.Error())
	}
}

// pathWords are the tailscaled log lines about how it chose a path, which is
// the only part of that log this lab is about. Everything else is noise at a
// rate no reader can follow; logsAll=1 turns the filter off for someone who
// wants the rest.
var pathWords = []string{
	"magicsock", "derp", "endpoint", "portmap", "netcheck",
	"disco", "direct", "relay", "home is", "control:",
}

func (c *Controller) logFeed(ctx context.Context, out chan<- Event, r *http.Request, machine string) {
	// Off the URL and on to Docker, like the capture's machine above.
	if _, ok := machineByID(machine); !ok {
		emitNote(ctx, out, "logs", "no machine called "+machine+" in this lab.")
		return
	}
	if !c.lab.Running(ctx, machine) {
		emitNote(ctx, out, "logs", machine+" is not running.")
		return
	}
	all := q(r, "logsAll", "") == "1"
	emitNote(ctx, out, "logs", machine+" # tail -f /var/log/tailscaled.log")

	err := c.lab.ExecStream(ctx, machine, []string{"tail", "-n", "40", "-f", "/var/log/tailscaled.log"},
		func(line string) {
			if all || matchesAny(strings.ToLower(line), pathWords) {
				emitLine(ctx, out, "log", line)
			}
		})
	if err != nil && ctx.Err() == nil {
		emitNote(ctx, out, "logs", "log stream ended: "+err.Error())
	}
}

func matchesAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}
