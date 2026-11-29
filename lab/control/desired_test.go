// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Hashem Aldhaheri

package main

import (
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// desired.json, and who gets to put it back
//
// The file exists for one reader: this server, after `docker compose --profile
// weak up` has run a second process that applied a configuration and exited.
// Every Observe reads it, and every page's feed calls Observe every three
// seconds. A read that lands while this process is half way through a change
// of its own must not undo that change.
// ---------------------------------------------------------------------------

// The race seen on 2026-11-29, one step at a time: Weak pressed thirty seconds
// after Reset, and the lab then reported the policy Reset had left.
func TestAChangeInFlightIsNotReadBackOver(t *testing.T) {
	c := NewController(nil, t.TempDir())
	c.saveDesired() // what Reset leaves behind: default deny, two grants

	// Weak, pressed: the policy changes here first, and is then pushed to
	// Headscale, which takes a moment. It is saved once the push is done.
	c.with(func(s *State) {
		s.ACL.Def = "accept"
		s.ACL.Grants["untrusted"], s.ACL.Grants["any"] = true, true
	})

	// A feed's Observe lands during the push.
	c.loadDesired()

	st := c.Snapshot()
	if st.ACL.Def != "accept" || !st.ACL.Grants["any"] {
		t.Fatalf("acl.def = %q, grants = %v after a read in the middle of a change: the lab "+
			"read its own last save back over a change it had not finished making",
			st.ACL.Def, st.ACL.Grants)
	}
}

// What the file is for. The other process has a controller of its own, and
// this one has to take what it wrote.
func TestAnotherProcessesConfigurationIsTaken(t *testing.T) {
	dir := t.TempDir()
	c := NewController(nil, dir)
	c.saveDesired()

	other := NewController(nil, dir)
	other.loadDesired()
	other.with(func(s *State) { s.ACL.Def, s.ACL.Lock = "accept", false })
	other.saveDesired()

	c.loadDesired()
	if st := c.Snapshot(); st.ACL.Def != "accept" || st.ACL.Lock {
		t.Fatalf("acl.def = %q, lock = %v: the server kept its own idea of the policy over "+
			"the one another process applied", st.ACL.Def, st.ACL.Lock)
	}

	// A server that has just started has read nothing yet, so it takes the
	// file too: lock and the policy's shape survive a restart that way.
	restarted := NewController(nil, dir)
	restarted.loadDesired()
	if st := restarted.Snapshot(); st.ACL.Def != "accept" || st.ACL.Lock {
		t.Fatalf("acl.def = %q, lock = %v: a restarted server did not read the file",
			st.ACL.Def, st.ACL.Lock)
	}
}

// The same race with the timing left to the scheduler, for `go test -race` and
// for a version of loadDesired that reads half of a write.
func TestReadsOfDesiredNeverUndoAChange(t *testing.T) {
	c := NewController(nil, t.TempDir())
	c.saveDesired()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					c.loadDesired()
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()

	for i := 0; i < 500; i++ {
		want := i%2 == 0
		c.with(func(s *State) { s.ACL.Grants["any"] = want })
		c.saveDesired()
		if got := c.Snapshot().ACL.Grants["any"]; got != want {
			t.Fatalf("round %d: grant any = %v straight after setting and saving %v", i, got, want)
		}
	}
}

// A policy Headscale refused never became the lab's policy, so the switches go
// back to the one it is still enforcing. applyPolicy does this when a push
// fails; it used to happen by accident, on whichever read came next.
func TestARefusedPolicyGoesBack(t *testing.T) {
	c := NewController(nil, t.TempDir())
	c.saveDesired()
	c.with(func(s *State) { s.ACL.Def = "accept" }) // and the push of it fails
	c.restoreDesired()
	if got := c.Snapshot().ACL.Def; got != "deny" {
		t.Fatalf("acl.def = %q after a refused push: the switch shows a policy Headscale "+
			"never took", got)
	}
}
