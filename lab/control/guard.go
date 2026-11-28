// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Hashem Aldhaheri

package main

import (
	"net"
	"net/http"
	"strings"
)

// guard is what stands between the control server and every other web page the
// reader has open.
//
// This server has no login, it holds the Docker socket, and it answers on
// 127.0.0.1:8099. Loopback keeps other machines out. It does not keep other
// pages out: a page on any site can send a request to localhost from inside the
// reader's own browser, and a plain-text POST goes without the browser asking
// anybody first. The handlers read JSON out of whatever body arrives, so any
// open tab could flip a switch, stop a machine or run a probe, and the page that
// did it would never have to read the answer.
//
// Three checks, cheapest first:
//
//   - The Host header has to name this machine. A site that points its own
//     domain at 127.0.0.1 (DNS rebinding) still sends its own name here, and
//     this is what stops it reading the answers as well as sending the
//     questions. -i-have-read-the-readme turns it off, because a publish off
//     loopback is reached by some other name and somebody chose that.
//   - Anything under /api/ that the browser marks as sent from another site is
//     refused, GET included. Some GETs here do work — a capture starts tcpdump
//     inside a container — so "only POST changes anything" is not a defence
//     this server can lean on.
//   - Every POST also goes through the standard library's CrossOriginProtection,
//     which covers a browser too old to send Sec-Fetch-Site by comparing Origin
//     with Host.
//
// curl sends none of those headers and is let through, and that is the point:
// `make audit` and `make record` are the reader at their own terminal.
func guard(next http.Handler, anyHost bool) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refuse(w, "this request came from another web page")
	}))
	inner := cop.Handler(next)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !anyHost && !loopbackHost(r.Host) {
			refuse(w, "this server answers to localhost only, and was asked for "+r.Host)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			switch r.Header.Get("Sec-Fetch-Site") {
			case "cross-site", "same-site":
				refuse(w, "this request came from another web page")
				return
			}
		}
		inner.ServeHTTP(w, r)
	})
}

func refuse(w http.ResponseWriter, why string) {
	http.Error(w, "refused: "+why, http.StatusForbidden)
}

// loopbackHost reports whether a Host header names this machine: localhost,
// anything under .localhost (which browsers resolve to loopback themselves and
// never ask DNS about), or a loopback address, with or without a port.
func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
