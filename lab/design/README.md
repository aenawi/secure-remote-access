# Design proposals

Things worked out far enough to argue with, before they are built, and kept
afterwards, because the argument is the part that does not survive in a diff.

Nothing in here is served by the control server. `lab/control/main.go` embeds
`ui` and only `ui`, so these files add nothing to the binary and are not
reachable from `http://localhost:8099`. Open them by double-clicking.

## `five-gates.html`

A monitoring HUD for `lab/control/ui`, and the design proposal that explains it.
The prototype is at the top of the page; the reasoning, the data mapping and the
budget are underneath it.

This one is built. It ships as
[`lab/control/ui/hud/`](../control/ui/hud/): `scene.js` is this page's board
with the model taken out of it, and `setpieces.js` is one function per attack
id, plus one for `outage`, which is not an attack and is the only shot with two
acts in it. Open `http://localhost:8099` and pick the board. This page
stays as the argument for why it looks the way it does, and as the only version
of it that runs from `file://` with no lab up.

```bash
open lab/design/five-gates.html      # or xdg-open, or drag it into a browser
```

The argument, in two lines. X is the ladder: how far a packet travels is the
rung it reached, so you read the answer off the board before you read a word. Y
is protection, with the tailnet floating above the machines and the public
segment lying below, so a packet's height says whether it is wrapped right now.
The lab's current legend already claims the second one (*"the height of the line
is the point"*); this stops making a reader take it on trust.

Every rung becomes a gate that renders its state continuously, from the
configuration, before any probe runs. Flip `allow 22/tcp from anywhere` and a
slat swings aside and a red beam finds the socket behind it while you watch. That
is the part the current page cannot do: its switches and its picture are eight
hundred pixels and one button press apart.

It is a model, not the lab. The ladder engine is a port of
[`assets/sandbox.js`](../../assets/sandbox.js), with the same catalog, the same
grants and the same `choosePath` / `aclCheck` / `firewallCheck` / `listenCheck`
in the same order, so its verdicts agree with
[chapter 14's sandbox](../../chapters/14-sandbox.html) rather than approximating
them.

The shipped board has that engine deleted. It is handed a `Result` from
`POST /api/probe` or `POST /api/action` and draws it, and it decides nothing:
the shapes already matched, which is the whole reason this prototype was worth
building against the sandbox's rules rather than made-up ones.

### Why it is one 750 KB file

Because the guide works by double-clicking `index.html`, and a proposal that
needs a build step or a web server to read is a proposal nobody reads. three.js
r166 is inlined rather than kept beside the page because
`<script type="module" src="...">` is blocked by CORS on the `file:` scheme.
Nothing is fetched over the network. The type stacks are the ones
[`assets/style.css`](../../assets/style.css) already declares, so JetBrains Mono
is used when it happens to be installed and never requested from anywhere.

three.js is MIT; its notice is preserved at the head of the inlined bundle.

### Where it lives, and where it does not

The HUD belongs in `lab/control/ui`, which is served by a Go binary doing
`//go:embed ui`, so three.js ships inside the binary, needs no network after
`docker compose build`, and adds no prerequisite to a lab whose only prerequisite
is Docker. That is where it went: `ui/hud/three.module.js` is this page's inlined
bundle as an ordinary module, which is possible there because it is served over
HTTP rather than opened from disk.

It does not belong in `chapters/`. The guide's promise is `file://`, no build,
no dependencies, and a readable figure with scripting off via `data-poster`.
Chapter 14's sandbox stays SVG, and that split is a feature: the model you can
read offline stays a drawing, and the containers you can break get the instrument.

## The map, step by step

A proposal for how the board should explain what it measures: follow one
command, one numbered step at a time. It began here as `the-map.html`, and the
argument for it is underneath.

It is built now, and it lives in [`lab/control/ui/map.html`](../control/ui/map.html).
It moved when it got the lab's switches
([#98](https://github.com/aenawi/secure-remote-access/issues/98)), because a
page opened from disk cannot press them: to the control server it is another
site, and `guard.go` refuses those on purpose. The lab serves it at
`http://localhost:8099/map.html`, and it still opens by double-clicking, with
its recording inlined. Unlike `five-gates.html` it was never a separate
prototype of a different build, so it moved rather than being copied, and this
section is only its history.

The board answers the right question, but in a picture a reader has to learn
first. Two earlier drafts of this page tried to fix that, and neither could be
followed. The first drew the lab as an isometric map and still put four panels,
a ladder and a tape around it, every value moving at once. The second told a
story one sentence at a time, but the sentence sat under the map, the machines
were boxes, and the eye had to go back and forth between the two.

So the words now sit where the thing happens. Each machine is drawn as what it
stands for: a laptop, a phone, a home router, a cell tower, a rack for
headscale and a tower server for lab-vps. A recording becomes chapters, one per
probe or attack, with the switches around it as its setup and its ending. Each
step is one numbered card pinned to the device where it happens. The packet
moves first, as an envelope that is locked inside the tunnel and plain outside
it, and then its card appears. Every step leaves its number behind, so a
finished chapter is a numbered trail from the command to its answer. It ends
with a verdict: access, blocked, defence held, or risk. Play runs the whole
thing by itself, with a bar that fills while you read.

On lab-vps, the three checks stand in the order a packet meets them. The
tailnet policy is a guest-list booth with a barrier. ufw is a wall with one
door for `tailscale0` and one for the internet. The sockets sit on the server's
two interfaces. Which doors are open is read off the recorded state. A
stranger's road skips the booth, because it never entered the tailnet.

The difference from `five-gates.html` is that this one is not a model. Every
card is a template filled in from a recording of the lab's own wire, inlined in
the file: 146 frames recorded on 2026-11-28 from a throwaway copy of the lab
(`docker compose -p srag-verify`) running Headscale 0.29.3 and tailscale
1.104.7 on Docker 29.9.3. The terminals on the cards show the commands the lab
ran and the lines it printed. Drop any `make record` file on the page to see
that one instead.

Then it got the switches the lab's page has: five panels of them, four
configurations, a connection picker and ten attacks, behind one button. Each is
drawn on the part of the picture it changes, a flip is one numbered step, and
**Run it again** replays a chapter's command with the old trail faded. How that
works is in [the lab's README](../README.md#the-map-step-by-step).

The page used to carry this argument underneath the story. Once the lab served
it, that read as a page about the page to somebody who came to use the lab, so
the argument lives here only. What it left open:

- **Keep three.js or drop it.** The map does not need it.
- **The other attacks.** The map writes steps for probes to `lab-vps`,
  `scan-public` and `sniff`. The rest, and probes to the other machines, get a
  short card.
- **The pace.** Play waits longer for longer cards. It may still need a speed
  control.
- **Switches without the lab.** On a recording they could ask chapter 14's
  sandbox what would happen, marked as the model's answer. That mixes the two
  halves this repository keeps apart, so it is not decided.
- **The audit.** Its eleven checks could become a chapter of eleven steps, or
  stay a table.
- **Two short lists.** The probe picker's three ports and its four quick
  connections are written into the map and into the lab's own page, because
  `/api/meta` does not carry them.

It is plain SVG. [`hud/driver.js`](../control/ui/hud/driver.js) talks to the
board through four calls, so a drawing like this could sit behind them.
Whether the lab keeps three.js is a separate decision, and this page does not
make it.

```bash
open lab/control/ui/map.html
```
