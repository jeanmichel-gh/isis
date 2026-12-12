---
title: BFD on three isis4r routers
tags: [isis, bfd]
role: main
---
# BFD on three isis4r routers

BFD's main lab, on our own code: three isis4r routers in a triangle,
each running isisd beside bfd4r's bfdd4r, with BFD on every link, and
bfd4r's injector, bfd4r-sim, on a stub link. It shows what BFD is for:
a link that stays up but drops every packet. The design is routescope's
`docs/design/bfd-lab.md`, step 8a.

```
            r2 10.255.0.2 ---- s1 bfd4r-sim
           /  \          eth3   10.0.24.0/30
  eth1    / 10 \ 10    eth2
         /      \
  r1 -------------- r3
  10.255.0.1  30  10.255.0.3
  eth2         eth1
```

Level 1, area 49.0001. r1 reaches r3 via r2 at metric 20. The direct
link, at 30, is the backup. IS-IS hellos are at isisd's defaults,
3 s x 10, so the hold time is 30 s. BFD runs at bfdd4r's 300 ms x 3,
900 ms to detect.

r2's bfdd4r also has a session to s1, added at start by `bfd4r-cli
session.add ... client=lab`, since s1 is not an IS-IS neighbor. s1
opens its side when it starts (`s1/peer.rb`).

## Forwarding

The lab forwards. From any of `r1`, `r2` and `r3`, `ping` reaches the other two loopbacks, 10.255.0.1 to .3. Each sends from its loopback (`source:` in its `isisd.yml`), since isis4r advertises loopbacks and no link subnet. `s1` is bfd4r-sim, a BFD speaker with no routes: it answers nothing past its own link.

## Scenarios

| Scenario | What it shows |
| --- | --- |
| `loss-with-bfd` | 100% loss on r1 to r2 with netem, the link left up. BFD goes Down, isisd drops the adjacency at once (reason `bfd`), and r1's pings to r3 go by the direct link. Then the loss is cleared, and comes back at once, while r1's LSP for the link coming up is a moment old: `failover_again`. |
| `loss-without-bfd` | The same, with that link's two BFD sessions set AdminDown first. RFC 5882 4.2: a router does not act on an AdminDown session, so isisd waits out its 30 s hold time. |
| `sim-misbehaves` | s1 goes silent (r2 Down after its Detection Time), then AdminDown (r2 Down, diagnostic 3), then sends one packet with TTL 254, which r2 discards (RFC 5881 5) while it stays Up. |
| `walkthrough` | The teaching walkthrough below: the loss with BFD and then with BFD AdminDown, one after the other, and s1 going silent, with a pause at each step. |

Each router sets `lsp_generation`, the backoff
(`docs/design/lsp-generation.md`): a change to its own LSP goes out at
once after a quiet time, then waits 1, 2, 4 s and so on, up to 30 s.
Without it isisd holds a change until 30 s after its last LSP, and a
loss right after another change fails over that much later. So the
scenarios run back to back, with no wait first.

## Measured

Through routescope on ospflab (amd64, 6 CPUs), the isis4r image built
at isis 885f38a and bfd4r 6b5c09c, one scenario straight after another,
in the order below, with the host's load average (1 minute) at the
start. The VM was paused for about two hours between the fourth run and
the fifth. `failover` is from the netem step to the first ping of three
from r1's loopback to r3's that all come back. `restore` is from
clearing the loss to r1's route back via r2. The ping is polled, about
once a second.

| Time (UTC) | Load | Scenario | failover | restore | failover_again |
| --- | --- | --- | --- | --- | --- |
| 2026-11-22 23:09 | 98 | loss-with-bfd | 2.7 s | 0.2 s | 3.5 s |
| 2026-11-22 23:10 | 86 | loss-without-bfd | 30.5 s | 2.4 s | |
| 2026-11-22 23:11 | 65 | loss-with-bfd | 1.3 s | 1.8 s | 8.9 s |
| 2026-11-22 23:11 | 61 | loss-without-bfd | 30.3 s | 2.6 s | |
| 2026-11-23 01:18 | 46 | loss-with-bfd | 2.6 s | 3.1 s | 8.9 s |

`failover_again` is longer than `failover` because of the LSP
generation backoff, seen in r1's log. Each change r1 makes to its LSP
within 30 s of the one before doubles the wait for the next: 1, 2, 4,
then 8 s. In the 01:18 run, r1's LSP changed at 01:17:54, 01:18:10, 15
and 23. BFD went Down for the second loss at 01:18:16.78; r1 moved its
own routes at once, but its LSP went out at 23.11, 8.0 s after the one
before. The 23:09 run came after a quiet time, so its second LSP went
out 0.3 s after BFD Down.

Flooding adds no wait. r3 stored r1's LSP 3 ms after r1 generated it:
isisd sends a new LSP at once when the neighbour has acknowledged the
one before (`clear_srm` in `lib/isis/database/update_process.rb`).

`sim-misbehaves`, two runs, both at 01:18: r2 Down 3.0 and 2.1 s
after s1 was told to go silent. The script waits 1 s after Up, then
the Detection Time.

## Walkthrough

A teaching walkthrough, in two parts. The first needs only to look
at the running lab. The second runs the `walkthrough` scenario,
which changes the lab.

### Looking at the running lab

1. **The Map.** r1, r2 and r3 in a triangle, and s1 off r2. Each
   link has a BFD badge at its middle, green while every session on
   it is Up. The r2 to s1 link is drawn dotted red: s1 runs BFD and
   no IS-IS, so there is no adjacency on it. Its badge is green all
   the same.
2. **A badge.** Rest the pointer on the badge of r1 to r2: a card
   with each end's state and what it hears of the other, `up/up`,
   and the timers, 300/300 ms x 3 = 900 ms to detect.
3. **Inspect r1, BFD sessions.** One per IS-IS neighbor: eth1 to
   10.0.12.2 (r2) and eth2 to 10.0.13.2 (r3). State and Remote are
   Up, TX ms and RX ms 300, Mult 3, Detect ms 900, and the client is
   isisd: isisd asked bfdd4r for each session.
4. **r1's IS-IS neighbors.** r2 and r3 at Level 1. The Hold column
   counts down from 30 and goes back up with each hello: hellos
   every 3 s, and 10 missed before the adjacency goes. Without BFD,
   a neighbor that stops answering is found after up to 30 s; with
   it, after 900 ms.
5. **r1's IS-IS routes.** r3's loopback, 10.255.0.3/32, is 20 via
   10.0.12.2, r2. The direct link costs 30, so it is the backup.
   On the Map, Path from r1, 10.255.0.1 to 10.255.0.3: r1, r2, r3,
   and back the same way.
6. **Inspect r2, BFD sessions.** Three: r1, r3, and eth3 to
   10.0.24.2, s1, whose client is `lab`. s1 is no IS-IS neighbor,
   so the lab added that session by hand when it started.
7. **Inspect s1, BFD sessions.** Its one session, to 10.0.24.1, r2.
   s1 is bfd4r-sim, BFD's injector: a scenario can make it go
   silent, go AdminDown, or send a packet that breaks a rule.
8. **The Events pane.** Each BFD session added for isisd and going
   from down to up shows there as it happens, with each IS-IS
   adjacency, LSP and route.

### Running the walkthrough scenario

An operator opens the Scenarios pane, runs `walkthrough`, and
presses Resume at each pause. Each pause says which pane and node
to look at, and lists commands for the node's Shell. In four parts:

1. BFD beside IS-IS: the sessions, the hold time, and the route to
   r3 via r2.
2. 100% loss on r1 to r2 with netem; the link stays up. BFD goes
   Down, isisd drops the adjacency on it, r1's route to r3 moves to
   the direct link at 30, and the ping to r3 goes. Then the loss is
   cleared.
3. Both ends of r1 to r2 set BFD AdminDown: the badge turns grey,
   and the adjacency stays up (RFC 5882 section 4.2). The same loss
   again: r1 sends r3's traffic into it until its hold time runs
   out.
4. s1 goes silent: r2's session to it goes Down, diag control
   detection time expired, and stays, since its client is the lab.
   Then s1 opens a new one.

It passed twice through routescope on the VM, 2026-12-09, isis4r
at isis eecc808, every pause resumed after 3 s: 71 s each, of
which 22 s and 23 s paused. With BFD, r1's session went Down 0.68
s after the loss in the second run (the first run's netem step
took 0.9 s, so 0.6 to 1.5 s), and the ping to r3 came back after
2.6 and 2.5 s. With BFD AdminDown, r1's adjacency went down 29.6
and 29.7 s after the loss, and the ping came back after 31.6 and
30.8 s. r2 found s1 silent in 1.9 and 2.3 s. The three scenarios
above passed on the same lab.

## Image

`isis4r:latest`, built in an isis checkout beside datalink-socket and
bfd4r. It carries bfd4r's `bfdd4r`, `bfd4r-cli`, `bfd4r-sim` and
`with-bfdd4r`.

```sh
docker build -t isis4r --build-context datalink-socket=../datalink-socket --build-context bfd4r=../bfd4r .
```
