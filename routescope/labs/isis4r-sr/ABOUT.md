---
title: isis4r forwarding on SR-MPLS labels
tags: [isis, sr, mpls]
role: main
---
# isis4r forwarding on SR-MPLS labels

Two isis4r routers in a line between two FRR routers, all at IS-IS Level 2 with segment routing over MPLS (RFC 8667), and an isis4r-sim with a simulated SR grid behind r2. Each loopback has a Node-SID, and isis4r installs its labels in its container's kernel. Watch a packet cross the line on labels, swapped by isis4r and popped before its last hop, and every router's table grow labels toward the grid.

```
  f1 ---- r1 ---- r2 ---- f2
  FRR     isis4r  isis4r  FRR       level 2, area 49.0001
  16000   17000   18000   16000     SRGB start
  idx 1   idx 2   idx 3   idx 4     Node-SID on 10.255.0.N/32
      10.0.12.0/30    10.0.23.0/30    10.0.34.0/30
                        |
                        s1 (isis4r-sim)   SRGB 19000, idx 9 on 10.255.0.9
                        |                 10.0.35.0/30
                    r1c1 -- r1c2 -- r1c3
                     |       |       |
                    r2c1 -- r2c2 -- r2c3  simulated, SRGB 16000, Node-SIDs
                     |       |       |    101 .. 109 on 10.200.0.1 .. 9
                    r3c1 -- r3c2 -- r3c3  r3c3 with SRGB 21000
```

The SRGBs differ on purpose: a label is always taken from the next router's block, so one from the wrong block would show.

## What to look for

Measured on the VM, 2026-11-16, with isis4r built from the SR-MPLS forwarding branch:

- `ip -M route` on r1: 17004 swaps to 18004 toward r2, for f2's loopback; 17001 and 17003 pop, each toward its owner (PHP); 15000 and 15001 are its Adj-SIDs, popped onto their links. On r2: 18001 swaps to 17001 toward r1, and 18004 pops before f2.
- `ip route show proto isis` on r1: `10.255.0.4 encap mpls 18004 via 10.0.23.2`, isis4r pushing a label for f2's loopback.
- `isis-cli show labels` on r1 or r2 lists the same table, and `isis-cli show segment_routing` every router's SRGB.
- A ping from f1's loopback to f2's, `ping -I 10.255.0.1 10.255.0.4` on f1, crosses on labels: tcpdump shows 17004 into r1, 18004 from r1 to r2, and plain IP from r2 to f2. Back from f2: FRR pushes 18001, r2 swaps it to 17001, r1 pops it.
- r1 down its link to r2 (`ip link set eth2 down` in r1's network namespace): r1 withdraws every label through it, keeping 15000 and 17001 toward f1. Up again: its label table comes back as it was, and the ping crosses again.

### The simulated grid

Measured on the VM, 2026-11-16, isis4r at isis 7ad1b77:

- Toward r1c1's SID, 101, each label comes from the next router's block: f1 sends 17101 to r1, r1 swaps it to 18101 toward r2, r2 swaps it to 19101 toward s1 (`show mpls table` on f1, `ip -M route` on r1 and r2). The same for 105 and 109.
- FRR f1 lists the nine simulated systems in `show isis segment-routing node`, r3c3 with its own block 21000-28999, and s1 with 19000-26999.
- s1 itself has no label toward the grid: it has no real adjacency to a simulated system, so the path ends at s1. Simulated systems forward nothing, so pings stay between f1 and f2.

routescope's SR nodes table lists all 14 systems on r1 as on f1, each with its Router ID, SRGB, SRLB and Node-SID (isis 880bf1f, routescope 0da2b43).

### The grid's sim actions move the labels

Measured on the VM, 2026-11-16, isis4r at isis 880bf1f. r2 holds 9 label routes toward the grid, 18101 to 19101 through 18109 to 19109, all toward s1. Each action was run on s1 with `isis-cli sim ACTION KEY=VALUE`, then undone:

| Action | r2's grid labels |
| --- | --- |
| `link.down link=s1--r1c1`, the grid's only way in | all 9 withdrawn |
| `link.down` on `r1c1--r1c2` and `r1c1--r2c1` | only 18101 (r1c1) left |
| `router.overload router=r1c1 on=true` | only 18101 left: no transit through r1c1 |
| `prefixes.withdraw router=r3c3 prefix=10.200.0.9/32` | 18109 withdrawn, 8 left |
| `link.metric link=r1c1--r1c2 metric=40` | unchanged; r2's metric to r1c2 goes from 30 to 50 |

Each undo brings the 9 back. The out-labels stay in s1's block (19xxx), since s1 is r2's next hop for every grid prefix; r3c3's own block, 21000, is used only by the router before it. FRR f1 follows the same way: with `s1--r1c1` down its nine 161xx labels go, and come back as 16101 to 17101 and so on.

How fast: a change reaches r2's kernel in 30 to 300 ms. A change to an LSP that s1 sent less than 5 s before waits until those 5 s are up: s1's point-to-point link to r2 sends the same LSP at most every 5 s (`MINIMUM_LSP_TRANSMISSION_INTERVAL` in `lib/isis/adjacency/p2p_circuit.rb`). `s1--r1c1` up after a 10 s gap showed in 147 ms; after a 2 s gap, in 2.9 s. Actions run one after the other each took about 4.8 s for this reason.

## Forwarding

The lab forwards, on labels. From any of `f1`, `r1`, `r2` and `f2`, `ping` reaches the others' loopbacks, 10.255.0.1 to .4. `r1` and `r2` send from their loopbacks (`source:` in their `isisd.yml`), since isis4r advertises loopbacks and no link subnet; FRR's `f1` and `f2` advertise their links.

`s1` and the grid behind it are simulated: their Node-SIDs are in every label table, but nothing answers a ping there.

## Scenario

`scenarios/sr-break.yml`, "Break the SR path", runs in routescope's Scenarios panel:

1. It checks f2's Node-SID along the line: f1 swaps 16004 to 17004, r1 swaps 17004 to 18004, and r2 pops it. Each entry is installed in the kernel.
2. It checks the IS-IS routes push 17004 on f1 and 18004 on r1, and that r2 swaps 18101 into s1's block, 19101.
3. A ping from f1's loopback crosses to f2's.
4. It takes r1's eth2 down: r1 withdraws its route and 17004, keeps 17001 toward f1, and the ping fails.
5. It brings eth2 back up: the route, 17004 to 18004, and the ping come back.

On the VM on 2026-11-16, with routescope at e20935b, it passed twice: 18 of 18 steps, in 15 s and 14 s. The route went 2.7 s after the link, and came back 1.4 s and 0.8 s after it.

## Walkthrough

A teaching walkthrough, in two parts. The first needs only to look at the running lab. The second runs the `walkthrough` scenario, which changes the lab. routescope's `docs/sr-walkthrough.md` tells the same story in prose, with the packets.

### Looking at the running lab

To read a router's tables, click it on the map, press **Inspect**, then **All tables**.

1. **The Map.** A line, f1, r1, r2, f2, and s1 off r2 with its simulated area: a 3x3 grid of systems that s1 sends LSPs for.
2. **The map's SR boxes.** Set **Map boxes** to **Segment routing**. Each router's box gives its SID and its SRGB: 16000-23999 on f1 and f2, 17000-24999 on r1, 18000-25999 on r2, 19000-26999 on s1. The blocks differ on purpose: a label taken from the wrong block would show.
3. **Inspect r1, SR nodes.** 14 routers: the five real ones and the nine of the grid, r3c3 with its own block, 21000-28999. IS-IS carries each router's SRGB and Node-SID in its LSP, so every router learns all of them. The Node-SID column reads `4 (17004)` for f2: index 4, and r1's label for it, r1's SRGB start plus 4. Inspect f1: FRR lists the same 14, with its own labels, `4 (16004)`.
4. **r1's MPLS labels.** 17004, for 10.255.0.4/32, is a Swap to 18004 toward 10.0.23.2, r2. The label comes in from r1's block and goes out in r2's, the next hop's (RFC 8660 section 2.10.1). 17001 and 17003 are Pop (PHP): the next hop owns the SID, so r1 pops the label before it. There is no 17002: nobody sends r1 its own label. 15000 and 15001 are Adj-SIDs, one per neighbor, from the SRLB. The Kernel column reads Installed: each entry is in r1's kernel label table.
5. **Inspect r2, MPLS labels.** 18004 is Pop (PHP) toward f2, and 18101, the grid's r1c1, is a Swap to 19101 toward s1, in s1's block.
6. **Inspect f1, MPLS labels.** FRR builds its table by the same rules: 16004 is a Swap to 17004 toward r1, and 16002, r1's own, is Pop (PHP).
7. **f1's IS-IS routes.** The SID column gives each prefix's index, and the next hop carries the label pushed onto an IP packet: 10.255.0.4/32 via 10.0.12.1 [17004]. r1's route to it shows [18004].
8. **The Map's Path, f1 from 10.255.0.1 to 10.255.0.4.** f1, r1, r2, f2, and back the same way. On the wire, the request carries 17004 from f1 to r1, 18004 from r1 to r2, and no label from r2 to f2.
9. **Inspect s1, MPLS labels.** The Kernel column reads Missing: s1 is a simulator, it computes labels but installs none. The grid behind it forwards nothing.

### Running the walkthrough scenario

An operator opens the Scenarios pane, runs `walkthrough`, and presses Resume at each pause. Each pause says which pane and node to look at, and lists commands for the node's Shell or vtysh. In five parts:

1. Every router learns every block: 14 LSPs on r1, and the SR nodes above.
2. From shortest paths to labels: f1 swaps 16004 to 17004, r1 17004 to 18004, r2 pops it; r1 pops 17001 and 17003, and has no 17002.
3. One index, a label per hop: index 101 is 16101 on f1, 17101 on r1, 18101 on r2, and 19101 toward s1.
4. A ping on labels: f1 pushes 17004 and r1 18004, and f1 pings f2. The pause lists the tcpdump to run on r1 to see the labels.
5. r1:eth2 down: r1 keeps only its Adj-SID toward f1 and 17001, f1 drops 16004, and the ping fails. Then the link comes back, and so do the labels and the ping.

It passed twice through routescope on the VM, 2026-12-09, isis4r at isis eecc808 and FRR 10.7.1, every pause resumed after 3 s: 38 s and 39 s, of which 22 s and 21 s paused. r1 lost its route to f2 116 and 108 ms after the link went down, and had it back 766 and 725 ms after it came up. `sr-break` passed on the same lab.

## Running it

The host needs the `mpls_router` and `mpls_iptunnel` modules; the lab VMs load them at boot. Each isis4r node sets `net.mpls.platform_labels` through /proc, since the isis4r image has no `sysctl`, and isisd turns on MPLS input on its own interfaces. The FRR nodes set both in `exec`.

Images: `isis4r:latest`, built in an isis checkout beside datalink-socket, and FRR:

```sh
docker build -t isis4r --build-context datalink-socket=../datalink-socket --build-context bfd4r=../bfd4r .
docker pull quay.io/frrouting/frr:10.7.1
```

Start it from routescope's Labs panel (`routescope-labs install isis/isis4r-sr`), or here: `sudo containerlab deploy -t isis4r-sr.clab.yml`.
