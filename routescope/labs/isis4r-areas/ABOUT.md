---
title: isis4r in three areas over a Level 2 backbone
tags: [isis]
role: main
---
# isis4r in three areas

Three IS-IS areas, 49.0001 to 49.0003, over a Level 2 backbone. In each area, `bN` is an isis4r border at Level 1-2, `rN` an isis4r router at Level 1, and `sN` an isis4r simulator with a 3x3 grid of Level 1 systems behind it. The borders meet in a Level 2 ring. Watch what a border puts into Level 2, what it tells its own area by the attached bit, and how the backbone reroutes.

```
     49.0001                49.0002                49.0003
   grid 3x3, L1           grid 3x3, L1           grid 3x3, L1
        |                      |                      |
       s1 ---- r1             s2 ---- r2             s3 ---- r3
        |      |               |      |               |      |
       b1 -----+              b2 -----+              b3 -----+
        |                      |                      |
        +======== L2 ==========+========= L2 =========+
        |                                             |
        +===================== L2 ====================+
```

## The nodes

| Node | Program | Level | Area | Loopback |
|------|---------|-------|------|----------|
| b1, b2, b3 | isisd | 1-2 | 49.000N | 10.255.0.1, .2, .3 |
| r1, r2, r3 | isisd | 1 | 49.000N | 10.255.0.21, .22, .23 |
| s1, s2, s3 | isis4r-sim | 1 | 49.000N | 10.255.0.11, .12, .13 |

Area N's grid: r1c1 to r3c3, system IDs 0000.000N.0101 to 0000.000N.0303, loopbacks 10.20N.0.1 to 10.20N.0.9. r3c3 also has 3N.0.0.0/24 to 3N.0.9.0/24. Each simulator enters its grid at r1c1.

## The links

Every link is point-to-point, metric 10.

| Link | Prefix | Level |
|------|--------|-------|
| b1:eth1 - b2:eth1 | 10.0.12.0/30 | 2 |
| b2:eth2 - b3:eth1 | 10.0.23.0/30 | 2 |
| b1:eth2 - b3:eth2 | 10.0.13.0/30 | 2 |
| bN:eth3 - sN:eth1 | 10.N.0.0/30 | 1 |
| bN:eth4 - rN:eth1 | 10.N.1.0/30 | 1 |
| rN:eth2 - sN:eth2 | 10.N.2.0/30 | 1 |

## Forwarding

The lab forwards. From any `b` or `r` router's terminal, `ping` reaches any other `b` or `r` router's loopback, 10.255.0.1 to .3 and 10.255.0.21 to .23. Each router sends from its own loopback (`source:` in its `isisd.yml`), since IS-IS here carries loopbacks and no link subnet. An `r` router reaches the other areas by its default route to its border.

Two things do not forward, by design:

- The simulators, `s1` to `s3`, and their grids. A grid's systems are simulated, so a path into one stops at its simulator, and its loopbacks and the 3N.0.x.0/24 prefixes answer no ping.
- The links. Ping loopbacks across the lab; a link address is reached from the routers on that link.

## What to look for

- **Between borders, only Level 2 comes up.** RFC 1142 section 7.1.3: "The procedures for establishing an adjacency between two level 1 ISs require that there be at least one area address in common between their two manualAreaAddresses lists". Each border has 2 adjacencies at Level 1 (its `s` and its `r`) and 2 at Level 2.
- **Each border carries its area into Level 2.** b1 reaches area 1's r3c3, 10.201.0.9/32, at 60: b1-s1, s1-r1c1, four grid hops. b2 reaches it at 70 over b1, or at 80 through b3 when b1-b2 is down.
- **Each border sets the attached bit** in its Level 1 LSP 00-00. RFC 1142 section 7.2.9.2: if a Level 2 system "can reach at least one other area using that metric, it shall - set AttachedFlag for metric k to True". When it cannot, the same section sets it to False.
- **Each `r` follows the bit.** It knows only its own area, and has a default route, 0.0.0.0/0, to its border. So r1 pings r2: out by its default route to b1, over Level 2 to b2, and back the same way.

## Scenarios

| Scenario | Does | Checks |
|----------|------|--------|
| `baseline` | nothing | the adjacencies by level; area 1 in b2's Level 2 at 70; the attached bit on each border; each `r`'s default route; r1 pings r2 and r3 pings r1, from their loopbacks, then r1 pings r2 with no source given |
| `backbone-link-down` | b1:eth1 down, then up | b2 reaches area 1 through b3 at 80, and r1 still pings r2; then 70 again |
| `border-cut-off` | b1:eth1 and b1:eth2 down, then up | b1 clears the attached bit; r1 loses its default route and cannot ping r2; b2 loses area 1; all come back |
| `area-prefix-withdraw` | s1's r3c3 withdraws 31.0.0.0/24 x 10, then advertises | b2 and b3 lose them at Level 2, then get them back |
| `grid-metric` | s1--r1c1 metric 10 to 100, then back | b1 reaches r3c3 at 150, b2 at 160, then at 70 again |
| `walkthrough` | the teaching walkthrough below, with a pause at each step | the levels and LSP counts, area 1 in Level 2, the attached bit, then `backbone-link-down` and `border-cut-off` in turn |

The design is `docs/design/isis4r-areas-lab.md` in the isis repo. `test/scenario/isis4r_areas_lab_test.rb` runs these files on simulated time and checks the same numbers. The image has `ping`, which the ping checks need. All five passed twice through routescope on the VM, 2026-11-14, the second time in reverse order, on isis master 71faf44: b2 rerouted in about 2.6 s, b1 cleared its attached bit in about 2.7 s.

## Walkthrough

A teaching walkthrough, in two parts. The first needs only to look at a running lab. The second runs the `walkthrough` scenario, which changes the lab.

### Looking at the running lab

1. **The Map.** Nine routers. Each border, `bN`, is in a triangle with its `rN` and `sN`, and the three borders make a ring. The cloud beside each `sN` is its simulated area: nine systems it sends LSPs for, which you never see as routers.
2. **The Nodes pane, b1's card.** Four neighbors: b2 on eth1 and b3 on eth2 at L2, s1 on eth3 and r1 on eth4 at L1. r1's card has two, b1 and s1, both at L1. A border is Level 1-2, but b1 and b2 are in different areas, and Level 1 needs an area in common (RFC 1142 section 7.1.3). So between borders only Level 2 comes up.
3. **Inspect b1, IS-IS neighbors.** The Area column gives each neighbor's area: 49.0002 for b2, 49.0003 for b3, 49.0001 for s1 and r1.
4. **b1's IS-IS LSPs.** Two databases. Level 1 holds 12 LSPs: b1, r1, s1, and the nine of s1's grid, r1c1 to r3c3. Level 2 holds 3, one per border. b1's own Level 1 LSP, b1.00-00, reads 1/0/0 under ATT/P/OL: the attached bit, set because b1 reaches another area (section 7.2.9.2). Its Level 2 LSP has no attached bit.
5. **Inspect r1, IS-IS LSPs.** The same 12 Level 1 LSPs, and no Level 2. r1 never sees areas 2 and 3.
6. **r1's IS-IS routes.** 23 routes, all Level 1: its own area, and 0.0.0.0/0 at metric 10 via 10.1.1.1 on eth1, which is b1. That default route comes from b1's attached bit. There is no route to 10.202.0.0 or 10.203.0.0.
7. **Inspect b2, IS-IS routes.** 88 routes: 22 at Level 1, its own area, and 66 at Level 2, 22 for each area. Filter on 10.201.0.9, r3c3's loopback in area 1: 70 at Level 2 via 10.0.12.1, which is b1. b1 reaches it at 60 inside area 1 (b1 to s1, s1 to r1c1, four grid hops) and says so in its Level 2 LSP; b2 adds 10 for its link to b1. Area 2's own prefixes show at Level 2 with no next hop, as `(own)`: b2 puts them in its own Level 2 LSP.
8. **The Map's Path, r1 from 10.255.0.21 to 10.255.0.22.** Out r1, b1, b2, r2, and back r2, b2, b1, r1: r1 leaves by its default route. A path to the grid, say r1 to 10.203.0.9, stops at s3: the simulated systems forward nothing.
9. **s1's card, Simulated area.** The grid that s1 floods: nine systems, r1c1 to r3c3, with 10.201.0.1 to 10.201.0.9 on them.
10. **The Events pane.** The routers' recent events, newest last: each LSP stored, each SPF run, each route added, changed or removed, with the LSP that caused it.

### Running the walkthrough scenario

An operator opens the Scenarios pane, runs `walkthrough`, and presses Resume at each pause. Each pause says which pane and node to look at, and lists commands for the node's Shell. In five parts:

1. Two levels, three areas: the adjacencies and the LSP counts above.
2. A border carries its area into Level 2: 10.201.0.9/32 at 60 on b1, 70 on b2.
3. The attached bit: b1.00-00 with ATT on r1, r1's default route, and r1 pinging r2.
4. b1:eth1 down: b2 reaches area 1 at 80 through b3, r1 still pings r2 by r1, b1, b3, b2, r2, and b1 keeps its attached bit. Then the link comes back.
5. b1:eth1 and b1:eth2 down: b1 clears its attached bit, r1 loses its default route and cannot ping r2, and b2 loses area 1. Then both come back, and so does all of it.

It passed twice through routescope on the VM, 2026-12-09, isis4r at isis eecc808, every pause resumed after 3 s: 43 s and 50 s, of which 22 s and 21 s paused. b2 rerouted in 177 and 192 ms, and b1 cleared its attached bit in 196 and 340 ms.

## Images

Every node runs `isis4r:latest`, built in an isis checkout beside datalink-socket:

```sh
docker build -t isis4r --build-context datalink-socket=../datalink-socket --build-context bfd4r=../bfd4r .
```
