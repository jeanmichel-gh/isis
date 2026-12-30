---
title: isis4r in three areas around a Level 2-only backbone
tags: [isis]
role: main
---
# isis4r in three areas around a Level 2-only backbone

Three IS-IS areas, 49.0001 to 49.0003, around `c0`, a backbone router at Level 2 only in its own area, 49.0000. In each area, `bN` is a Level 1-2 border, `rN` a Level 1-only router, and `sN` an isis4r simulator with a 3x3 grid of Level 1 systems. Each area exercises one thing a border does: **area 1 leaking**, **area 2 summaries**, **area 3 the attached bit**.

```
                   c0 (isisd, L2 only, 49.0000)
                 /          |               \
    b1 (L1-2) ------- b2 (L1-2)            b3 (L1-2)
    /      \          /      \             /      \
 r1 (L1) - s1      r2 (L1) - s2         r3 (L1) - s3
            |                 |                    |
        grid 3x3          grid 3x3             grid 3x3
        49.0001           49.0002              49.0003
        leaking           summaries            false ATT
```

Areas 1 and 2 reach the backbone two ways, through `c0` and through each other. Area 3 has one way, through `c0`.

## The nodes

| Node | Program | Level | Area | System ID | Loopback |
|------|---------|-------|------|-----------|----------|
| c0 | isisd | 2 | 49.0000 | 0000.0000.0100 | 10.255.0.100 |
| b1, b2, b3 | isisd | 1-2 | 49.000N | 0000.0000.000N | 10.255.0.N |
| r1, r2, r3 | isisd | 1 | 49.000N | 0000.0000.002N | 10.255.0.2N |
| s1, s2, s3 | isis4r-sim | 1 | 49.000N | 0000.0000.001N | 10.255.0.1N |
| area N grid | simulated | 1 | 49.000N | 0000.000N.0101 to .0303 | 10.20N.0.1 to .9 |

Each grid's `r3c3` also has 3N.0.0.0/24 to 3N.0.9.0/24. Each simulator enters its grid at `r1c1`. A simulator speaks IS-IS but installs no routes and forwards nothing, so a route through `sN` carries no traffic.

## The links

Every link is point-to-point, metric 10.

| Link | Prefix | Level |
|------|--------|-------|
| c0:eth1 - b1:eth1 | 10.0.1.0/30 | 2 |
| c0:eth2 - b2:eth1 | 10.0.2.0/30 | 2 |
| c0:eth3 - b3:eth1 | 10.0.3.0/30 | 2 |
| b1:eth2 - b2:eth2 | 10.0.12.0/30 | 2 |
| bN:eth3 - sN:eth1 | 10.N.0.0/30 | 1 |
| bN:eth4 - rN:eth1 | 10.N.1.0/30 | 1 |
| rN:eth2 - sN:eth2 | 10.N.2.0/30 | 1 |

## Forwarding

The lab forwards. From any `c0`, `b` or `r` router's terminal, `ping` reaches any other one's loopback. Each router sends from its own loopback (`source:` in its `isisd.yml`), since IS-IS here carries loopbacks and no link subnet. An `r` router reaches the other areas by its default route to its border.

Two things do not forward, by design:

- The simulators, `s1` to `s3`, and their grids. A path into a grid stops at its simulator, and its loopbacks and the 3N.0.x.0/24 prefixes answer no ping.
- The links. Ping loopbacks across the lab; a link address is reached from the routers on that link.

## What to look for

- **Level by area.** Between systems in different areas only Level 2 comes up. RFC 1142 section 7.1.3: Level 1 needs "at least one area address in common". `c0` has 3 Level 2 adjacencies and no Level 1 at all.
- **Databases by level.** `r1` holds 12 Level 1 LSPs: b1, r1, s1 and nine grid systems. The Level 2 database holds 4: c0 and the three borders. No simulated system reaches Level 2.
- **Each border carries its area into Level 2.** `b1` reaches area 1's r3c3, 10.201.0.9/32, at 60. `b2` and `c0` reach it at 70, and `b3` at 80, through `c0`.
- **The attached bit.** Each border sets it in its Level 1 LSP 00-00 while Level 2 reaches another area (RFC 1142 section 7.2.9.2). Each `rN` has a default route to its border at 10.
- **Leaking, area 1.** With `policy.leak` on `b1`, `r1` gets area 3's routes in Level 1 with the **up/down bit** (RFC 5302 section 2; section 4 says to leak only when configured), and prefers them to its default. `b1` never puts them back into Level 2.
- **Summaries, area 2.** With `policy.summaries` on `b2`, one prefix replaces those it covers in Level 2 (RFC 1195 section 3.2). It goes when nothing it covers is reachable.
- **The attached bit is trusted, area 3.** A Level 1 router follows the **nearest** system with the bit (RFC 1142 section 7.2.9.1). If a simulated system claims it, `r3` follows it, and its traffic goes nowhere.
- **The bit means "some other area".** With `c0` overloaded, `b3` reaches only `c0`'s area. It keeps the bit, so `r3` keeps a default route that leads nowhere useful.

## Scenarios

| Scenario | Does | Checks |
|----------|------|--------|
| `baseline` | nothing | adjacencies and LSP counts by level; area 1 in Level 2 at 70 and 80; the attached bit on each border; each `r`'s default; r1 pings r2 and r3, then r2 with no source given |
| `leak` | `isis: policy.leak` on b1 with 10.203.0.0/24, then `[]` | r1 has 10.203.0.9/32 at Level 1, metric 90, `up_down: true`; c0 still reaches it through b3; then r1 back to its default |
| `summaries` | `isis: policy.summaries` on b2, then s2's grid cut off, then all back | c0 has 10.202.0.0/24 at 30 and 32.0.0.0/20 at 80, not what they cover; with the grid cut off, both go |
| `false-attached` | c0:eth3 down, then r3c3's attached bit on | b3 clears its bit and r3 loses its default; then r3's default goes to r3c3 at 60 through s3, and r3 cannot ping r1 |
| `nearest-attached` | r3c3's attached bit on, then b3:eth4 down | r3 keeps b3 at 10, not r3c3 at 60; with the link down, b3 through s3 at 20, which r3 cannot ping through: a simulator forwards nothing |
| `core-overload` | `isis: policy.overload` on c0, then off | b3 loses area 1 but keeps its attached bit; r3 has a default and cannot ping r1 |
| `backbone-link-down` | b1:eth2 down, then up | b2 reaches area 1 through c0 at 80 instead of 70; r2 still pings r1; both borders keep the attached bit |
| `border-cut-off` | b1:eth1 and b1:eth2 down, then up | b1 clears the attached bit; r1 loses its default route and cannot ping r2; b2 loses area 1; all come back |
| `area-prefix-withdraw` | s1's r3c3 withdraws 31.0.0.0/24 x 10, then advertises | b2 and b3 lose them at Level 2; b2 gets them back |
| `grid-metric` | s1--r1c1 metric 10 to 100, then back | b1 reaches r3c3 at 150, b2 at 160, then at 70 again |
| `walkthrough` | the teaching walkthrough below, with a pause at each step | the levels and LSP counts, area 1 in Level 2, the attached bit, then `backbone-link-down` and `border-cut-off` in turn |

`leak`, `summaries` and `core-overload` need routescope's `isis:` scenario step. `test/scenario/isis4r_areas_lab_test.rb` loads this lab's node files on simulated time and checks the numbers above. `test/lab/isis4r-areas.sh` runs the lab in containerlab or in network namespaces. All eleven passed twice through routescope on ospflab, 2026-12-24. The designs are routescope's `docs/design/isis-areas-core.md` and the isis repo's `docs/design/isis4r-areas-lab.md`.

## Walkthrough

A teaching walkthrough, in two parts. The first needs only to look at a running lab. The second runs the `walkthrough` scenario, which changes the lab.

### Looking at the running lab

To read a router's tables, click it on the map, press **Inspect**, then **All tables**.

1. **The Map.** Ten routers. Each border, `bN`, is in a triangle with its `rN` and `sN`. All three borders meet at `c0`, and b1 and b2 also have a link of their own. The cloud beside each `sN` is its simulated area: nine systems it sends LSPs for, which you never see as routers.
2. **b1's IS-IS neighbors.** Four: c0 on eth1 and b2 on eth2 at L2, s1 on eth3 and r1 on eth4 at L1. r1 has two, b1 and s1, both at L1. A border is Level 1-2, but b1 and b2 are in different areas, and Level 1 needs an area in common (RFC 1142 section 7.1.3). So between them only Level 2 comes up. c0 runs no Level 1 at all.
3. **The same table, by area.** The Area column gives each neighbor's area: 49.0000 for c0, 49.0002 for b2, 49.0001 for s1 and r1.
4. **b1's IS-IS LSPs.** Two databases. Level 1 holds 12 LSPs: b1, r1, s1, and the nine of s1's grid, r1c1 to r3c3. Level 2 holds 4, c0's and one per border. b1's own Level 1 LSP, b1.00-00, reads 1/0/0 under ATT/P/OL: the attached bit, set because b1 reaches another area (section 7.2.9.2). Its Level 2 LSP has no attached bit.
5. **Inspect r1, IS-IS LSPs.** The same 12 Level 1 LSPs, and no Level 2. r1 never sees areas 2 and 3.
6. **r1's IS-IS routes.** 23 routes, all Level 1: its own area, and 0.0.0.0/0 at metric 10 via 10.1.1.1 on eth1, which is b1. That default route comes from b1's attached bit. There is no route to 10.202.0.0 or 10.203.0.0.
7. **Inspect b2, IS-IS routes.** 89 routes: 22 at Level 1, its own area, and 67 at Level 2, 22 for each area and c0's loopback. Filter on 10.201.0.9, r3c3's loopback in area 1: 70 at Level 2 via 10.0.12.1, which is b1. b1 reaches it at 60 inside area 1 (b1 to s1, s1 to r1c1, four grid hops) and says so in its Level 2 LSP; b2 adds 10 for its link to b1. Area 2's own prefixes show at Level 2 with no next hop, as `(own)`: b2 puts them in its own Level 2 LSP.
8. **The Map's Path, r1 from 10.255.0.21 to 10.255.0.22.** Out r1, b1, b2, r2, and back r2, b2, b1, r1: r1 leaves by its default route. A path to the grid, say r1 to 10.203.0.9, stops at s3: the simulated systems forward nothing.
9. **The simulated area.** Click the cloud beside s1 to see the grid it floods: nine systems, r1c1 to r3c3, with 10.201.0.1 to 10.201.0.9 on them.
10. **The Events pane.** The routers' recent events, newest last: each LSP stored, each SPF run, each route added, changed or removed, with the LSP that caused it.

### Running the walkthrough scenario

An operator opens the Scenarios pane, runs `walkthrough`, and presses Resume at each pause. Each pause says which pane and node to look at, and lists commands for the node's Shell. In five parts:

1. Two levels, three areas: the adjacencies and the LSP counts above.
2. A border carries its area into Level 2: 10.201.0.9/32 at 60 on b1, 70 on b2, 80 on b3.
3. The attached bit: b1.00-00 with ATT on r1, r1's default route, and r1 pinging r2.
4. b1:eth2 down: b2 reaches area 1 at 80 through c0, r1 still pings r2 by r1, b1, c0, b2, r2, and b1 keeps its attached bit. Then the link comes back.
5. b1:eth1 and b1:eth2 down: b1 clears its attached bit, r1 loses its default route and cannot ping r2, and b2 loses area 1. Then both come back, and so does all of it.
