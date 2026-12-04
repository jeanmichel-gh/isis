---
title: isis4r SRv6, tested against FRR
tags: [isis, sr]
role: interop
---
# isis4r SRv6, tested against FRR

isis's lab for SRv6 (RFC 9352, RFC 8986, and TI-LFA over SRv6, RFC 9855 section 7.2) on real routers. Six isis4r routers and two FRR in a ring with a chord, an isis4r-sim, s1, behind r4, and a host at each side. Its scenarios check; they do not teach.

This lab runs on our own code: every router but f1 and f2 runs isisd, and isisd computes every repair. f1 and f2 are FRR 10.7.1, there as the interop check. Each FRR router's End and End.X SIDs carry isisd's traffic, and f2's locator is uSID (RFC 9800). The routers run SR-MPLS beside SRv6, so IPv4 routes keep MPLS backups and IPv6 routes take SRv6 ones. The design is isis `docs/design/srv6.md`, step 7.

```
  h1 -- r1 ----10---- r2 ----10---- r3 -- h2
        |             |             |
      10|           10|           10|
        f1 (FRR)      |             f2 (FRR, uSID)
  1000 v ^ 10         |      1000 v ^ 10
        r6 ----10---- r5 ----10---- r4 -- s1 -- grid (simulated)

  rN  fc00:0:N::/48, 2001:db8:ff::N/128, 10.255.0.N/32, SRGB 2N000
  f1  fc00:0:7::/48       f2  fc00:0:8::/48 uSID      s1  fc00:0:9::/48
  grid r1c1 fc00:0:101::/48 to r2c2 fc00:0:202::/48, behind s1
  h1  2001:db8:1::2 and ::22, behind r1      h2  2001:db8:3::2 and ::22, behind r3
```

- **Two metrics are one way.** f1 sends 1000 toward r6 and f2 sends 1000 toward r4. r6 and r4 send 10 back. So with r1-r2 down, r1's P is f1 and its Q is r6. With r2-r3 down, r3's P is f2 and its Q is r4. Every repair crosses an FRR End.X SID and ends on an isisd End.DT6. FRR advertises no End.DT6, so FRR is never Q.
- **The start order fixes the End.X SIDs.** isisd and FRR number an End.X SID by when its adjacency comes up. The nodes start in turn: r4 at once, r5 8 s later, r6 and s1 at 16 s, r2 at 24 s, r1 and r3 at 32 s. So r4's End.X SIDs go to f2, r5 and s1 (functions 2, 3 and 4), r5's go to r4, r6 and r2, f1's go to r6 (1) and then r1 (2), and f2's go to r4 (1) and then r3 (2). r6's link to f1 has no End.X SID (`end_x: false`), so r6's only one, toward r5, is function 2.
- **The hosts steer their own traffic.** isisd builds no SR policy, so h1 and h2 send their `::22` addresses to each other over SID lists of their own, `ip -6 route ... encap seg6`. h1 to h2 is f1's End, r6's End.X to r5, then r3's End.DT6. h2 to h1 is r4's End, f1's End.X to r1, then r1's End.DT6. Their `::2` addresses take the ordinary routes.
- Each node makes the dummy `sr0` for its End and End.DT6 SIDs. Each isisd node also sets `ip sr tunsrc` to its loopback, which is the outer source of its backups.
- Every isisd link has `ti_lfa: node`, which falls back to the link's repair where node protection finds none.

## Scenarios

Measured on ospflab, 2026-11-30, isis4r at isis 6a87ede, FRR 10.7.1, with the host at a load of about 4 on 6 CPUs.

### locators

Every router, isisd and FRR, has a route in its kernel to every other router's locator. That includes s1's locator and the far corner of s1's grid (RFC 9352 section 5). Each isisd and each FRR has its own SIDs in its kernel, at the functions the start order gives. It passed in 50 s.

f2's locator is checked as uSID on f1 only. routescope knows a uSID End SID by FRR's name for it, `uN`. isisd writes the IANA registry's name, `End with NEXT-CSID`, so routescope reads f2's locator on an isisd router as not uSID. That is routescope's reading to change.

### sid-lists

The six SIDs of the hosts' two lists are in their kernels. A ping each way over the lists crosses End and End.X on both makes, and End.DT6 on isisd. A flow of five seconds over the lists loses nothing. A capture on f1 shows the SRH going out with Segments Left 1 to r6's End.X, and coming back from f2's side with Segments Left 0 to r1's End.DT6.

### repairs

The SRv6 backups isisd computes before any failure. Then `policy.ti_lfa` moves r1 to link protection, to off, and back to node.

| PLR | To | Mode | P, Q | SIDs |
| --- | --- | --- | --- | --- |
| r1 | r3, h2's subnet, r3's locator | node | f1, r4 apart | fc00:0:7:1::, fc00:0:6:2::, fc00:0:5:2::, fc00:0:4:1:: |
| r1 | r2 | node, link fallback | f1, r6 adjacent | fc00:0:7:1::, fc00:0:6:1:: |
| r1 | the grid's far corner | node | f1, r6 adjacent | fc00:0:7:1::, fc00:0:6:1:: |
| r1 | r3 | link | f1, r6 adjacent | fc00:0:7:1::, fc00:0:6:1:: |
| r3 | r2 | node, link fallback | f2, r4 adjacent | fc00:0:8:1::, fc00:0:4:1:: |
| r3 | h1's subnet | node | f2, r6 apart | fc00:0:8:1::, fc00:0:4:3::, fc00:0:5:3::, fc00:0:6:1:: |
| r2 | h1's subnet | node, link fallback | r6 | fc00:0:6:1:: |
| r2 | h2's subnet | node, link fallback | r4 | fc00:0:4:1:: |

- A node's End SID is left out before another of its SIDs (RFC 9855 7.2), so f1's End.X stands alone for f1. Each list ends in Q's End.DT6, `N:1::`.
- f2's End.X to r4, `fc00:0:8:1::`, is a uSID one (`End.X with NEXT-CSID`). It is named whole, as one SID of the list; compressing a list into containers is the design's step 9.
- r1 and r3 leave nothing unprotected. FRR computes no SRv6 backup, so f1 and f2 have none.

### failover

r2's end of the r1-r2 link goes down, so both ends lose carrier. h1 pings h2 on their `::2` addresses across the failure. The scenario checks that r1 converges on the path through f1, that the flow lost under 1 s, and that r1 has its backup again once the link is back. Since isis #178, isisd reads carrier and drops the adjacency at once, so the kernels are on their backups too briefly for a poll to see them; the scenario no longer asks.

On ospflab, 2026-12-04, at a load near 30 on 6 CPUs: isisd converged in 0.38 s, and with the link back r1 was on r2 again in 2.3 s.

One run before isis #178:

- r1's kernel forwarded on its backup 0.88 s after the link went down, out of eth2 with f1's End.X, r6's and r5's End.X, and r4's End.DT6. r2's kernel did the same 1.1 s after, with r6's End.DT6 for the replies.
- isisd converged on the path through f1, at metric 1040, in 9.4 s. With the link back, r1 was on r2 again in 1.6 s.
- The flow lost 1 packet of 999, with no outage of two packets in a row. The scenario holds it under 1 s; isisd's convergence alone would take 9 s.

Then all four scenarios passed twice more, each time on a fresh deploy, so the start order gave the same End.X SIDs each time. failover's last run: backup in 0.41 s, converged in 9.3 s, 2 packets of 1009 lost, the longest outage 10 ms.

## The catalog's SRv6 entries

Each SRv6 entry of the fault catalog (`ISIS::Fault`, isis `docs/protocol-testing.md`) was put in s1's own LSP through isis4r-sim's HTTP API, and cleared after. Each goes on a locator of its own, `fc00:f:N::/48`, where N is a count of the faults s1 has injected. routescope's `sim: fault` step does not pass `locator`, so a scenario cannot name the locator ahead. These were measured by hand through routescope's API, on r4 (isisd, s1's neighbour) and f2 (FRR 10.7.1), on 2026-11-30. A scenario waits for `sim: fault` to take `locator`.

| Entry | r4 (isisd) | f2 (FRR 10.7.1) |
| --- | --- | --- |
| `locator_size_invalid` | routes it from TLV 236; no locator | no route |
| `locator_algorithm_conflict` | routes it from TLV 236; no locator | routes it; a locator, End SID `End` |
| `end_sid_outside_locator` | a locator, no End SID | a locator, End SID `fc00:0:99:: End` |
| `end_x_sid_no_locator` | a locator, End SID `End` | a locator, End SID `End` |
| `sid_structure_twice` | a locator, no End SID | no route |
| `sid_structure_too_long` | a locator, no End SID | no route |
| `behavior_not_allowed` | a locator, no End SID | a locator, End SID `End.X` |
| `behavior_unknown` | a locator, no End SID | a locator, End SID `Unspec` |
| `anycast_and_node` | a locator, End SID `End` | a locator, End SID `End` |
| `x_flag_mismatch` | a locator, End SID `End` | a locator, End SID `End` |
| `fapm_in_locator` | a locator, End SID `End` | a locator, End SID `End` |

isisd's column agrees with isis's `docs/fault-matrix.md`. FRR 10.7.1's differs from the matrix's FRR 10.5.1 on `sid_structure_twice` and `sid_structure_too_long`: 10.5.1 routed both, and 10.7.1 has no route to either.

## What it does not check

- **The catalog's entries in a scenario**, until routescope's `sim: fault` passes `locator` (above).
- **`policy.srv6`**, a locator advertised or withdrawn while isisd runs. routescope's `isis:` step has no `policy.srv6` yet.
- **Compressed SID lists** (RFC 9800 6.2) and **flex-algo locators**: the design's steps 9 and 8.
- **IPv4 over SRv6**: IPv4 routes keep their MPLS backups (`docs/design/srv6.md`, "TI-LFA over SRv6").

## Running it

```sh
docker build -t isis4r --build-context datalink-socket=../datalink-socket --build-context bfd4r=../bfd4r .
docker pull quay.io/frrouting/frr:10.7.1
sudo containerlab deploy -t isis4r-srv6.clab.yml
```

Label routes need the `mpls_router` and `mpls_iptunnel` modules on the host. The lab takes about 35 s for its last routers to start. routescope finds the lab under `routescope/labs`, and runs its scenarios from the Scenarios panel.
