# TI-LFA

Topology Independent Loop-Free Alternate, RFC 9855: for a failure next
to this system, a repair path to each destination it cuts, computed
before the failure. The design is routescope's `docs/design/ti-lfa.md`.

**Status.** isisd computes the backups, shows them, and with
`forwarding: true` installs each IP backup in the kernel beside its
route: `ti_lfa: link` or `node` on a point-to-point interface, with
segment routing (`docs/isisd.md`), or set while it runs with
`policy.ti_lfa`. When the link loses carrier the kernel takes the
backups itself. Label routes, and a failure the link does not show
(BFD, the hold timer), switch when isisd converges, as before; switching
those sooner is the design's step 2c, measured in "Convergence" below,
which recommends other work first. Node protection falls back to the
link where nothing avoids the neighbour.

## In isisd

After each SPF run and its label table, `Spf::Backups` runs TI-LFA for
each adjacency on an interface with `ti_lfa: link`. Each route whose
next hops all go through that neighbour gets:

- **a backup**: the adjacency to the repair's first hop, and the labels
  to push, top first, as RFC 9855 section 7.1 has them. Each segment of
  the repair: a Node-SID as its index in the first hop's SRGB (RFC 8660
  section 2.10.1), or an Adj-SID's label. Then the route's own
  Prefix-SID, as its index in Q's SRGB ("computed according to the
  Segment Routing Global Block (SRGB) of Q", 7.1 rule 2), unless Q
  advertises the prefix itself, where the packet arrives as it would
  with the label popped. A route with no Prefix-SID has the repair's
  labels alone and goes on from Q as IP.
- **ECMP**, when another of its next hops is on another adjacency.
- **unprotected**, with TiLfa's reason, or `no_label` when an SRGB gives
  no label for an index.

With `ti_lfa: node` the failure is the neighbour, so the backups avoid
it. A route the node failure leaves unprotected takes the link
failure's backup where there is one, marked `fallback`, as FRR's
`node-protection link-fallback`. The neighbour's own prefixes always
fall back, since nothing avoids the node they are on (TiLfa's reason
`neighbor`). In the test's square, e behind b at 10 and behind d at 30,
e's node backup is d's Node-SID then d's Adj-SID to e, around b; b's own
prefix falls back to the link's `[20004, 22002]`.

Each backup in `show.routes` and `show.labels` also names its repair
path: `path`, the routers from this one to Q by hostname, a pseudonode
as `name.NN`, then `p` and `q`. In the square, e's node backup has
`path` `[a, c, d, e]`, `p` d and `q` e. routescope draws it on the map.

A Prefix-SID's label route backs up with its prefix's labels. isisd logs
the summary per interface when it changes, kind `ti_lfa`.

## In the kernel

With `forwarding: true`, each backup is a second IP route to the prefix,
beside the route, at the route's priority plus 100 (`Netlink::
BACKUP_OFFSET`): 121 for a Level 1 route at 21, 122 at Level 2. It leaves
on the backup's adjacency and pushes its labels with one encap, top
first, as `ip route ... encap mpls 20004/22002` writes them. A backup
whose labels or next hop change is replaced, one no longer computed is
withdrawn, and a flush at start takes both priorities.

isisd sets `ignore_routes_with_linkdown` for IPv4 and IPv6 on `all`,
`default` and each interface with `ti_lfa` (`Router::Host#ti_lfa`). Then
when a link loses carrier, the kernel passes over the routes on it and
takes each backup, with no daemon in the way. Measured on ospflab, Linux
7.0, a veth whose far end goes down: the backup was taken 8 to 75 ms
after, five runs, each check an `ip route get` of its own.

A label route has no metric and no backup in the kernel, so it stays on
the failed link until isisd converges. A failure that leaves carrier up
(BFD, the hold timer) reaches the IP routes the same way: isisd
converges at once and replaces them.

`test/interop/kernel_backup_test.rb` installs a route and its backup
through isisd's own adapter in network namespaces, takes the link down
from the far end, and checks the kernel took the backup, and the route
again when carrier is back. `rake interop` runs it.

`test/unit/spf/backups_test.rb` runs real routers on simulated wires: in
a triangle, a's backup to b leaves for c with `[20002]`, b's index in
c's SRGB; in a square, `[20004, 22002]`, a node segment to d in c's
SRGB, then b's index in d's.

## Convergence, measured for step 2c

Step 2c of the design is nexthop objects and a batched swap of label
routes, for a failure carrier does not show, built only if it saves
time over isisd's own convergence. Measured on ospflab, 2026-12-03,
Linux 7.0, 6 CPUs at a load of 5 to 9 from other work, isis at
67c93bb.

**The lab.** `test/bench/ti_lfa_convergence.rb`: the fault catalog's
`ti_lfa_pq_node` in network namespaces, isisd on every router, all
forwarding, hellos every second held 10 s. S protects its link to F
(`ti_lfa: link`); the repair to D is A then B's Node-SID. D advertises
N more /32s with Prefix-SIDs. A host behind S sends UDP to D every
millisecond, as IP and on S's label for D, and to D's last extra
prefix both ways; D counts what arrives. Four failures of S-F, five
runs each:

- **carrier**: F's end goes down, S loses carrier.
- **hold**: 100% loss both ways (netem), carrier up, the hold timer.
- **bfd**: the same, with `bfd: true` and bfdd4r on S and F (300 ms x 3).
- **bfd-carrier**: carrier loss, with BFD.

What each run lost, all of it, in ms, min to max of five:

| Failure | N | Detected | S rewritten after | IP lost | Labelled lost |
| --- | ---: | ---: | ---: | ---: | ---: |
| carrier | 0 | 9221 to 9955 | 4 to 55 | 0 to 5, then 3302 to 4198 in 3 runs | 9749 to 13503 |
| hold | 0 | 9390 to 9761 | 2 to 9 | 9391 to 9759 | 9391 to 9761 |
| bfd | 0 | 639 to 906 | 4 to 19 | 654 to 2527 | 654 to 2527 |
| bfd-carrier | 0 | 644 to 898 | 4 to 8 | 0 to 6, then 663 to 4686 in 3 runs | 818 to 5567 |
| bfd | 1000 | 702 to 861 | 153 to 214 | 881 to 7917 | 916 to 7983 |
| bfd-carrier | 1000 | 709 to 896 | 149 to 185 | 0 to 3, then 2226 to 3835 in 4 runs | 908 to 4814 |

"Detected" is S's adjacency going Down in its log, from the failure.
"S rewritten after" is from then to the last change in S's kernel
(`ip monitor`): about 7 route changes at N = 0, 3007 IP and 1003 label
routes at 1000. At N = 10000, two runs, not five: detected at 684 and
823, S rewritten 2969 and 3432 later (30007 IP and 10003 label route
changes), 4317 to 5014 lost. In the first lab S's isisd then missed its
hellos to A while it installed, and the lab did not come back; the
second ran ospflab out of memory, five isisd at about 200 MB each and
the bench at 650 MB, since bounded. N = 10000 is not run again there.

What it shows:

1. **isisd rewrites its own routes fast.** 2 to 55 ms after detection
   at N = 0, 149 to 214 ms at 1000, 3.0 and 3.4 s at 10000. Step 2c's batch
   would replace only the label part of that.
2. **Carrier loss is not detection.** isisd does not watch carrier (its
   transport treats ENETDOWN as a silent link), so the adjacency waits
   out the hold time. The kernel's IP backups switch in 0 to 6 ms;
   labelled traffic is lost for the hold time, 9.7 to 13.5 s here.
3. **The rest is a micro-loop, not S.** Once S converges it sends D's
   traffic to A, its new next hop. A still reaches D through S (S-F-D
   is 3, A-B-D 4), until A has S's new LSP and runs its SPF. Each loss
   ends when A's route to D changes: 2264 lost and A changed at 2266, 2527
   and 2528, 1255 and 1254 (bfd, N = 0). A lags S by up to 4.7 s, and in
   one run at 1000 the loss reached 7.9 s. The likely cause, read in the
   code and not yet traced in a log, is flooding: on a
   point-to-point circuit a new LSP flagged while an earlier one awaits
   its acknowledgement (PSNPs every 2 s) waits out
   minimumLSPTransmissionInterval, 5 s (`docs/design/lsp-flooding.md`).
   Option 2 is built since, and with it the micro-loop ends within a
   few hundred ms: see "LSP flooding option 2, built" below.
4. **The batch itself.** `test/bench/label_swap.rb` moves N label routes
   to a repair of two labels, as isisd's adapter sends them today (one
   message, one acknowledgement) and as one batch (acknowledgement on the
   last only); and N IP routes, replaced one by one, against one nexthop
   object deleted so each falls to its backup at metric 121. Five runs,
   ms:

   | N | Labels, one by one | Labels, batched | IP, one by one | IP, nexthop object deleted |
   | ---: | ---: | ---: | ---: | ---: |
   | 10 | 0.0 to 0.1 | 0.0 to 0.2 | 0.1 | 0.0 |
   | 1000 | 3.7 to 8.5 | 0.6 to 0.8 | 13.4 to 17.7 | 0.1 |
   | 10000 | 31.7 to 62.1 | 5.2 to 22.2 | 921 to 1715 | 0.9 to 1.1 |

   The kernel's part is small for labels even one by one. Most of isisd's
   150 ms at 1000 is its own work (SPF, the backups, building the
   messages), and at 10000 it is dominated by the IP routes.

**Recommendation: do not build step 2c as designed.** Swapping the
label routes to their repairs at detection saves at most S's own
rewrite, 2 to 55 ms on a small table and about 150 to 210 ms at 1000
prefixes, while S still converges at once and the micro-loop costs 0.4
to 7.9 s after it. Build instead, each its own pull request:

1. **Carrier loss takes the adjacency down at once**, from the
   transport's ENETDOWN or an rtnetlink link event. Labelled traffic on
   carrier loss then waits for isisd's rewrite, 2 to 214 ms here, not
   the hold time, with no new forwarding code; the micro-loop after it
   stays until 2 and 3 are built. **Built**, from the link event: see
   "Carrier loss, built" below.
2. **LSP flooding option 2** (`docs/design/lsp-flooding.md`): a new LSP
   goes at once. That shortens every micro-loop here from seconds to an
   SPF on the neighbour. **Built** (#179): see "LSP flooding option 2,
   built" below.
3. **Then a local convergence delay** at the PLR: on the failure of a
   protected adjacency, switch to the repairs at once and install the
   post-convergence routes only after a delay, so the neighbours
   converge first (the design's decision 2; RFC 8333, not read here).
   This is where 2c's pieces belong: for a failure carrier does not
   show, the label routes, and the IP routes, must move to their repairs
   at detection, and the batch and the nexthop object do that in under
   a millisecond at 1000 routes. Built without the delay, they would
   move traffic to the repair for the few ms before isisd converges
   anyway, which these runs show is not where the loss is.
4. **Batched netlink for isisd's own rewrite**, when tables of 10000
   matter: one by one, the IP routes alone take 0.9 to 1.7 s there, and
   isisd misses hellos while it installs.

Found on the way: isisd's raw socket on each interface takes every
frame (ETH_P_ALL, no filter), so each isisd on the path parsed the
test's traffic. With 2000 datagrams a second, S's, F's and D's isisd
used 20 to 27% of a CPU, against 2.6 to 4.5% with no traffic (10 s each).

### Carrier loss, built

Recommendation 1. isisd reads the kernel's link events (rtnetlink,
RTNLGRP_LINK, `Link::Carrier`, pure Ruby beside `Forwarding::Netlink`),
and `Router#step` reads them first each turn: an interface that stops
running (IFF_RUNNING clear: carrier lost, or set down) takes its
circuits' adjacencies Down at once with reason `carrier`
(`P2pCircuit#carrier_lost`, `LanCircuit#carrier_lost`), and its frames
are ignored until it runs again; carrier back, a hello goes at once and
the handshake runs again.

Not the transport's ENETDOWN: a raw socket's send fails with it only
when this end is set down. With the far end down, this end shows
NO-CARRIER and its sends succeed into nothing
(`test/interop/kernel_carrier_test.rb`, Linux 7.0). The transport still
answers a link that is down as a silent one; that was written so isisd
did not stop on ENETDOWN, not to wait out the hold time.

No delay before acting, to ride out a flap: the kernel's IP backups
switch at once on carrier loss (`ignore_routes_with_linkdown`), so a
delay in isisd would have its label routes disagree with the kernel's IP
routes for that long. Whether a hold-down is wanted on flapping links is
the owner's to decide; it would be a setting per interface, after this.

Measured again on ospflab, 2026-12-04, the same lab and load as above,
N = 0, five runs each:

| Failure | Detected, before | after | S rewritten after | IP lost | Labelled lost, before | after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| carrier | 9221 to 9955 | 7 to 84 | 4 to 59 | 0 to 25, then 177 to 2635 | 9749 to 13503 | 238 to 2700 |
| bfd-carrier | 644 to 898 | 22 to 122 | 4 to 5 | 0 to 10, then 6 to 2291 | 818 to 5567 | 49 to 2372 |
| bfd-carrier, again | | 77 to 161 | 2 to 4 | 5107 to 8089 | | 5183 to 8233 |

Each figure leaves out one run of the two bfd-carrier sets, below. On
carrier loss the hold time is gone from the loss, and S's label route
moves with its IP routes: what labelled traffic still loses is the
micro-loop, ending when A's route to D changes (A moved at 259 to 2705
ms; 746 to 8234 in the bfd-carrier sets). The second bfd-carrier set ran
with the host busier, and its micro-loops were longer; that is
recommendation 2's to shorten.

**One run in each bfd-carrier set lost 15 to 16 s**: A's isisd sent no
hello for about 10 s during the micro-loop, so B and then S expired A,
and S's repair through A went with it. A had no carrier event; its
interfaces never went down. The likely cause, not traced, is the raw
socket above: in the loop between S and A each datagram crosses A's
interfaces until its TTL runs out, and A's isisd parses every one. A
filter on the socket (IS-IS frames only) is its own pull request.

### LSP flooding option 2, built

Recommendation 2, #179: on a point-to-point circuit a new LSP goes
0.1 s after it is flagged, not after minimumLSPTransmissionInterval;
and `Router#step` reads at most 256 frames from each interface before
it runs the timers, so traffic on a link no longer holds back hellos,
retransmissions or that 0.1 s (`docs/design/lsp-flooding.md`).

Measured on ospflab, 2026-12-04, the same lab, five runs per set:
#179 as merged (c705f9a) against master just before it (3fc5dfb, with
carrier loss built), the two builds alternating set by set, each set
started at a 1 and 5 minute load under 3 on 6 CPUs. All each run
lost, in seconds, min to max, and the runs in which some other
adjacency went down ("flaps"):

| Failure | N | Before, IP lost | labelled lost | flaps | After, IP lost | labelled lost | flaps |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| carrier | 0 | 11.10 to 21.02 | 11.36 to 21.18 | 5 of 5 | 0.10 to 0.26 | 0.12 to 0.32 | 0 |
| hold | 0 | 9.81 to 13.73 | 9.81 to 13.73 | 0 | 9.33 to 9.93 | 9.32 to 9.93 | 0 |
| bfd | 0 | 0.73 to 15.98 | 0.73 to 15.98 | 2 of 5 | 0.83 to 1.26 | 0.83 to 1.26 | 0 |
| bfd-carrier | 0 | 0.01 to 8.83 | 0.05 to 8.90 | 0 | 0.10 to 0.17 | 0.19 to 0.44 | 0 |
| bfd | 1000 | 0.92 to 1.11 | 0.94 to 1.11 | 0 | 0.95 to 1.27 | 0.94 to 1.27 | 0 |
| bfd-carrier | 1000 | 0.00 to 21.69 | 0.29 to 21.81 | 2 of 5 | 0.12 to 0.27 | 0.30 to 0.43 | 0 |

Before, 9 runs of 30 had another adjacency go down, and each of those
lost 10 to 22 s; after, none of 30 did. These runs kept no logs. In
an earlier run of master with `KEEP=1` (bfd-carrier, 2026-12-04), A
logged nothing for 11.5 s after it stored S's new LSP, no SPF and no
hello, until B and S expired it: the starvation `Router#step` now
bounds, which is the likely cause of every flap here, not traced in
each. Without a flap, before, a micro-loop still lasted up to 8.8 s,
the 5 s wait above. After, on carrier loss everything is back within
0.44 s, detection included. With BFD alone after is behind at the top,
by 0.37 s with no extra prefixes and 0.16 s at 1000, which is more
than the 0.1 s at S, and not traced.
The hold time still costs what it did: the hold set is detection.

So what is left on these failures is detection where carrier does not
show it, and the micro-loop's few hundred ms; recommendation 3 is
where that goes next.

**Running it.** Root, iproute2, tc, the MPLS modules, and bfd4r and
datalink-socket beside the checkout; on ospflab under
`~/routescope/tools/vm-lock shared`:

```sh
sudo env "PATH=$PATH" RUBYLIB=$HOME/datalink-socket/lib:$HOME/bfd4r \
  ruby -Ilib -Itest test/bench/ti_lfa_convergence.rb 0 5
sudo env "PATH=$PATH" RUBYLIB=$HOME/datalink-socket/lib:$HOME/bfd4r \
  ruby -Ilib -Itest test/bench/ti_lfa_convergence.rb 1000 5 bfd,bfd-carrier
sudo env "PATH=$PATH" RUBYLIB=$HOME/datalink-socket/lib:$HOME/bfd4r \
  ruby -Ilib test/bench/label_swap.rb 10,1000,10000 5
```

The first prints a JSON line per run, each flow's gaps as [ms after the
failure, ms lost], then the summary; `KEEP=1` keeps the daemons' logs.
Neither runs in the suite.

## The graph

`Spf::Graph` is one level's topology, read from the LSP database as
`Spf::Calculation` reads it, but kept whole for calculations it does not
make:

- a shortest path tree rooted at any node, forward, or backward toward
  it (`tree(root, reverse: true)`);
- with a link or a node removed (`failure:`);
- with every equal-cost parent, unpruned;
- the nodes no equal-cost path of a tree takes through a failure
  (`avoiding`): P-space for a forward tree, Q-space for a backward one
  (RFC 9855 section 2.1).

A link counts when both ends report it (7.2.8.2), each direction at its
own metric, and an overloaded node is never transit (7.2.8.1). It also
keeps each system's Node-SID and each adjacency's Adj-SID, a LAN's
included, which a repair list needs.

## The repair

`Spf::TiLfa.new(graph, root:)`. A failure is a link to a neighbour
(`link(n)`) or the neighbour itself (`node(n)`). `protect(failure)`
answers, for each destination whose primary first hops include the
neighbour:

- **`Ecmp`**: another primary first hop survives; no repair list.
- **`Repair`**: the first hop the packet leaves for, and its segments,
  each a Node-SID or an Adj-SID, along the post-convergence path, SPT
  without the failure (section 3).
- **`Unprotected`**, with why: `no_path`, the failure cuts it off;
  `no_sid`, a segment's system or adjacency has no SID; `too_deep`, more
  than the 30 labels Linux takes; `neighbor`, node protection of the
  neighbour's own address.

The repair, as section 5 lists its forms:

| Case | When | Segments |
| --- | --- | --- |
| `neighbor` (5.1) | the path's first hop is in its own P-space and in Q(D, X) | none |
| `pq_node` (5.2) | a later node of the path is in both | Node-SID of it |
| `p_and_q_adjacent` (5.3) | P, the last of the path in P-space, is followed by Q, the first in Q(D, X) | Node-SID(P), Adj-SID(P-Q) |
| `p_and_q_apart` (5.4) | Q is further on | Node-SID(P), then the Adj-SIDs from P to Q |

The first node of the path in both spaces is taken, so a repair is as
short as these forms allow. When P is the first hop, its Node-SID is
left out: the packet goes there directly. P-space is the first hop's own,
since section 4.1 excludes "neighbors that are not on the
post-convergence path". A pseudonode is never P or Q; across a LAN, the
Adj-SID is the LAN-Adj-SID of the system past it. A shorter list for 5.4
than its Adj-SIDs is left for later.

## Tests

`test/unit/spf/ti_lfa_test.rb`:

- RFC 9855's Figure 1, node N1, gives the RFC's answer, <Node-SID(R1),
  Adj-SID(R1-R2), Adj-SID(R2-R3)> through N2.
- Figure 2, node R3, gives [adj-sid(R7-R8), adj-sid(R8-R4)] toward R7.
- One graph per case, and for each reason.
- **The property.** On 300 random topologies, some links with a
  different metric each way, from one root, for each neighbour as a link
  and as a node: each repair is forwarded hop by hop through every
  router's tables from before the failure, along every equal-cost path.
  It must reach the destination and never cross the failure. With every
  SID present, every destination still reachable must be protected:
  topology independent.

`test/unit/spf/graph_test.rb` reads the graph from the LSPs the simulator
generates for an SR grid, and protects the grid from one of its routers.

## On real routers, against FRR

`test/interop/frr_ti_lfa_test.rb` runs the fault catalog's topologies
(`docs/protocol-testing.md`) on real routers: a network namespace per
system, a veth pair per link, isisd at every system, and the PLR either
isisd or FRR's isisd (`test/support/topology_lab.rb`). It reads each
repair as the routers forward it: from the first hop, a label in a
router's SRGB is a Node-SID, any other that router's Adj-SID. It reads
only once every adjacency is up and the PLR holds every system's latest
LSP; on real routers an LSP took 5 s to cross a line of them, and an
earlier read gave other answers.

isisd gives the RFC's repair for every entry, then the destination's
Prefix-SID in Q's SRGB unless Q is the destination (7.1). The 31-label
repair is too deep, so isisd falls back to the link's: through A0, then
D's label, `fallback`.

FRR 10.5.1 delivers each packet, by another route through the labels:

| Entry | FRR 10.5.1 pushes, read as segments | RFC 9855 |
| --- | --- | --- |
| `ti_lfa_neighbor` | Node-SID(D), via N | the same |
| `ti_lfa_pq_node` | Node-SID(B), Adj-SID(B-D) | Node-SID(B), D's Prefix-SID in B's SRGB |
| `ti_lfa_p_and_q_adjacent` | Node-SID(B), Adj-SID(B-D) | the same |
| `ti_lfa_figure_1` | Node-SID(R1), Adj-SID(R1-R2), Adj-SID(R2-R3), Adj-SID(R3-D) | the same, then D's Prefix-SID in R3's SRGB in place of Adj-SID(R3-D) |
| `ti_lfa_figure_2` | Node-SID(R7), Adj-SID(R7-R8), Adj-SID(R8-R4), Adj-SID(R4-R5), Adj-SID(R5-D) | Adj-SID(R7-R8), Adj-SID(R8-R4), D's Prefix-SID in R4's SRGB |
| `ti_lfa_no_path`, `ti_lfa_ecmp`, `ti_lfa_overload` | no backup | unprotected, or ECMP |
| `ti_lfa_too_deep` | 32 labels: Node-SID(A0), 30 Adj-SIDs, Adj-SID(A30-D) | past the kernel's 30 labels |

So FRR ends a repair with Adj-SIDs all the way to the destination, where
7.1 asks the destination's Prefix-SID in Q's SRGB, and on Figure 2
pushes its first hop's own Node-SID. The test holds FRR to this table on
10.5.1 and skips FRR on another version. `ti_lfa_one_way` stays a unit
test: two real routers report a link both ways or neither.

`sudo env "PATH=$PATH" ISIS_FRR=1 rake interop_ti_lfa` runs it, apart
from `rake interop`, and so does `rake fault_matrix` in CI's `interop
(TI-LFA)` job (`docs/fault-matrix.md`). It took
8.6 minutes here with both halves, and CI's FRR job from under 4
minutes to 9 to 11 while it ran there (2026-11-22).

## Packets at the PLR

`test/interop/kernel_ti_lfa_test.rb` sends the fault catalog's packets
(`docs/protocol-testing.md`, "Packets at the PLR") at a real PLR during a
repair. The topology is `ti_lfa_pq_node`, isisd everywhere. S installs
its routes, label routes and backups in the kernel, and a host H sits
behind S. S's isisd is stopped (SIGSTOP) before the link to F loses
carrier. So what follows is the kernel's alone, as in the first
milliseconds of a failure, before isisd reconverges. A, the repair's
first hop, and H capture what comes of each. Measured on Linux 7.0:

| Packet | During the repair |
| --- | --- |
| `packet_ip` | reaches A with B's label in A's SRGB, then D's in B's: the repair and 7.1's last label, TTL 63 |
| `packet_prefix_sid` | dropped: its label route still leaves on the failed link |
| `packet_ip_ttl_1` | ICMP time exceeded back to H |
| `packet_mpls_ttl_1` | dropped, with no ICMP |
| `packet_unknown_label` | dropped |
| `packet_adj_sid` | dropped: the Adj-SID's label route leaves on the failed link |

`packet_prefix_sid` is a gap. RFC 9855 6.1 keeps the node segment and
pushes the repair, but a label route has no backup in the kernel: it
switches only when isisd replaces it, after it reconverges. The test
names the gap, and fails when the packet takes the repair, so the day
it closes is seen. `packet_adj_sid` is as decided: isisd does not
protect Adj-SIDs, which RFC 9855 6.2 asks only "for which protection
was enabled".

`rake fault_matrix` runs it, in CI's `interop (TI-LFA)` job, which
loads the MPLS modules; `rake interop` leaves it out. It took 33 s here.
With FRR's isisd as the PLR it runs again: FRR 10.5.1 installs no
backup in the kernel, so every packet is lost, an IP one with ICMP
destination unreachable back to H (`docs/fault-matrix.md`).

## Behaviours

isis4r-sim runs the fault catalog's behaviours (`docs/protocol-testing.md`,
"Behaviours"): a flapping adjacency, a stale LSP and a moved SRGB, each
with what the RFC expects of the PLR. `test/unit/sim/behaviour_test.rb`
runs each against a PLR on the manual clock.

## In a lab

`routescope/labs/isis4r-tilfa` runs TI-LFA in routescope: six isisd and
one FRR 10.7.1 in a ring with a chord, and an isis4r-sim behind r3. Its
scenarios check r1's node repair with P and Q apart (RFC 9855 5.4), r2's
link repair, FRR's repair, a failover with flows, the catalog's SR
entries from the simulator, and its behaviours. Its `ABOUT.md` holds
what each measured. `test/scenario/isis4r_tilfa_lab_test.rb` computes
the repairs from the lab's own files.
