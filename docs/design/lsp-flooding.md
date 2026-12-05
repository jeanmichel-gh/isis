# When isisd sends an LSP on a point-to-point circuit

Status: approved by the owner 2026-11-22: option 1, for the beta, built
in #127. Option 2 chosen by the owner 2026-12-04, after TI-LFA step 2c's
measurement, and built. "Decisions" at the end records the answers.

## The problem

`docs/design/lsp-generation.md` gave isisd a backoff, so a change to its
own LSP goes out within a second or two. Re-measuring bfd-lab (isis
#116) found a second hold, this one in flooding. In one run, r1
generated its LSP for a link loss at 07:16:46.47, 0.6 s after BFD went
Down. r3 stored it at 49.69, 3.2 s later. r2's LSP for the same loss,
generated at 46.48, reached r3 at 49.50. Each came about 5 s after r3
received the version before it. bfd-lab's `ABOUT.md` keeps the runs.

This document says what isisd does today, what the standard says, what
FRR does, measured, and the options.

## What isisd does today

From `lib/isis/database/update_process.rb` at c2b17fd.

**The flags.** Each LSP entry has an SRM set and an SSN set, holding
circuit names (RFC 1142 7.3.15). `set_srm(entry)` adds the circuit to
SRM and calls `schedule_srm(0)`.

**One timer per circuit.**

```ruby
def schedule_srm(delay)
  @srm_timer ||= @scheduler.after(delay) { send_srm_lsps }
end
```

When it fires, `send_srm_lsps` sends every LSP with SRM set on the
circuit. On a point-to-point circuit SRM stays set until a PSNP or CSNP
clears it, and if anything was sent, the timer is set again for
`@lsp_transmission_interval`: `MINIMUM_LSP_TRANSMISSION_INTERVAL`, 5 s,
in `p2p_circuit.rb`. On a LAN one LSP goes per tick, its SRM cleared,
every `MINIMUM_BROADCAST_LSP_TRANSMISSION_INTERVAL`, 33 ms.

So on a point-to-point circuit:

1. **A new LSP waits for the timer already running.** `||=` keeps the
   timer that was set 5 s after the last send. The new LSP's own
   `schedule_srm(0)` does nothing. It goes when that timer fires: from
   0 to 5 s later.
2. **An acknowledgement does not stop the timer.** A PSNP clears SRM,
   but the timer still runs to its end, finds nothing, and stops. A new
   LSP in that window still waits for it.
3. **It holds every LSP that floods through this system**, not only its
   own. The hold adds up hop by hop.

`lsp_transmission_interval` is a keyword of `P2pCircuit` and
`LanCircuit`. It is not an interface key in `isisd.yml`
(`Router::INTERFACE_KEYS`).

## What the standard says

**What could not be checked.** ISO/IEC 10589:2002 is not available
here. The clause numbers below are RFC 1142's, the 1990
republication. They do not convert to the 2002 numbering.

**Read in RFC 1142** (`specs/rfc/rfc1142.txt` in routescope),
2026-11-22:

- 7.3.15: "On broadcast circuits SRMflag is cleared as soon as the LSP
  has been transmitted, but on non-broadcast circuits SRMflag is only
  cleared on reception of a Link State PDU or Sequence Numbers PDU".
- 7.3.15.5, "Action on expiration of Minimum LSP Transmission
  Interval": "An IS shall perform the following actions every
  minimumLSPTransmissionInterval seconds with jitter applied as
  described in 10.1. a) For all Point to Point circuits C transmit all
  LSPs that have SRMflag set on circuit C, but do not clear the
  SRMflag." Then: "The interval between two consecutive transmissions
  of the same LSP shall be at least minimumLSPTransmissionInterval.
  Clearly, this can only be achieved precisely by keeping a separate
  timer for each LSP. This would be an unwarranted overhead. Any
  technique which ensures the interval will be between
  minimumLSPTransmissionInterval and 2 * minimumLSPTransmissionInterval
  is acceptable."
- 7.3.21: "minimumLSPTransmissionInterval This is the amount of time an
  Intermediate system shall wait before further propagating another
  Link State PDU from the same source system." It adds that a value
  greater than minimumLSPGenerationInterval "makes no sense".
- The annex: `minimumLSPTransmissionInterval-Default INTEGER ::= 5`,
  `MinimumLSPTransmissionInterval-Permitted ::= INTEGER(5..30)`, and the
  attribute's behaviour: "Minimum interval, in seconds, between
  re-transmissions of an LSP". `partialSNPInterval-Default INTEGER ::=
  2`.
- 7.3.17: on point-to-point links each LSP received is acknowledged by
  a PSNP.

Read literally, 7.3.15.5 sends LSPs only on the timer, so a new LSP
could wait up to 5 s. Its own reason, and the annex, speak of
**re-transmissions** of **the same** LSP. 7.3.21's wording, "another
Link State PDU from the same source system", reads as a limit per
source. The two readings differ for a new version of an LSP. The text
here does not settle which one the 2002 edition keeps.

**Read in RFC 9681** (IS-IS fast flooding), 2026-11-22. Section 3 quotes
[ISO10589]'s minimumLSPTransmissionInterval text, "A reasonable value
is 5 s", and says "Convergence targets at the time were on the order of
seconds, and the specified timer values reflect that". Section 5.1
asks receivers to acknowledge sooner: "the receiver SHOULD use a
partialSNPInterval smaller than the one defined in [ISO10589]", with
200 ms as "a reasonable value". Section 5.2: a lost PSNP "results in
needless retransmissions that further delay transmission of other LSPs
that are yet to be transmitted". It defines no rule for when a new
version is first sent.

## What FRR does

**Measured** on ospflab, 2026-11-22, isisd (with the backoff) against
FRR 10.5.1, one point-to-point link, through `test/support/frr_lab.rb`
with `debug isis update-packets` on FRR. FRR's `lsp-gen-interval` was
1 s. Two changes 1.5 s apart each way, one run. From isisd's debug log
and FRR's log, UTC:

| Direction | First LSP sent | Its PSNP back | Second LSP made | Second LSP sent |
| --- | --- | --- | --- | --- |
| isisd to FRR | 17:20:40.665 | 40.886 | 42.195 | 45.667 |
| FRR to isisd | 17:20:54.3, stored by isisd at 54.346 | 54.523 | about 56.0 | stored by isisd at 56.003 |

isisd's lines:

```
17:20:40.612Z info  0000.0000.0001.00-00 sequence 0x00000003 generated: LSP Database Overload bit set (RFC 1142 7.3.19.1)
17:20:40.665Z veth0 > L1 LSP 0000.0000.0001.00-00, sequence 0x00000003, lifetime 1199, checksum 0x539d, IS type 1, OL, 6 TLVs
17:20:40.886Z veth0 < L1 PSNP from 0000.0000.0002.00, 1 TLVs
17:20:42.195Z info  0000.0000.0001.00-00 sequence 0x00000004 generated: LSP Database Overload bit cleared (RFC 1142 7.3.19.1)
17:20:45.667Z veth0 > L1 LSP 0000.0000.0001.00-00, sequence 0x00000004, lifetime 1196, checksum 0x4da6, IS type 1, 6 TLVs
17:20:54.346Z info  veth0 LSP 0000.0000.0002.00-00 sequence 0x00000006 stored: newer than 0x00000005 (RFC 1142 7.3.15.1 e 1)
17:20:56.003Z info  veth0 LSP 0000.0000.0002.00-00 sequence 0x00000007 stored: newer than 0x00000006 (RFC 1142 7.3.15.1 e 1)
```

So isisd held its second LSP 3.5 s, to exactly 5.0 s after the first
send, though FRR had acknowledged the first 0.2 s after it went. FRR
sent its second at once.

**What the source says**, read to explain the measurement.
`isisd/isis_tx_queue.c` at tag `frr-10.5.1`: each circuit has a queue
with one entry per LSP. `_isis_tx_queue_add` cancels that entry's timer
and schedules a send at 0 (`event_add_event(..., 0, &e->retry)`). The
send sets the entry's own retry timer to 5 s. `_isis_tx_queue_del`, on
acknowledgement, cancels it. So FRR keeps a timer per LSP, the
"separate timer for each LSP" 7.3.15.5 calls precise.

## The options

Each keeps the update process's methods ones a test can replace or
drive (CLAUDE.md, "Autonomous operation and testing controls"), and
each keeps `lsp_transmission_interval` as the retransmission interval.
None changes a LAN circuit, where the wait is 33 ms per LSP.

### Option 0: leave it

- No change. A new LSP waits up to 5 s on each point-to-point hop.
- A reading of 7.3.15.5's first sentence supports it.

### Option 1: stop the timer when nothing is flagged

When a PSNP or CSNP clears the last SRM on a circuit, cancel the
timer. A new LSP then finds no timer and goes at once.

- Small. Fixes the measured case, where the ack came 0.2 s after the
  send.
- A new LSP that comes before the ack still waits.

### Option 2: a new LSP goes at once, and each LSP keeps its last send

`set_srm` sends that one LSP at once, and records when it was sent, per
circuit. The circuit timer still ticks every 5 s while anything is
flagged. A tick sends only the flagged LSPs whose last send on that
circuit is 5 s or more ago.

- A new version is never held. Each LSP is retransmitted between 5 and
  10 s after its last send, the window 7.3.15.5 calls acceptable.
- One timer per circuit, as today, plus a time per LSP and circuit.
- Reads "the same LSP" as the same LSP and sequence; a new version is
  not a retransmission. That is the annex's reading. It is not 7.3.21's
  "another Link State PDU from the same source system".

### Option 3: a timer per LSP, as FRR does

Each flagged LSP has its own retransmission timer on each circuit,
started when it is sent and cancelled when it is acknowledged.

- Retransmissions at exactly 5 s. What FRR 10.5.1 does.
- The most timers: one per LSP per circuit while flagged. 7.3.15.5
  calls it "an unwarranted overhead". On the manual clock it is many
  scheduled callbacks for a large database.

### Option 4: a shorter interval

Make `lsp_transmission_interval` an interface key and set it lower.

- No code beyond the key. The hold shrinks but stays.
- Below RFC 1142's permitted 5 s.

### Also worth doing, whichever option

- **Acknowledge sooner.** isisd sent its PSNPs 0.18 and 0.52 s after
  receipt in the run above. RFC 9681 5.1 suggests 200 ms. Not measured
  as a cause here: FRR's acks came in 0.2 s.
- **Jitter** on the retransmission timer, as 7.3.15.5 asks ("with
  jitter applied as described in 10.1"). Not applied today.

## Recommendation

Option 2, with option 1 in it.

- A new LSP, isisd's own or one it floods, goes on each
  point-to-point circuit at once. The hold no longer adds up hop by
  hop.
- Retransmission keeps RFC 1142's interval, and stays within the
  window 7.3.15.5 allows, on one timer per circuit.
- When the last flag clears, the timer stops.

This changes the default, unlike the LSP generation backoff. The
retransmission interval is RFC 1142's, and a new version going at once
is the annex's reading and FRR's behaviour. A test that wants today's
hold replaces `send_srm_lsps` or `set_srm` on one circuit's update
process.

## Work, as approved (option 1)

1. `UpdateProcess`: when the last SRM flag on a point-to-point circuit
   clears, cancel the timer. Tests on the manual clock: a new LSP after
   the acknowledgement goes at once; one before it still waits for the
   timer; an unacknowledged LSP is still sent again at 5 s; a LAN
   circuit is unchanged.
2. The measurement above, run again against FRR.

## As built

Option 1 is #127: `UpdateProcess#clear_srm` stops the timer once nothing
on a point-to-point circuit is flagged. Measured against FRR 10.5.1 with
the script above, 2026-11-22, one run at a load average of 58 on 6 CPUs:
the second LSP went 27 ms after it was made, where it waited 3.5 s.

Option 2, 2026-12-04, chosen by the owner after the TI-LFA step 2c
measurement (#177, `docs/ti-lfa.md`, "Convergence, measured for step
2c"): the point of local repair converged in milliseconds, but traffic
was lost for up to 4.7 s while the next router learnt of the failure,
and part of that was this hold, at each hop.

- `UpdateProcess#set_srm`, on a point-to-point circuit, schedules
  `send_srm_lsps` after `FLOOD_HOLD`, 0.1 s, in an event of its own
  (`@srm_now`), so LSPs flagged within the hold go together, whether
  or not the retransmission timer runs. Why a hold, and not 0, is
  below.
- `send_srm_lsps` sends only what is due: a flagged LSP not yet sent on
  the circuit at its sequence, or one whose last send there was
  `lsp_transmission_interval` ago or more. The last send is kept per
  LSP on the circuit, with its sequence and whether it was a purge;
  `clear_srm` forgets it. A new version, or a purge of a sequence
  already sent, is due at once. The same version flagged again, as a
  CSNP that crossed it does, waits for the tick. So does one the
  neighbour dropped because its side of the adjacency was not yet Up
  (7.3.15.1 a): found 2026-12-04 in `frr_ti_lfa_test`'s pq_node, B
  without D's LSP for about 4 s, in 3 runs of 52 on ospflab. A hello
  sent at once on coming Up cured it (0 of 50, #183), and was reverted:
  with it, `frr_srv6_ti_lfa_test`'s ti_lfa_too_deep, a hub with 33
  neighbours, settled in 17 to 25 s in 10 runs of 14 on 4 CPUs, took
  111 to 151 s in 3 and failed in 1, against 18 to 27 s in 14 of 14
  without it; in CI both its tests failed twice in a row. The likely
  mechanism, read in the hub's log and not measured: without the hello
  the side that came Up first lost its first LSPs and resent them 5 s
  later, which spread each adjacency's first exchange; with it, all 33
  went at once, and the hub's hellos waited behind the LSPs it read
  until its neighbours expired. A cure for the 4 s that keeps the hub
  settling is open.
- The tick is one timer per circuit, set while anything is flagged; it
  still stops when nothing is (option 1). As first built it ran every
  `lsp_transmission_interval`, so a retransmission came 5 to 10 s after
  the send before it. Rebased on master's jitter (390ca36, 2026-12-04),
  it runs when the earliest last send is an interval old, plus
  `retransmission_wait`'s jitter, which lengthens it by up to a quarter:
  5 to 6.25 s, as master has it, inside the window 7.3.15.5 allows.
- A LAN is unchanged: its path is `send_srm_lsps_broadcast`, the code
  it had.
- No flag. A test that wants the old hold replaces `set_srm` on one
  circuit's update process.

Tests: `test/unit/database/update_process_test.rb` on the manual clock
(a new LSP while the timer runs goes at once; an unacknowledged one
goes again an interval after its last send; an acknowledged one does
not; the same version flagged again waits; the timer stops; a LAN is
unchanged), each shown failing with the fix broken. And
`test/scenario/p2p_flooding_test.rb`, three systems in a line: A
changes twice 1.05 s apart, the first version unacknowledged on both
hops when the second is made. The second reaches C 0.19 s after A made
it, two holds; with the update process of master, 3.95 s.

**Why a 0.1 s hold, found in CI, 2026-12-04.** As first built, `set_srm`
sent at 0. CI's `interop (TI-LFA)` job then failed on
`ti_lfa_too_deep` over SRv6 (`test/interop/frr_srv6_ti_lfa_test.rb`,
run 47257956044): its hub F, linked to 33 systems, never had its
adjacencies all Up in 240 s. Its log shows them timing out, "holding
time of 10 s expired without a hello", and the sampler found it busy
inside `receive_lsp`, re-encoding received LSPs to check their
checksum. On master F had all 33 Up within seconds and then waited
idle. The job had passed on every run of master and of the branches
since 2026-11-30.

The mechanism, measured on simulated time on the same graph
(`ti_lfa_too_deep`'s links, 35 systems, hellos every 1 s): when F and
a neighbour both receive a new LSP at about the same time, each floods
it to the other. Under the old hold one of the two was still waiting
on its timer when the other's copy arrived, which acknowledged it, so
only one copy crossed. Sent at 0, both cross. Receipts of an LSP equal
to the one held, at F:

| Update process | Duplicates at F | Duplicates, all systems | Stable from |
| --- | --- | --- | --- |
| master | 97 | 3105 | 35.0 s |
| option 2, sent at 0 | 158 | 4039 | 30.0 s |
| option 2, sent after 0.1 s | 97 | 3136 | 30.2 s |
| option 2, sent after 0.5 s | 97 | 3136 | 31.0 s |

So 0.1 s gives master's duplicates back and keeps the faster
convergence. On ospflab, at load 24 to 66 on 6 CPUs, the test failed
the same way on master and on the branch, so it could not tell them
apart there (CLAUDE.md records ti_lfa_too_deep losing its adjacencies
on this machine under load). The hold is a measured choice, not a
clause: RFC 1142 gives no delay before a first send.

**Why the hold made TI-LFA's convergence worse, and the fix in
`Router#step`, 2026-12-04.** The TI-LFA bench (`test/bench/ti_lfa_convergence.rb`)
on ospflab, step 2c's session, #179 at bcde1db against master at
0020ff6, 5 runs each: with BFD and no extra prefixes A's traffic was lost
3.4 to 5.3 s against master's 0.64 to 0.91, and with BFD and carrier loss
at 1000 prefixes 0.85 to 8.4 s against 0.07 to 0.21. S rewrote its routes
within milliseconds on both; A took the repair path seconds later, so
the micro-loop between them lasted longer.

The cause was not in the update process. With isisd at debug
(`ISISD_DEBUG=1`, `test/support/topology_lab.rb`), S generated its new
LSP 2 ms after BFD went Down and sent it to A 3.0 s later. In between,
S logged "not IS-IS LLC, ignored" on toA about 200 000 times: the
repair had moved the bench's 4000 datagrams a second onto that link, and
the raw socket takes every frame on it. `Router#step` read frames until
none was waiting, which with traffic on the link is never, so
`run_due` did not run and the 0.1 s hold timer waited for a pause in the
traffic. On master `set_srm` started a timer due at once, which ran on the
next turn, before the traffic reached toA; but master's hellos and
retransmissions starve the same way, which is why it flaps too.

So `Router#step` now reads each interface for at most
`Router::FRAMES_PER_TURN`, 256 frames, then the next, then lets the timers
run. As first built it gave each interface a share of the wait instead,
0.05 s over the interfaces; on ti_lfa_too_deep's hub, 34 interfaces, that
was 1.5 ms each, less than an LSP takes to read, and every turn also
polls each empty interface for about a millisecond, so F read the same
frames in many more turns and lost its adjacencies (below). A count of
frames binds only under a stream of traffic.
`test_traffic_on_a_link_does_not_hold_the_timers_back` in
`test/unit/router_test.rb` holds it: an IPv4 frame every millisecond for
3 s on A's link, and A's new LSP must reach B within 0.5 s. Without the
fix B does not get it until the traffic stops.

That bound was per interface, and a hub has many. On ospflab with 4 CPUs
(2026-12-05), ti_lfa_too_deep's F read toS, toD, toA0 to toA12 in one
turn of over 10 s while the area synchronised, each interface's 256
frames taking up to a second; it sent no hello in that time, its 33
neighbours dropped it together, and their new LSPs began the next storm:
F at 0 of 33 at 60 s in 4 of 20 runs, 2 never settling. So `step` now
ends the turn once it has gone on for `Router::TURN_BUDGET`, 0.5 s, and
the timers run. `test_a_hub_with_every_link_busy_keeps_its_adjacencies`
holds that: three spokes, every link busy for 20 s at 4 ms a frame, and
no adjacency may leave Up; with one interface after the other a turn
takes 3 s, the spokes' holding time, and they drop the hub.

A budget alone moves the wait; it does not end it. Read in rounds,
`Router::FRAMES_PER_ROUND`, 16 frames, from each interface in turn
within the budget, 20 of 20 runs settled on ospflab with isisd as S;
but in CI with FRR as S (2026-12-05) F held 13 of 33 Up after 240 s.
A hello waited behind a few hundred LSPs on its link, longer than its
holding time, and F, still sending hellos, took down neighbours that
kept it Up. And on master, with the timers run first in a turn, 20 of
F's holding timers expired in one millisecond after a long turn, the
hellos that would have kept them still in the sockets. So `step` reads
each socket first, up to `FRAMES_PER_TURN` frames, handles a hello as
it reads it and keeps the rest, in order, for the rounds; the timers
run once, at the end. Measured on ospflab with 2 CPUs and FRR as S, 8
runs each: master settled in 21 to 28 s with 1 collapse (547 of F's
adjacencies going Down); hellos first, 8 of 8 in 30 to 34 s, F Down
once. It is slower when all goes well, since each router calculates
after every half second of work, about 800 SPF runs to master's 500 to
650. `test_a_hello_is_not_left_behind_the_lsps_on_its_link` holds it:
300 LSPs at 20 ms each ahead of B's hellos, and A must keep B Up.

Measured again on ospflab with the bench, with the share of the wait,
2026-12-04, load 1.6 to 4.9 on
6 CPUs, each build 5 runs per set, the two builds minutes apart; lost
traffic in seconds, min to max:

| Set | #179 with the fix | master 0020ff6 |
| --- | --- | --- |
| BFD, no extra prefixes | 0.81 to 1.05, 0 flaps | 0.64 to 13.4; one run with other adjacencies flapping |
| BFD, 1000 prefixes | 0.98 to 1.17, 0 flaps | 0.84 to 1.18, 0 flaps |
| BFD and carrier loss, 1000 prefixes | 0.12 to 0.19, 0 flaps | 0.56 to 17.8; 3 of 5 runs with flaps |

With BFD alone the two are level, master up to 0.15 s ahead in its best
runs, which is about the hold at S. With carrier loss #179 is ahead, and
no run of it saw an adjacency flap elsewhere. The raw results are in
`~/tilfa-2c-results-2026-12-04` on ospflab. With the count of frames,
#179 as merged against master before it, the bench is in
`docs/ti-lfa.md`, "LSP flooding option 2, built": no flaps in 30 runs
against 9, and on carrier loss 0.44 s at most against 21.8.

**ti_lfa_too_deep, CI run 47280240661, 2026-12-04.** At 44e8995 the hub F
kept 10 and 14 of its 33 adjacencies where master settles. On ospflab
master settled in 28 to 40 s, six runs out of six, and the branch took
150 to 470 s or failed. Two causes, found by capturing F's links and
sampling its stack (isisd's SIGUSR1):

- The share of the wait in `Router#step`, above. With master's
  `Router#step` and the two changes below, the test settled in 22 and
  29 s, at load 19 to 23.
- Sending each new version at once on every circuit. In its first 50 s F
  sent about 4400 LSPs, against master's 1410, the same version up to
  seven times on one circuit, and made 20 versions of its own LSP
  against 3: acknowledgements came late, LSPs went again, hellos were
  missed, adjacencies flapped, and each flap made new versions. Most of
  F's stack samples were in `outgoing` and `transmit`, encoding one LSP
  once per circuit, five times over for each.

So two changes in the update process:

- **One sealed copy per LSP and second of lifetime.** `outgoing` keeps
  on the entry a copy encoded once (`Pdu::Lsp#seal`), which every circuit
  sends within that second, and ages it by writing the lifetime into its
  octets (`Pdu::Lsp#with_lifetime`), which neither the checksum nor an
  RFC 5304 digest covers.
- **A window of unacknowledged LSPs.** A circuit sends a new version
  after the hold only while fewer than `UpdateProcess::FLOOD_WINDOW`, 4,
  of its LSPs await acknowledgement; otherwise it waits for the
  retransmission tick, as before option 2, and an acknowledgement that
  makes room starts the hold. With it, F sent about 1730 LSPs in 50 s. A
  1 s spacing between early sends was tried first and did not help. The
  window is our choice; RFC 9681 bounds unacknowledged LSPs for the same
  reason, and its values are not read here.

The machine's load from other sessions went from 13 to 71 during these
runs, and at 61 and 71 the branch and master's `Router#step` both failed,
so CI's runners decide.

## Work for option 2, as it was written

1. `UpdateProcess`: the last send per LSP and circuit, `set_srm` sending
   at once on a point-to-point circuit, the tick sending only what is
   due, the timer stopped when nothing is flagged. Tests on the manual
   clock: a new LSP while the timer runs goes at once; an unacknowledged
   LSP is sent again between 5 and 10 s; an acknowledged one is not; the
   timer stops when nothing is flagged; a LAN circuit is unchanged.
2. A scenario test with three routers in a line: a change at one end
   reaches the other end within a second, where today it can take up
   to 10 s.
3. bfd-lab re-run through routescope, `failover_again` measured. The
   interop test of #125 tightened if the numbers allow it.

## Decisions

The owner, 2026-11-22: "Go with option 1 with a note that over time
option 2 might be preferred. For now we are aiming for beta ... good
enough is enough for now, better is the enemy of good."

1. Option 1. Option 2 stays written above for later: it is the one that
   never holds a new version, whatever the neighbour's ack timing.
2. to 4. Not taken up for now: a LAN keeps its 33 ms tick,
   `lsp_transmission_interval` stays out of `isisd.yml`, and isisd's
   PSNP timing is unchanged.

The owner, 2026-12-04, after TI-LFA step 2c's measurement (#177): option
2, after the carrier-loss adjacency fix. Built the same day; see "As
built".

## Open questions, as first asked

1. Option 2, or another?
2. Should a new LSP go at once on a LAN too, before the 33 ms tick?
   Today it waits at most one tick per LSP queued ahead of it.
3. Make `lsp_transmission_interval` an interface key in `isisd.yml`?
4. Acknowledge sooner (RFC 9681 5.1), here or in its own design?
