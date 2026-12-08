# Numbering End.X SIDs in a fixed order

Status: revised 2026-12-08 after the owner's review (option 4, with
changes A and B), waiting for the owner's approval. No code until then.

## The problem

routescope's PR #503 failed once in CI on the `isis4r-srv6` lab: r1's
two End.X SIDs, to f1 and to r2, came out swapped. Today `:2::` goes to
whichever adjacency is Up at r1's first LSP build after start. In that
lab r1's two adjacencies come Up 0.16 to 0.80 s apart (17 starts on
ospflab, 2026-12-08). r1 builds at most once a second, so the order is
a race. CI swapped them in 1 run of 24 since 2026-11-30. routescope's
e2e test now accepts either order (routescope commit c648332). Old and
new isis commits do the same. It is a race, not a regression.

This document says what isisd does, what FRR does, measured, and the
options for a fixed order.

## What isisd does today

From master `7226c58`.

- `Originator#variable_tlvs` (`lib/isis/database/originator.rb`, line
  585) walks the circuits in config order. For each one with an Up
  neighbour it asks `Srv6::Local#end_x_sids` or `#lan_end_x_sids`.
- `Srv6::Local#function` (`lib/isis/database/srv6.rb`, line 443) gives
  a key, `[circuit name, neighbour System ID]`, the lowest free
  function from 2, per locator. It keeps it in `@functions` for as long
  as the process runs. Nothing frees it.
- So a function is given out at the first LSP build that sees the
  adjacency Up. Within one build, config order wins. Across builds,
  the first adjacency Up wins.
- The labs set `minimum_lsp_interval: 1`. An adjacency that comes Up
  inside that second waits for the next build with the others.
- SR-MPLS Adj-SID labels follow the same rule
  (`SegmentRouting#adj_label`, `lib/isis/database/segment_routing.rb`):
  the lowest free SRLB label at first build, kept per key.
- The simulator's `end_x_change` behaviour moves `first_end_x`
  (`lib/isis/sim/simulator.rb`, line 666). It renumbers every End.X SID
  of a simulated system from a new base.

So today:

| Event | End.X function |
| --- | --- |
| Adjacency flaps | Kept: the key is still in `@functions` |
| Neighbour replaced on a link (new System ID) | A new function; the old one stays taken until restart |
| isisd restarts | Given again, in the order adjacencies are Up at each build |
| An interface added to the config | Takes the next free function |

RFC 8986 3.1: "The FUNCT is an opaque identification of a local
behavior bound to the SID." No RFC asks for an order. RFC 9352 8.1
defines the P flag: "the SID value remains consistent across router
restart and/or interface flap." isisd leaves P clear, which is true
today: a restart renumbers.

## What FRR 10.7.1 does

Measured on ospflab, 2026-12-08, with three FRR 10.7.1 containers. c
has `eth1` to a and `eth2` to b, a locator `fc00:0:1::/48`, function
16 bits. The links were brought up from the far side, b first, then a,
8 s apart. Read from `show isis database detail` on c's LSP:

| Step | to a (eth1) | to b (eth2) |
| --- | --- | --- |
| b Up, then a Up 8 s later | `fc00:0:1:2::` | `fc00:0:1:1::` |
| b down 6 s (hold 3 s), then Up | `fc00:0:1:2::` | `fc00:0:1:1::` |
| both down, a Up, then b | `fc00:0:1:2::` | `fc00:0:1:1::` |
| isisd killed with b down, a Up first, then b | `fc00:0:1:1::` | `fc00:0:1:2::` |

So FRR numbers End.X SIDs by when the adjacency comes up, as isisd
does. It keeps them across a flap and renumbers on restart. FRR starts
at function 1; isisd at 2, since 1 is its End.DT6.

FRR 10.7.1 has no per-interface End.X setting. Its isisd's SRv6
configuration paths are only `enabled`, `interface`, `locator` and
`msd` (`strings /usr/lib/frr/isisd`). The adjacency SIDs under
`frr-interface` are state, not config.

## Where End.X SIDs are named

Measured with `git grep` in isis, routescope, bgp4r, vtep4r and ospfv2
for `end_x` and `End.X` in labs, scenario tests and e2e tests. Only
`isis4r-srv6` names them.

- isis `routescope/labs/isis4r-srv6/scenarios/locators.yml`: r4's
  `:4:2::` to f2, `:4:3::` to r5, `:4:4::` to s1; r5's `:5:2::` to r4,
  `:5:3::` to r6, `:5:4::` to r2; r6's `:6:2::` to r5. And f1's and
  f2's.
- `repairs.yml`, `failover.yml`, `sid-lists.yml`: r4's, r5's and r6's
  in SID lists, and f1's and f2's.
- The lab's `h1` and `h2` routes: r6's End.X to r5, f1's to r1.
- r1's and r3's End.X SIDs are named in no scenario. Both have two
  neighbours already Up when they start, so both race. routescope's
  `test/e2e/srv6_test.rb` names r1's.
- r4, r5 and r6 hold their numbers by start order alone: r4 at once,
  r5 8 s later, r6 16 s, r2 24 s, r1 and r3 32 s
  (`isis4r-srv6.clab.yml`).
- `test/scenario/isis4r_srv6_lab_test.rb` checks r6's `end_x: false`.
  `test/scenario/pass_through_test.rb` names A's one End.X SID.
- `test/unit/database/srv6_test.rb`'s `test_functions` asks eth1, then
  eth2, and expects 2, then 3.

Every interface list in the lab is already in the order its scenarios
number: r4's eth1 f2, eth2 r5, eth3 s1; r5's eth1 r4, eth2 r6, eth3 r2;
r6's eth1 r5 (eth2 has `end_x: false`).

## Options

### 1. Keep first build, and write the rule down

No code. The labs keep their staggered starts. r1's and r3's SIDs stay
a race, and routescope's test stays either-order. Every new lab with a
scenario on an End.X SID needs the same staggered start.

### 2. Number by configured interface order

A point-to-point interface's function is fixed by its place in
`interfaces`: the first that may carry an End.X SID gets 2, the next 3,
and so on. An interface with `end_x: false` takes no number. Each
locator numbers the same way, so a flex-algo locator's End.X to a link
has the same function as algorithm 0's.

- r4, r5 and r6 keep every SID they have today. No scenario changes.
- r1: to r2 (eth1) `:1:2::`, to f1 (eth2) `:1:3::`. r3: to r2 `:3:2::`,
  to f2 `:3:3::`. Every start the same. routescope's test can name
  them again.
- A flap keeps the function. A restart keeps it too. A new neighbour
  on the same link keeps the link's function.
- Adding an interface in the middle of the list moves those after it.
- A LAN interface has many neighbours. It takes a block, or keeps
  first build within the interface (question 3).

### 3. A configured function per interface

`end_x: 5` on an interface: that function, always. `true` and `false`
keep their meaning. Two interfaces with the same number, or a number
under 2, are refused at load. Stable across config edits. Nothing in
FRR 10.7.1 does this.

### 4. Options 2 and 3 together

Order by default, a number where one is given. A given number is taken
first; the others fill from 2, skipping it.


## Decision

The owner chose option 4 on 2026-12-08, with two changes from the
first draft: functions are reserved and checked before any adjacency
comes up (A), and the lab pins the SIDs its scenarios name (B). The
design below is the revised one.

## Design

### Which interfaces are numbered

- A point-to-point interface gets one End.X function per locator. The
  function belongs to the configured link, not to the neighbour.
- `end_x: N`, an integer of 2 or more, pins it. `end_x: true` or no
  key numbers it automatically. `end_x: false` takes no function.
- A broadcast interface keeps first build, as today: one function per
  `[circuit, neighbour System ID]`, the lowest free one. RFC 9352 8.2
  carries the neighbour's System-ID in each LAN End.X SID, and "many
  neighbors may exist on a given LAN". There is no way to pin one
  neighbour yet, so `end_x: N` on a broadcast interface is refused at
  load, as `ti_lfa` is on one today (`router.rb`).

### Reserved at load (review A)

Today point-to-point and LAN End.X SIDs share one pool per locator
(`Srv6::Local#function`). A LAN neighbour Up first could take a
function a point-to-point link should have. So every point-to-point
function is fixed when `Srv6::Local` is built, before any adjacency:

1. Every pin is taken first. Two interfaces with the same `N` are
   refused.
2. The other point-to-point interfaces, in `interfaces` order, take the
   lowest function from 2 not pinned.
3. What is left is the LAN pool, given out at first build per
   `[circuit, neighbour]`, as today.

The reservation is the same for every locator. A locator's function
field is `function` bits wide (`Locator#sid`). Each reserved function
must fit every locator that may originate End.X SIDs, not only the
first of each algorithm. `adjacency_locator` takes the first locator
of an algorithm, and `policy.srv6` can change which one that is:

- At load, a locator too narrow for the highest reserved function is
  refused, naming the locator, the interface and the function.
- `policy.srv6`'s `advertise` (`Srv6::Local#advertise`) checks a new
  locator the same way, and refuses it with the same message before
  anything changes.
- `withdraw` needs no check: every locator left was checked.

Functions 0 and 1 stay End and End.DT6, so `N` under 2 is refused.

### When the LAN pool runs out

Today `function` raises `Error` when a locator's function bits are
used up. Instead, a LAN neighbour with no function left gets no LAN
End.X SID at that locator. Its adjacency, and every other SID, are
still advertised. isisd logs it once at warn, event kind `srv6`, with
the circuit, the neighbour and the locator, and `show.srv6` lists it
under a `no_function` key. It is tried again at each build, so a
function freed by a restart or a wider locator is taken.

### Flap, restart and a new neighbour

| Event | Point-to-point | LAN |
| --- | --- | --- |
| Adjacency flaps | Kept | Kept, as today |
| isisd restarts | Kept: the config fixes it | Given again by first build |
| An interface added to the config | Pinned ones kept; automatic ones after it move | Given again by first build |
| A new neighbour on the link | Kept: the link's function | A new function from the pool |

A new neighbour on a point-to-point link takes the link's SID. A SID
list that names it steers to the new peer once its adjacency is Up.
In between, with no adjacency Up, the SID is withdrawn from the LSP
and from the kernel (`Spf::Srv6#own_sids` keeps an End.X only for an
adjacency Up). When the new adjacency comes Up, `Forwarding::Srv6Table`
sees another next hop (`same?` compares `address6`) and installs it
again. For that, `Srv6::Local#sids` names the circuit's current
neighbour, while the function stays the circuit's.

### The P flag

RFC 9352 8.1: "When set, the P-flag indicates that the SID is
persistently allocated, i.e., the SID value remains consistent across
router restart and/or interface flap."

- A pinned point-to-point End.X SID sets P, once the restart and flap
  tests below pass.
- Automatic point-to-point and LAN SIDs keep P clear in this first
  version. An automatic SID moves when an interface is added before
  it.

### SR-MPLS Adj-SIDs

They race the same way (`SegmentRouting#adj_label`, lowest free SRLB
label at first build). They get a specification of their own, on the
same principle: fixed by default, pinned where wanted. It has its own
rules for the SRLB's bounds, label collisions, and RFC 8667 2.2.1's P
flag ("When the P-Flag is set, the Adj-SID MUST be persistent").

## Pins in the lab (review B)

Interface order alone gives r4, r5 and r6 their SIDs today. Adding or
disabling an earlier interface would still move them. So every
isisd End.X SID that a scenario, a SID list or a test names is pinned
with `end_x: N` in `isis4r-srv6`:

| Node | Interface | Neighbour | Pin | SID |
| --- | --- | --- | --- | --- |
| r1 | eth1 | r2 | 2 | `fc00:0:1:2::` |
| r1 | eth2 | f1 | 3 | `fc00:0:1:3::` |
| r3 | eth1 | r2 | 2 | `fc00:0:3:2::` |
| r3 | eth2 | f2 | 3 | `fc00:0:3:3::` |
| r4 | eth1 | f2 | 2 | `fc00:0:4:2::` |
| r4 | eth2 | r5 | 3 | `fc00:0:4:3::` |
| r4 | eth3 | s1 | 4 | `fc00:0:4:4::` |
| r5 | eth1 | r4 | 2 | `fc00:0:5:2::` |
| r5 | eth2 | r6 | 3 | `fc00:0:5:3::` |
| r5 | eth3 | r2 | 4 | `fc00:0:5:4::` |
| r6 | eth1 | r5 | 2 | `fc00:0:6:2::` |

r2's End.X SIDs are named nowhere and stay automatic. r1's and r3's
are named once step 3 adds them to `locators.yml`. f1's and f2's are
FRR's, which cannot be pinned (FRR 10.7.1 has no setting); their
numbers still rest on the lab's start order, so the start delays stay.

## Tests

- `Srv6::Local`: two point-to-point circuits Up in the reverse of
  config order, in two builds, get 2 and 3 in config order. Today the
  second gets 2.
- A pin: `end_x: 5` on the first interface, the second gets 2.
- A LAN neighbour Up before any point-to-point adjacency does not take
  a reserved function.
- Every up order of three point-to-point adjacencies gives the same
  functions (a property test).
- Refused at load: two equal pins, a pin under 2, a pin on a broadcast
  interface, a reserved function that does not fit a locator.
  `policy.srv6` refusing a locator too narrow, with nothing changed.
- The LAN pool used up: the neighbour's SID left out, one warning, the
  other SIDs still sent.
- Restart and flap: a new `Srv6::Local` from the same config, and an
  adjacency down and Up, give the same full IPv6 SID; a pinned one
  carries P, an automatic one does not.
- A new neighbour on a point-to-point link: the LSP withdraws the SID
  while no adjacency is Up, then sends the same SID; the kernel's
  End.X is removed, then installed again with the new peer's next hop
  (`test/interop`, in namespaces).
- The lab: `locators.yml` names r1's and r3's End.X SIDs by neighbour.

## Steps, once approved

1. `Srv6::Local`: the reservation, `end_x: N`, the checks at load and
   in `advertise`, the LAN pool's warning, the function per
   point-to-point circuit, and P on pins. Unit tests.
2. The new-neighbour and restart tests, and the kernel check in
   `test/interop`.
3. The simulator numbers its links the same way; `end_x_change` still
   moves the base.
4. `isis4r-srv6`: the pins above, and r1's and r3's End.X SIDs in
   `locators.yml`.
5. routescope, in one pull request: the isis pin in
   `.github/ci-dependencies.json` moved to the merged commit, and
   `test/e2e/srv6_test.rb`'s sorted lists (lines 97 to 103 at
   9a2f9e1) replaced by r1's SIDs checked against their neighbours.
6. Adj-SIDs: their own specification.

## Questions, answered by the owner on 2026-12-08

1. Which option? **4**: configured point-to-point order by default,
   `end_x: N` for SIDs that operators or scenarios rely on. Pins are
   reserved first; `end_x: false` takes no function.
2. The P flag? **Set on pinned point-to-point SIDs**, once the restart
   and flap tests pass and show the full IPv6 SID survives both. Clear
   on automatic and LAN SIDs in the first version.
3. A LAN interface? **First build**, per `[circuit, neighbour System
   ID]`, from the locator's unreserved functions. `end_x: N` on a
   broadcast interface is refused until one neighbour can be pinned.
4. SR-MPLS Adj-SIDs? **A specification of their own**, on the same
   principle, with their own rules for the SRLB, collisions and P.
5. A new neighbour on a point-to-point link? **Keep the link's
   function.** A SID list steers to the new peer once it is Up; test
   the LSP's withdrawal and the kernel's next hop through the change.
