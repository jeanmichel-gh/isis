# Numbering End.X SIDs in a fixed order

Status: draft, 2026-12-08, waiting for the owner. No code until it is
approved.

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

## Recommended

Option 4, for End.X only. It removes the race with no change to any
named SID, and lets a lab pin a SID that must not move when its
interfaces change.

With a fixed number, isisd could set RFC 9352's P flag: the SID stays
the same across restart and flap. That is question 2.

## Tests that would have caught it

- A unit test on `Originator`: two point-to-point circuits whose
  adjacencies come Up in the reverse of config order, in two builds.
  Today the second circuit gets 2. It should get 3.
- The same with a restart: a new `Srv6::Local` and the other up order
  give the same SIDs.
- A property test: every up order of three adjacencies gives the same
  functions.
- In the lab, `locators.yml` names r1's and r3's End.X SIDs by
  neighbour. With a race they fail 1 run in 24, which is too rare to
  rely on, so the unit tests come first.
- routescope's `test/e2e/srv6_test.rb` back to one order.

## Steps, once approved

1. `Srv6::Local` takes the ordered list of circuits that may carry an
   End.X SID, and `end_x:` as a number. The unit tests above.
2. The simulator numbers its links the same way; `end_x_change` still
   moves the base.
3. `locators.yml` names r1's and r3's End.X SIDs. The lab's start
   delays stay, since the FRR nodes still number by first Up.
4. routescope: the e2e test back to one order, in its own pull request.

## Questions for the owner

1. Which option: 1, 2, 3 or 4?
2. With a fixed number, set the P flag on End.X SIDs?
3. A LAN interface: a block of functions per interface, or first build
   within it?
4. SR-MPLS Adj-SID labels race the same way. Same rule for them, here
   or in a spec of their own?
5. A neighbour replaced on a point-to-point link: keep the link's
   function (as option 2 does), or give a new one as today?
