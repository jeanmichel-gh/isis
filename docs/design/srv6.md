# SRv6 in isis4rd

Status: approved by the owner, 2026-11-25 ("approve the SRv6 spec,
isis #135"), with the answers in "Decisions", at the end. The owner gave
no separate answers, so each question takes this spec's recommended
answer, the default taken at approval. Step 1, the codec, is built (#152,
2026-11-28): the classes of "Wire format", the behaviour registry, FRR
10.7.1's two LSPs as fixtures, and the `SRV6` group's wire builders,
whose findings wait for step 3. Step 2, configuration and
origination, is built (#153, 2026-11-28): FRR 10.7.1 lists isisd as an SRv6
node and decodes its SIDs ("Step 2's gate", below). Step 3, reading
and the calculation, is built (#154, 2026-11-28): each side routes to the
other's locator, and isisd reads FRR's SIDs ("Step 3's gate"). Step 4,
forwarding, is built (#155, 2026-11-28): isisd's End, End.X and End.DT6 SIDs
are seg6local routes, its MSDs measured and sent, and traffic with a
SID list crosses FRR and isisd both ways ("Step 4's gate"). Step 5,
TI-LFA over SRv6, is built (#156, 2026-11-28): `Spf::Srv6Backups` and the
`encap seg6` backups in the kernel, which takes one on carrier loss with
isisd stopped ("Step 5's gate"). Step 6a, the injector, is built
(#161, 2026-11-29). Step 6b, the `SRV6` entries in the fault matrix
against FRR 10.5.1, is built (#166, 2026-11-29). Step 6d, `policy.srv6`,
is built (#168, 2026-11-30). Step 6c, TI-LFA's topologies with SRv6
SIDs, is built (#169, 2026-11-30). Step 7, the `isis4r-srv6` lab, is
built (#170, 2026-11-30); its `ABOUT.md` has what its scenarios
measured. Step 8, flex-algo locators, is built (#172, 2026-12-01).
Step 9, uSID, is built in two parts: 9a, uN and uA (#173,
2026-12-01), and 9b, compressed repair lists (#174, 2026-12-01), with
its topologies in the fault matrix (#175, 2026-12-02). All nine steps
are built.

This is P6's IS-IS half in routescope's `docs/protocol-coverage.md`:
"IS-IS SRv6 locators and SIDs, BGP services over SRv6. The VM's kernel
has `seg6`." The order of the work there is P5, P9, P6, P7, P8. P9,
flex-algo, comes first, because SRv6 deployments lean on it; its spec
is `docs/design/flex-algo.md`, approved by the owner and merged on
2026-11-25 (#134). The BGP half, RFC 9252 in bgp4rd, is the
next spec, in bgp4r. It is not written here.

The RFCs are in `specs/rfc/`, a local folder that is not committed:
9352, 8986, 9800, 9855, 9350, 8491, 7794 and 7981 were read for it, and
every section cited below was read there. 9252, 8402 and 8754 are
fetched there too; no section of them is cited. What the kernel
and FRR do was measured on ospflab on 2026-11-25, and the commands and
their output are in "Measured in the kernel" and "Measured on FRR
10.7.1".

## The problem

isisd has SR-MPLS (RFC 8667, algorithm 0, label routes by netlink in
Ruby, `docs/design/sr-mpls.md`) and TI-LFA over it (RFC 9855, link and
node, `docs/ti-lfa.md`). It has IPv6 (RFC 5308): TLVs 232 and 236, IPv6
routes through the neighbour's link-local address. It has nothing for
SRv6. A search of `lib/` and `exe/` for `srv6`, `seg6`, `locator` and
`End.X` finds nothing (2026-11-25).

We want isisd to run SRv6 as RFC 9352 defines it for IS-IS:

- advertise its locators, its End SIDs and an End.X SID per adjacency;
- learn the other routers' locators and SIDs;
- install routes to their locators, and its own SIDs as `seg6local`
  routes, so a packet with a segment list crosses isisd and FRR;
- protect those routes with TI-LFA, the repair a segment list;
- interoperate with FRR, which does the same.

Phase 4's bar (CLAUDE.md, "Phase 4") applies: correct encoding, correct
state and calculation, correct forwarding, and interoperation with an
independent router. "Advertising an SRv6 locator alone is not SRv6
support."

## The terms, in short

From RFC 8986 and 9352. A reminder, not a definition.

- **SID**: a 128-bit IPv6 address that names an instruction. It is
  LOC:FUNCT:ARG, a locator, a function and an argument (8986 3.1).
- **Locator**: a prefix that covers all of one node's SIDs for one
  topology and algorithm (9352 section 5). Other routers route to the
  locator; they never install the SIDs (section 5: "MUST NOT be
  installed in the forwarding plane").
- **Behaviour**: what a SID does, named by a codepoint from the "SRv6
  Endpoint Behaviors" registry (8986 10.2). End is 1, End.X 5,
  End.DT6 18, End.DT46 20.
- **End SID**: a SID that needs no particular neighbour, carried in the
  Locator TLV. **End.X SID**: a SID for one adjacency, carried in TLV
  22, "L3 cross-connect" (8986 4.2).
- **H.Encaps**: the headend puts the packet in an outer IPv6 header
  with a Segment Routing Header (8986 5.1). H.Encaps.Red leaves the
  first SID out of the SRH (5.2).
- **Flavors**: PSP, USP and USD change what End, End.X and End.T do at
  the end of the list (8986 4.16). NEXT-CSID is RFC 9800's flavor for
  compressed SIDs, called uSID by vendors.

## What the RFCs ask

### RFC 9352, IS-IS for SRv6

- **Section 2, the SRv6 Capabilities sub-TLV**: type 25 under TLV 242,
  two octets of flags, O at bit 1, then optional sub-sub-TLVs, none
  defined. A node advertises it to say it is an SR Segment Endpoint
  Node.
- **Section 3**: algorithms are advertised in the SR-Algorithm sub-TLV
  of RFC 8667, the one isisd already sends.
- **Section 4, MSDs**: four types in RFC 8491's Node MSD sub-TLV (23
  under TLV 242) and Link MSD sub-TLV (15 under TLV 22): Max Segments
  Left 41, Max End Pop 42, Max H.Encaps 44, Max End D 45. For 41: "If
  no value is advertised, the supported value is 0."
- **Section 5, reachability**: locators "MUST be advertised in the
  SRv6 Locator TLV". Their forwarding entries "MUST be installed" by
  receiving SRv6-capable routers when they support the topology and
  algorithm, by the process of TLV 236. Locators of algorithms 0 and 1
  "SHOULD also be advertised in a Prefix Reachability TLV (236 or
  237)" for routers without SRv6. When the same prefix comes in both,
  "the Prefix Reachability advertisement MUST be preferred when
  installing entries". Flex-algo locators "SHOULD NOT be advertised in
  Prefix Reachability TLVs".
- **Section 6, anycast**: an A flag, bit 4 of RFC 7794's Prefix
  Attribute Flags sub-TLV (type 4). A and N both set: "the receiving
  routers MUST ignore the N-flag". The X flag in that sub-TLV is valid
  in the Locator TLV and "MUST match" the X bit of the same prefix in
  TLV 236; on a difference, the Prefix Reachability TLV's flags "MUST
  be preferred".
- **Section 7.1, the SRv6 Locator TLV**, type 27: R bits and a 12-bit
  MTID, then entries of a 4-octet metric, a flags octet (D, the
  up/down bit), an algorithm, Loc-Size in bits, the locator in the
  fewest octets, and sub-TLVs with a length octet. Loc-Size outside 1
  to 128: "The entire TLV MUST be ignored". The Prefix Attribute Flags
  sub-TLV "SHOULD be included", and "MUST be included" when the
  locator is leaked upwards or redistributed. Its sub-TLVs share the
  registry of TLVs 135, 235, 236 and 237 (section 11.1.2).
- **Section 7.2, the End SID sub-TLV**, type 5 under 27: flags, a
  2-octet behaviour, the 16-octet SID, sub-sub-TLVs. "Unsupported or
  unrecognized behavior values are ignored". The SID "MUST be
  allocated from its associated locator", and one that is not "MUST be
  ignored". The same MTID and locator in several TLVs with different
  algorithms: "all TLVs for that MTID/Locator MUST be ignored".
- **Section 8, End.X SIDs**: sub-TLVs 43 (point-to-point) and 44 (LAN)
  of TLV 22. A SID that is not "a subnet of a Locator with matching
  topology and algorithm that are advertised by the same node" "MUST
  be ignored". The algorithm is in each SID, not inherited.
- **Section 8.1, End.X**: flags (B, S, P), algorithm, weight, behaviour,
  SID, sub-sub-TLVs. **Section 8.2, LAN End.X**: the same after the
  neighbour's System ID.
- **Section 9, the SID Structure sub-sub-TLV**, type 1 under 5, 43 and
  44: four octets, the block, node, function and argument lengths in
  bits. Twice in one parent, or a sum over 128: "the parent sub-TLV
  MUST be ignored by the receiver". It "MUST NOT be used at a transit
  node ... for forwarding packets".
- **Section 10, Table 1**: which behaviours go where. End and its
  flavors (1 to 4, 28 to 31) and End.DT6, End.DT4, End.DT46 (18 to 20)
  in the End SID; End.X and its flavors (5 to 8, 32 to 35), End.DX6
  and End.DX4 (16, 17) in End.X and LAN End.X. A behaviour "MUST NOT
  be advertised" where the table says N. The receiver's action is not
  stated; see "Validation" below.

### RFC 8986, the behaviours isisd instantiates

isisd instantiates three behaviours and no flavor in the first
version:

- **End** (4.1): the node's End SID. It is what a repair list names to
  reach a node.
- **End.X** (4.2): one per adjacency. It is what a repair list names to
  cross a given link.
- **End.DT6** (4.6), bound to the main table: a decapsulating SID, one
  per node, for TI-LFA. See "TI-LFA over SRv6" for why a repair list
  must end in one.

8986 3.2 says the behaviour cannot be inferred from the function bits,
so each SID goes out with its codepoint. The service SIDs, End.DT4,
End.DT46 in a VRF and End.DX*, belong to the BGP half.

### RFC 9800, compressed SIDs

RFC 9800 adds the NEXT-CSID and REPLACE-CSID flavors. Its section 8
says CSID behaviours are advertised "in the same manner as their base
SRv6 endpoint behaviors", with the argument bits set to 0, and that
"Signaling the SRv6 SID Structure is REQUIRED for all the SIDs
introduced in this document". Its codepoints are 43 to 50 for End with
NEXT-CSID and 52 to 59 for End.X with NEXT-CSID (12.1). Section 4.1:
"Each CSID container for NEXT-CSID is independent", so one container
holding one CSID is a valid segment on its own.

**Decision: uSID is not in the first version. It comes after the labs,
in this spec's last step.** The mechanism:

- **Reading costs nothing.** The codec reads every behaviour codepoint
  into the same field, and the registry names RFC 9800's. A locator
  routes the same whatever its SIDs' flavor. So a uSID FRR is read, and
  routed to, from the first version. FRR 10.7.1 sends behaviour 43 and
  52 when its locator is uSID (measured below).
- **Naming a uSID SID in an uncompressed list works**, by section 4.1's
  independence: the container carries one CSID and the argument is
  zero. So TI-LFA repairs through a uSID FRR need no compression.
- **Instantiating and compressing is the cost.** isisd would instantiate
  uN and uA with `flavors next-csid`, which the kernel takes for End
  and End.X (measured). And a PLR that compresses its repair lists
  needs RFC 9800 section 6.2's algorithm on top of TI-LFA. That is a
  second change to TI-LFA's list building, after the first.
- **The kernel has limits we would meet at once.** Measured on 7.0:
  End.X takes `next-csid` but not `next-csid,psp`, and no behaviour
  takes `usd`. A uSID design has to work around them, and the first
  version is simpler without them.

The owner took this as the default at approval ("Decisions", 1).

### RFC 9855 section 7.2, TI-LFA over SRv6

"The TI-LFA path computation algorithm is the same as in the SR-MPLS
data plane." Adjacency SIDs "are typically globally routed", so there
is "no need for preceding an Adjacency SID with a Prefix-SID", and the
repair list is "likely shorter". At a transit node "an SRv6 SID list is
added on the packet", following "the head-end behaviors as specified in
Section 5 of [RFC8986]", that is H.Encaps or H.Encaps.Red.

### RFC 9350 section 14.2, flex-algo locators

"When the algorithm value advertised with a locator represents a
Flex-Algorithm, the paths to the locator prefix MUST be calculated
using the specified Flex-Algorithm". Locators of algorithms "in which
the node is not participating MUST NOT be installed". LFA paths "MUST
only use SRv6 SIDs advertised specifically for the given
Flex-Algorithm". Participation for SRv6 is the SR-Algorithm sub-TLV,
shared with SR-MPLS (11.1). Section 8: a FAPM sub-TLV in the Locator
TLV "MUST be ignored"; the locator's own metric is used instead.
Section 13.1: the M flag "is not applicable to prefixes advertised as
SRv6 locators".

## What exists

Measured from the code at master `5e9ee45`, 2026-11-25.

- **IPv6.** `ipv6: true` sends TLV 232 and TLV 236 (`router.rb`).
  `Spf::Calculation` reads TLV 236 into the same tree as TLV 135, and
  an IPv6 route goes through the neighbour's link-local address from
  its hellos (`spf/spf.rb`). TLV 236's X bit is not used in the
  calculation (its comment: "Not here yet: ... TLV 236's X bit"). One
  topology, no multi-topology: TLVs 222 and 237 have no class.
- **Router Capability.** TLV 242 with SR-Capabilities, SR-Algorithm
  `[0]` and the SRLB (`subtlv/router_capability.rb`). The Router ID is
  IPv4, the first IPv4 /32 among the prefixes when not given. Nothing
  for RFC 8491's MSDs or RFC 7794's Prefix Attribute Flags.
- **TLV 22's sub-TLVs**: 6, 8, 31 and 32. FRR's sub-TLV 13, the IPv6
  neighbour address, is kept as `Unknown`.
- **Adj-SIDs** are allocated per adjacency while it is up
  (`database/segment_routing.rb`), which End.X SIDs can follow.
- **Forwarding.** `Forwarding::Netlink` packs `RTM_NEWROUTE` in Ruby,
  with `RTA_ENCAP_TYPE` and `RTA_ENCAP` for MPLS encap, protocol 187.
  TI-LFA's IP backups go in at the route's priority plus 100, and
  `ignore_routes_with_linkdown` lets the kernel take them on carrier
  loss (`docs/ti-lfa.md`, "In the kernel").
- **TI-LFA.** `Spf::TiLfa` gives a repair as segments, `[:node, X]` and
  `[:adj, X, Y]`, independent of the data plane. `Spf::Backups` turns
  them into labels (RFC 9855 7.1).
- **The simulator.** Its topology accepts IPv6 prefixes and an IPv6
  loopback (`test/unit/sim/topology_test.rb`; `sim/simulator.rb` sends
  them in TLV 236). Its systems' SR data is SR-MPLS only. A system with
  a `sid` needs an IPv4 loopback.
- **Validation and the catalog.** `validation.rb` holds the SR-MPLS
  rules; `fault.rb` the SR entries, TI-LFA's topologies, packets and
  behaviours; isis4r-sim's HTTP API serves `/api/fault`, `/api/plan`,
  `/api/behave` (`daemon/http.rb`).

## Measured in the kernel

ospflab, Linux 7.0.0-43-generic, iproute2 6.19.0, 2026-11-25. In
network namespaces `srv6spec-a`, `-b` and `-c`, deleted after; no
running lab was touched. `CONFIG_IPV6_SEG6_LWTUNNEL=y`,
`CONFIG_IPV6_SEG6_HMAC=y`, `CONFIG_IPV6_SEG6_BPF=y`, `CONFIG_NET_VRF=m`.

**What iproute2 offers** (`ip -6 route help`):

```
SEG6HDR := [ mode SEGMODE ] segs ADDR1,ADDRi,ADDRn [hmac HMACKEYID] [cleanup]
SEGMODE := [ encap | encap.red | inline | l2encap | l2encap.red ]
SEG6LOCAL := action ACTION [ OPTIONS ] [ count ]
ACTION := { End | End.X | End.T | End.DX2 | End.DX6 | End.DX4 |
            End.DT6 | End.DT4 | End.DT46 | End.B6 | End.B6.Encaps |
            End.BM | End.S | End.AS | End.AM | End.BPF }
OPTION := { flavors FLAVORS | srh SEG6HDR | nh4 ADDR | nh6 ADDR | iif DEV | oif DEV |
            table TABLEID | vrftable TABLEID | endpoint PROGNAME }
FLAVOR := { psp | usp | usd | next-csid }
```

**The netlink numbers** (`/usr/include/linux`, linux-libc-dev
7.0.0-43.43): `LWTUNNEL_ENCAP_SEG6` 5 and `LWTUNNEL_ENCAP_SEG6_LOCAL`
7; `SEG6_LOCAL_ACTION` 1, `NH6` 5, `OIF` 7, `TABLE` 3, `VRFTABLE` 9,
`COUNTERS` 10, `FLAVORS` 11; the actions End 1, End.X 2, End.T 3,
End.DX6 5, End.DX4 6, End.DT6 7, End.DT4 8, End.DT46 16; the encap
modes inline 0, encap 1, encap.red 3. **The kernel's action numbers are
not the IANA codepoints**: End.X is 2 in the kernel and 5 in RFC 8986's
registry, End.DT6 7 and 18. The forwarding adapter keeps its own table.

**Every route below was taken, with `proto 187`**, and shows as
`proto isis`:

```
fc00:0:b::1  encap seg6local action End dev lo metric 1024 pref medium
fc00:0:b::2  encap seg6local action End flavors psp dev lo metric 1024 pref medium
fc00:0:b::41  encap seg6local action End.X nh6 fc00:bc::2 dev bc-b metric 1024 pref medium
fc00:0:b::42  encap seg6local action End.X nh6 fe80::64bf:30ff:fe11:f7d6 oif bc-b dev bc-b metric 1024 pref medium
fc00:0:b::44  encap seg6local action End.T table main dev lo metric 1024 pref medium
fc00:0:b:e000::/64  encap seg6local action End flavors next-csid lblen 32 nflen 16 dev lo metric 1024 pref medium
fc00:0:b:e001::/64  encap seg6local action End.X nh6 fc00:bc::2 flavors next-csid lblen 32 nflen 16 dev bc-b metric 1024 pref medium
fc00:0:c::100  encap seg6local action End.DT46 vrftable 100 dev vrf100 metric 1024 pref medium
fc00:0:c::101  encap seg6local action End.DT6 vrftable 100 dev vrf100 metric 1024 pref medium
fc00:0:c::102  encap seg6local action End.DT4 vrftable 100 dev vrf100 metric 1024 pref medium
fc00:0:c::103  encap seg6local action End.DT6 table main dev lo metric 1024 pref medium
fc00:0:c::104  encap seg6local action End.DX6 nh6 2001:db8:99::2 dev cust metric 1024 pref medium
fc00:0:c::105  encap seg6local action End.DX4 nh4 10.99.0.2 dev cust metric 1024 pref medium
2001:db8:99::/64  encap seg6 mode encap segs 2 [ fc00:0:b::1 fc00:0:c::100 ] dev ab-a metric 1024 pref medium
2001:db8:98::/64  encap seg6 mode encap.red segs 2 [ fc00:0:b::41 fc00:0:c::101 ] dev ab-a metric 1024 pref medium
2001:db8:97::/64  encap seg6 mode inline segs 2 [ fc00:0:c::1 :: ] dev ab-a metric 1024 pref medium
10.99.0.0/24  encap seg6 mode encap segs 1 [ fc00:0:c::102 ] dev ab-a scope link
```

`ip -j` gives the encap as fields:

```json
[
    {
        "dst": "fc00:0:b::41",
        "encap": {
            "encap_type": "seg6local",
            "action": "End.X",
            "nh6": "fc00:bc::2"
        },
        "dev": "bc-b",
        "protocol": "isis",
        "metric": 1024,
        "flags": [],
        "pref": "medium"
    }
]
```

**Flavors.** Each tried alone and in pairs on a dummy:

| Behaviour | Taken | Refused ("Unsupported Flavor operation(s)") |
| --- | --- | --- |
| End | `psp`, `next-csid`, `next-csid,psp` | `usp`, `usd`, `psp,usd`, `usp,usd`, `psp,usp` |
| End.X | `next-csid` | `psp`, `usp`, `usd`, any pair, `next-csid,psp` |
| End.T | `psp` | not tried further |

So no behaviour takes USD, and End.X takes no PSP.

**The device a SID sits on matters.** Three End SIDs, on `lo`, on a
dummy `sr0` and on the ingress veth, each with `count`, and packets
sent to each with H.Encaps:

```
fc00:0:b::1  encap seg6local action End packets 0 bytes 0 errors 0 dev lo metric 1024 pref medium
fc00:0:b::2  encap seg6local action End packets 8 bytes 1472 errors 0 dev sr0 metric 1024 pref medium
fc00:0:b::3  encap seg6local action End packets 8 bytes 1472 errors 0 dev ab-b metric 1024 pref medium
```

**A seg6local SID on `lo` is never hit.** On a dummy it is. FRR asks
for a dummy too ("Dummy interface used to install SRv6 SIDs into the
Linux data plane", from its YANG).

**`seg6_enabled` is not needed for seg6local.** It is 0 by default in
a new namespace, on `all`, `default` and each interface. The counts
above were the same with it 0 or 1 on `all` and on the ingress
interface, in all four combinations.

**Traffic.** A to C through B, one way, counted at each SID:

- H.Encaps `[B End, C End.DT46 vrftable 100]`, B's End on `lo`:
  nothing counted at either. Run again with B's End on `sr0` and C's
  SID an `End.DT6 table 254`: both counted every packet.
- H.Encaps.Red `[B End.X, C End.DT6 vrftable 100]`: 3 packets at each.
- IPv4 in H.Encaps `[C End.DT4 vrftable 100]`: 3 packets at C.
- The packet on the wire from A, H.Encaps with two SIDs:

```
IP6 (flowlabel 0xd16fe, hlim 64, next-header Routing (43), payload length 144) fc00:ab::1 > fc00:0:b::1: RT6 (len=4, type=4, segleft=1, last-entry=1, flags=0x0, tag=0, [0]fc00:0:c::100, [1]fc00:0:b::1) IP6 (flowlabel 0xd16fe, hlim 64, next-header ICMPv6 (58), payload length 64) 2001:db8:a::1 > 2001:db8:99::1: [icmp6 sum ok] ICMP6, echo request, id 43344, seq 1
```

**A list must end in a decapsulating SID.** With H.Encaps to B's End
alone (the last SID is End, segments left 0, an IPv6 packet inside), B
counted the packets as errors and nothing arrived:

```
fc00:0:b::1  encap seg6local action End packets 0 bytes 0 errors 3 dev sr0 metric 1024 pref medium
```

With H.Encaps.Red to B's `End.DT6 table 254`, the inner packet went on
to C, and C's replies came back: `3 packets transmitted, 3 received`.
With the inner packet addressed to B itself, B decapsulated it and
answered "destination unreachable, unreachable route
2001:db8:b::1", and counted `Ip6InNoRoutes`. A legacy `table` lookup
finds no local address. TI-LFA has to live with that; see below.

**`vrftable` needs VRF strict mode.** End.DT4, End.DT46 and End.DT6
were taken with `vrftable`, over a VRF device, once
`net.vrf.strict_mode=1`; before it, End.DT46 and End.DT6 with
`vrftable` were refused with "Strict mode for VRF is disabled". End.DT6
also takes the legacy `table`, and `table 254` works with no VRF.
End.DT4 and End.DT46 with the legacy `table` were not tried. Creating
the VRF device loaded the `vrf` module on ospflab.

**The outer source address.** `ip sr tunsrc show` gives `::` in a new
namespace, and the kernel then picks one by route: the capture above
has `fc00:ab::1`, A's interface address. `ip sr tunsrc set` changes it;
that is generic netlink (`seg6_genl.h`), not rtnetlink.

**A seg6 route is a backup the kernel takes itself.** A route to
`2001:db8:d::/64` via one veth at metric 22, and a second with `encap
seg6 mode encap.red` out of another at 122, with
`ignore_routes_with_linkdown`. With the far end of the first veth down,
`ip route get` gave the second:

```
2001:db8:d::1 from ::  encap seg6 mode encap.red segs 2 [ fc00:0:b::1 fc00:0:b::2 ] dev y-a proto isis src fc00:2::1 metric 122 pref medium
```

So an SRv6 backup is switched by the kernel on carrier loss, as
isisd's IP backups are today. A label route has no metric and cannot
be (`docs/ti-lfa.md`, "In the kernel").

**The deepest SRH**, which `ip` cannot measure: iproute2 6.19 took 32
segments and refused 64 on its own buffer ("rta_addattr_l: Error! max
allowed bound 1024 exceeded"). Step 4 measured it; see "The MSDs,
measured".

### The MSDs, measured

ospflab, Linux 7.0.0-43-generic, 2026-11-28, in network namespaces
`s4m-a` to `-d` in a line, deleted after, every veth at MTU 9000. A's
route to D's address went in through netlink packed by hand (a script,
not committed): `LWTUNNEL_ENCAP_SEG6`, mode encap, an SRH of N SIDs.
B and C had End SIDs on `sr0`, C an `End.DT6 table 254`, each with
`count`, and pings from A to D:

| N | netlink | pings | what limited it |
| --- | --- | --- | --- |
| 2 to 127 | taken | 3 of 3, with A's hop limit 255 | |
| 128 | `EINVAL` | | Hdr Ext Len is one octet of 8 octet units, so 2040 octets, 127 SIDs, is the most an SRH holds |
| 100, 127 | taken | 0 of 3 at hop limit 64 | the hop limit: each End decrements it, and C counted the errors |
| 9 of B's End in a row | taken | 0 of 3 | the kernel's nesting, 8 SIDs of one node in a row: each End of the same node is handled inside the last |

With 127 SIDs, alternating B's and C's End and ending in C's End.DT6,
the packet on the wire from A had `RT6 (len=254, type=4, segleft=126,
last-entry=126 ...)`; B and C counted every packet with no error, and C
decapsulated it with 127 SIDs in the SRH. So isisd sends, in TLV 242's
Node MSD (`Srv6::Local::MSDS`):

| Type | Value | Why |
| --- | --- | --- |
| 41, Max SL | 126 | an End processed Segments Left 126, the most a 127 SID SRH has |
| 42, Max End Pop | not sent | isisd instantiates no PSP or USP; section 4.2 reads none as "cannot apply" |
| 44, Max H.Encaps | 127 | the kernel pushed 127 and refused 128 |
| 45, Max End D | 127 | End.DT6 decapsulated with 127 SIDs in the SRH |

These are the kernel's limits, not a link's: at MTU 1500 an SRH of 127
SIDs does not fit, and RFC 8491's MSD is a node's capability, which a
headend weighs against the path MTU. FRR 10.7.1 and 10.5.1 send 3, 3,
2 and 5, its defaults.

## Measured on FRR 10.7.1

The labs run FRR 10.7.1 (`isis4r-tilfa`, `isis4r-bfd`). Both images on
ospflab, `quay.io/frrouting/frr:10.2.1` and `10.7.1`, have IS-IS SRv6
in `isisd` (`strings`: "segment-routing srv6", "SRv6 End.X SID",
"SRv6 Locator"). 10.7.1's isisd and zebra also have uSID: "uN", "uA",
"uDT6", "uDT46", "usid-f3216", "behavior usid". So the lab's FRR nodes may
use 10.7.1, a release: interop runs only against a released FRR.

Two 10.7.1 containers on a Docker network of their own, point-to-point,
Level 2, a locator each with `block-len 32 node-len 16 func-bits 16`,
and a dummy `sr0` made by hand, then removed. f1 as f2 saw it:

```
  Router Capability: 172.30.99.2 , D:0, S:0
    SR Algorithm:
      0: SPF
    SRv6: O:0
  Extended Reachability: 0000.0000.0002.00 (Metric: 10)
    Remote Interface IPv6 Address(es): fd00:5ec6::3
    SRv6 End.X SID: fc00:0:1:1::, Algorithm: SPF, Weight: 0, Endpoint Behavior: End.X, Flags: B:0, S:0, P:0
        SRv6 SID Structure Locator Block length: 32, Locator Node length: 16, Function length: 16, Argument length: 0,
  IPv4 Interface Address: 172.30.99.2
  IPv6 Reachability: fc00:0:1::/48 (Metric: 0)
  IPv6 Reachability: 2001:db8::1/128 (Metric: 10)
  IPv6 Reachability: fd00:5ec6::/64 (Metric: 10)
  SRv6 Locator: fc00:0:1::/48 (Metric: 0) standard
    Sub-TLVs:
      SRv6 End SID Endpoint Behavior: End, SID value: fc00:0:1::
        Sub-Sub-TLVs:
          SRv6 SID Structure Locator Block length: 32, Locator Node length: 16, Function length: 16, Argument length: 0,
```

And what it installed:

```
fc00:0:1:: nhid 17  encap seg6local action End dev sr0 proto isis metric 20 pref medium
fc00:0:1:1:: nhid 13  encap seg6local action End.X nh6 fe80::20b0:dff:fe35:b036 oif eth0 dev eth0 proto isis metric 20 pref medium
fc00:0:2::/48 nhid 19 via fe80::20b0:dff:fe35:b036 dev eth0 proto isis metric 20 pref medium
```

What this shows:

- The locator goes in TLV 236 and in TLV 27, at metric 0 (9352 section
  5's SHOULD).
- The End SID is the locator with function 0; the End.X SID takes
  function 1.
- End and End.X with no flavor. The End SID sits on `sr0`, the End.X on
  the interface, to the neighbour's link-local address with `oif`.
- The SID Structure is sent with each SID.
- No Prefix Attribute Flags sub-TLV in TLV 27, though 7.1 says
  "SHOULD".
- FRR installs nothing for its own locator beyond its SIDs.
- `show isis segment-routing srv6 node` lists f2 with SRH Max SL 3,
  Max End Pop 3, Max H.encaps 2, Max End D 5.

**The same with a uSID locator** (`behavior usid`, `format usid-f3216`)
on f1. The L2 LSP on the wire, captured at f2 and cut by TLV:

```
TLV 242 22 ac1e63020019020000130100170829032a032c022d05
TLV 22  59 0000000000020000000a300d10fd005ec60000000000000000000000032b1c0000000034fc0000010001e000000000000000000006010420101000
TLV 27  44 000000000000000030fc00000100011c051a00002bfc00000100010000000000000000000006010420101000
```

- TLV 242: SRv6 Capabilities `19 02 0000`, O clear; SR-Algorithm `13 01
  00`; Node MSD `17 08 29 03 2a 03 2c 02 2d 05`, types 41, 42, 44, 45
  with 3, 3, 2, 5.
- TLV 22: sub-TLV 13 (16 octets, the neighbour's address), then End.X
  `2b 1c`: flags 0, algorithm 0, weight 0, **behaviour 0x0034, 52, End.X
  with NEXT-CSID**, SID `fc00:1:1:e000::`, SID Structure `01 04 20 10 10
  00`.
- TLV 27: MTID 0; metric 0, flags 0, algorithm 0, Loc-Size 48, locator
  `fc00:1:1`; End SID `05 1a`: **behaviour 0x002b, 43, End with
  NEXT-CSID**, SID `fc00:1:1::`, SID Structure 32, 16, 16, 0.
- In the kernel: `fc00:1:1::/48 ... action End flavors next-csid lblen
  32 nflen 16 dev sr0` and `fc00:1:1:e000::/64 ... action End.X nh6
  fe80::... oif eth0 flavors next-csid lblen 32 nflen 16 dev eth0`.

Both LSPs were captured again on 2026-11-28, with the End.X SID in
TLV 22, for the codec's fixtures: two FRR 10.7.1 containers, f1 uSID
and f2 not, each with `fc00:0:N::/48`, point to point at Level 2, in a
containerlab lab made and destroyed for it. f1's is
`test/fixtures/frr-10.7.1-l2-lsp-srv6-usid.hex`, behaviours 43 and 52;
f2's is `test/fixtures/frr-10.7.1-l2-lsp-srv6.hex`, behaviours 1 and 5.
Each decodes with no SRv6 Unknown and replays byte for byte
(`test/unit/pdu/lsp_srv6_test.rb`).

FRR's uSID SID Structure has argument length 0. RFC 9800 section 8's
example gives "AL: 48 (= 128-48-16-16)", the argument covering the rest
of the SID. I do not know whether FRR reads the RFC otherwise or the
value is a slip. isisd reads either, and the fault matrix records what
FRR does with ours.

FRR 10.7.1 computes no TI-LFA repair over SRv6: routescope measured
"0 TI-LFA, 6 unprotected" on four FRR routers (routescope #320, below).
Its isisd has `isis_area_delete_backup_srv6_endx_sids`, so it allocates
backup End.X SIDs, but it builds no repair list. So FRR can be P or a
transit on isisd's repairs, never the PLR.

## Step 2's gate

Measured 2026-11-28 on ospflab: isisd from `claude/srv6-origination`,
built as `isis4r:7d13e5e` with `vm-build`, against one FRR 10.7.1, point
to point at Level 2, in a containerlab lab made and destroyed for it.
isisd had `fc00:0:1::/48`, structure 32, 16, 16, 0. On FRR:

```
f1# show isis segment-routing srv6 node
 IS-IS L2 SRv6-Nodes:
 System ID       Algorithm  SRH Max SL  SRH Max End Pop  SRH Max H.encaps  SRH Max End D
 0000.0000.0001  SPF        0           0                0                 0
 0000.0000.0002  SPF        3           3                2                 5

f1# show isis database detail r1.00-00
  Router Capability: 10.255.0.1 , D:0, S:0
    SR Algorithm:
      0: SPF
    SRv6: O:0
  Extended Reachability: 0000.0000.0002.00 (Metric: 10)
    Local Interface IP Address(es): 10.0.12.1
    SRv6 End.X SID: fc00:0:1:2::, Algorithm: SPF, Weight: 0, Endpoint Behavior: End.X, Flags: B:0, S:0, P:0
        SRv6 SID Structure Locator Block length: 32, Locator Node length: 16, Function length: 16, Argument length: 0,
  IPv6 Reachability: fc00:0:1::/48 (Metric: 0)
  SRv6 Locator: fc00:0:1::/48 (Metric: 0) standard
    Sub-TLVs:
      SRv6 End SID Endpoint Behavior: End, SID value: fc00:0:1::
        ...
      SRv6 End SID Endpoint Behavior: End.DT6, SID value: fc00:0:1:1::
        ...

f1# show ipv6 route fc00:0:1::/48
Routing entry for fc00:0:1::/48
  Known via "isis", distance 115, metric 10, best
```

The MSDs show 0 since isisd sent none then (decision 5; step 4 sends them). FRR shows no Prefix
Attribute Flags line for the locator, which isisd sends with no flag set.
`test/interop/frr_srv6_test.rb` checks the same in network namespaces
against the FRR the harness runs, 10.5.1 on ospflab and the one CI
installs.

One part of step 2 waits: **`ti_lfa` with `srv6` and no
`segment_routing`** is still refused, since TI-LFA over SRv6 is step 5.
Leaking, the other part that waited, is built in step 3.

## Step 3's gate

Measured 2026-11-28 with `test/interop/frr_srv6_test.rb` in network
namespaces on ospflab, against FRR 10.5.1, isisd at Level 1 with
`fc00:0:1::/48` and FRR with `fc00:0:2::/48`, both 32/16/16/0. FRR
sends its locator in TLV 236 and TLV 27. isisd's `show.routes`:

```json
{"level":1,"prefix":"fc00:0:2::/48","metric":10,"external":false,"up_down":false,
 "next_hops":[{"address":"fe80::9c35:cbff:fe62:f868","interface":"veth0"}],
 "locator":true,"algorithm":0}
```

and in `show.srv6`, FRR's node, with no finding at the level:

```text
capabilities {o: false}, algorithms [0]
locator fc00:0:2::/48 algorithm 0 metric 0, End SID fc00:0:2:: End 32/16/16/0
End.X SID fc00:0:2:1:: End.X, algorithm 0, weight 0, to 0000.0000.0001.00, 32/16/16/0
```

FRR routes to `fc00:0:1::/48` through isisd, as in step 2's gate. The
The two tests together took 14 s. FRR 10.7.1's two
LSPs, uSID and not, are read with no finding as fixtures
(`test/unit/spf/srv6_test.rb`); isisd against a live 10.7.1 waits for
the lab, step 7.

What step 3 decided where the RFCs leave room, each in the code beside
it:

- **TLV 27 is read only with `srv6` set.** Section 5 has locators
  installed "in the forwarding plane of receiving SRv6-capable
  routers"; an isisd without `srv6` routes TLV 236's copy, as a legacy
  router does.
- **Table 1 by base behaviour.** RFC 9800 gives no table of its own and
  sends a receiver to RFC 9352's, so End with NEXT-CSID goes where End
  goes. End.T, which section 7.2 names as not defined for IS-IS, is
  `behavior_unknown`.
- **An End.X SID under a refused locator** goes with it, with no
  `end_x_sid_no_locator` of its own: the locator's finding says why.
- **Leaking.** `Spf::Leak` hands an algorithm 0 locator route to the
  Level 1 originator by the same `leak:` policy as TLV 236, and
  `Spf::Summary` every area locator route to the Level 2 one, summaries
  covering none; each with only the End SIDs the rules let through. A
  route from TLV 27 alone goes on in TLV 27 alone.
- **`policy.srv6`** is not built here: step 3's line in "Work" names
  `show.srv6` and `show.topology` only, so it waits for a later step.
  It is step 6d.

## Step 4's gate

Measured 2026-11-28 with `test/interop/frr_srv6_test.rb` in network
namespaces on ospflab, against FRR 10.5.1: isisd at Level 1 with
`fc00:0:1::/48`, FRR with `fc00:0:2::/48`, a host behind isisd,
2001:db8:203::2, FRR's loopback 2001:db8:ff::2, and `sr0` in each
namespace, which the lab makes (decision 4). isisd's kernel,
`ip -6 route`, isisd's routes:

```
2001:db8:ff::2 via fe80::c09:6fff:feac:150a dev veth0 proto isis metric 21 pref medium
fc00:0:1::  encap seg6local action End dev sr0 proto isis metric 21 pref medium
fc00:0:1:1::  encap seg6local action End.DT6 table main dev sr0 proto isis metric 21 pref medium
fc00:0:1:2::  encap seg6local action End.X nh6 fe80::c09:6fff:feac:150a oif veth0 dev veth0 proto isis metric 21 pref medium
fc00:0:2::/48 via fe80::c09:6fff:feac:150a dev veth0 proto isis metric 21 pref medium
```

So, for each SID kind: End and End.DT6 (`table main`, 254) are /128s on
the dummy, the End.X a /128 to the neighbour's link-local address with
`oif`, all at the level's priority, 21 at Level 1, with no flavor and
no counters. FRR 10.5.1's, for comparison, are End on `sr0` and End.X
with `nh6` and no `oif`:

```
fc00:0:2:: nhid 10  encap seg6local action End dev sr0 proto isis metric 20 pref medium
fc00:0:2:1:: nhid 12  encap seg6local action End.X nh6 fe80::fc1e:39ff:fece:508e dev veth0 proto isis metric 20 pref medium
```

FRR shows isisd's MSDs in `show isis segment-routing srv6 node`:

```
 0000.0000.0001  SPF        126         0                127               127
 0000.0000.0002  SPF        3           3                2                 5
```

The traffic, each headend an `ip route ... encap seg6 mode encap`
the test adds, since isisd heads no SR policy until TI-LFA (step 5):

- **FRR to the host**, `segs fc00:0:1::,fc00:0:1:2::,fc00:0:2::,fc00:0:1:1::`:
  isisd's End, isisd's End.X back to FRR, FRR's End, isisd's End.DT6,
  which hands the ping to the host. 3 of 3.
- **The host to FRR**, `segs fc00:0:2::,fc00:0:2:1::,fc00:0:1:1::` in
  isisd's kernel: FRR's End, FRR's End.X back to isisd, isisd's
  End.DT6, which sends it on to FRR by the main table. 3 of 3. The
  encap route is in table 100, for packets in from `host0`, since
  End.DT6's lookup in the main table would take it again.
- **A SID nobody gave out**, `segs fc00:0:1:99::,fc00:0:1:1::`: the ping
  is lost, so the SIDs are what carried the others.

Every list ends in isisd's End.DT6: FRR 10.5.1 gives no decapsulating
SID without a VPN. The three tests took 24 s.

What step 4 decided where the design leaves room:

- **One SID table for both levels**, `Forwarding::Srv6Table`, through
  the first level's adapter, as the label table is: one `Srv6::Local`
  serves both levels, so a SID both have goes in once, Level 1's.
- **The SIDs sit at the adapter's priority**, so `flush` at start
  removes an earlier run's with its routes.
- **A refused SID** is logged once at warn, event kind `srv6`, and tried
  again on the next run; `show.srv6` says each SID's `kernel` state.
- **No dummy, no SIDs**: `Router::Host#srv6` checks `sr0` exists and is
  up; without it isisd logs an error with the `ip link add` line, and
  `show.srv6` says `kernel: refused` with the reason. The locators,
  SIDs and routes are still advertised and installed.
- **No SID allocated event**: a SID's function is given out when the
  originator builds its LSP; the events are installed, refused and
  withdrawn.

## Step 5's gate

Measured 2026-11-28 on ospflab, Linux 7.0.0-43-generic, iproute2 6.19.0.

**Q the destination's own node, the two ways out** (decision 2). In
namespaces `s5m-a`, `-q` and `-h`, deleted after: A the headend, Q with
2001:db8:9::1/128 on lo and an End.DT6 SID on `sr0`, H a host behind
Q. Pings from A, 3 each, after a ping warmed each neighbour:

| Q's decap | to Q's own address | to H, behind Q |
| --- | --- | --- |
| `End.DT6 table 254` | 0 | 3 |
| `End.DT6 table 255` (local) | 3 | 0 |
| `End.DT6 table 254`, and `local 2001:db8:9::1 dev lo table main` | 3 | 3 |
| H.Encaps to Q's address itself, SRH Segments Left 0, `seg6_enabled` 0 or 1 | 0 | |

Without the local route in main, 0 of 3 twice; with it, 3 of 3 twice.
The kernel has the address in its local table and, for a /128 on lo, a
unicast route in main (`proto kernel metric 256`); End.DT6's lookup in
main finds neither as local. So isisd puts each of its global IPv6
addresses inside its `ipv6_prefixes` in its main table as a local route,
at its priority, with `decap` on (`Forwarding::Srv6Table`, `local`).
`ip -6 route show table main` does not list it; `table all` does:
`local 2001:db8:ff::3 dev lo proto isis metric 21 pref medium`.

**The kernel routes an SRv6 backup by its first SID.** In namespaces
`s5g-a`, `-b` and `-c`, A with links to B and C and its route to the
first SID's locator through B: a route `encap seg6 mode encap.red segs
2 [ fc00:0:9::1 fc00:0:9::2 ] via fc00:ac::2 dev ac` sent the ping to B,
captured there, and nothing to C. The route's gateway and device are not
used. So `Spf::Srv6Backups` checks this system's own route to the first
SID: where it crosses the failure, the list starts with the first hop's
End SID, when the route to that avoids it, or the destination is
unprotected, `first_sid_through_failure`. The backup is installed with
the first hop's interface and no gateway, as iproute2 takes it.

**The gate**, `test/interop/kernel_srv6_test.rb`: the topology
`ti_lfa_p_and_q_adjacent` in network namespaces (`TopologyLab`, `srv6:
true`), isisd on all five with SRv6 and no SR-MPLS, each installing its
routes and SIDs, and a host H behind S. S protects its link to F. Its
repair to D's loopback is case 5.3, P = B and Q = D, the destination's
own node: B's End.X SID to D, B's End SID left out before it, then D's
End.DT6. S's kernel:

```
2001:db8:ff::3 via fe80::... dev toF proto isis metric 21 pref medium
2001:db8:ff::3  encap seg6 mode encap.red segs 2 [ fc00:0:5:2:: fc00:0:3:1:: ] dev toA proto isis metric 121 pref medium
```

H pings D every 5 ms, 1000 of them; S's isisd is stopped (SIGSTOP), and
1 s in, F's end of the link goes down, so S's end loses carrier. D
counts the echo requests it gets (`Icmp6InEchos`), so the loss is the
protected direction's. Ten runs: 0, 0, 0, 0, 64, 0, 1, 1, 0 and 99 lost,
so 0 to 0.5 s; each ended with `ip route get` taking the backup:

```
2001:db8:ff::3 from ::  encap seg6 mode encap.red segs 2 [ fc00:0:5:2:: fc00:0:3:1:: ] dev toA proto isis src 2001:db8:ff::1 metric 121 pref medium
```

The test waits first until every isisd has its SIDs in its kernel and
100 of 100 pings reach D. Without that wait, two runs of five lost over
900 packets with the network still converging, before anything failed.
And the lab waits for every interface's link-local address before it
starts isisd: one started sooner sent hellos with no TLV 232, so its
neighbours had no IPv6 next hop through it, which in four runs of five
left S's End.X SID to F out of the kernel.

What step 5 decided where the design leaves room:

- **A node's End SID before another of its SIDs is left out**, P's
  before P's End.X and Q's before Q's End.DT6 (section 7.2). So case
  5.2 is Q's End.DT6 alone.
- **The depth** is the kernel's H.Encaps MSD, 127, not SR-MPLS's 30.
- **IPv4 routes** keep their MPLS backups with `segment_routing`; IPv6
  routes take SRv6's when `srv6` is set, so `ti_lfa` is taken with
  either. `show.ti_lfa` gives each row its `data_plane`.
- **`show.routes`** gives an SRv6 backup `sids` and `mode` in place of
  `labels`; the other fields are as for MPLS.
- **Node protection** runs as for MPLS, the same `ti_lfa: node` and link
  fallback; the gate measures a link.

## Step 9, measured

ospflab, Linux 7.0.0-43-generic, iproute2 6.19.0, 2026-12-01, before
any uSID code. Three network namespaces, S, B and D, in a line, deleted
after; no lab was touched. The block is `fc00:0::/32`, B's locator
`fc00:0:2::/48` and D's `fc00:0:3::/48`, 32, 16, 16 as `usid-f3216`.
S sends H.Encaps.Red to D's loopback, D answers plainly, and a capture
on D's interface gives the outer Destination Address after B.

On B and D, the uN, as FRR 10.7.1 installs it:

```
fc00:0:2::/48  encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0
```

On D, the End.DT6 with no flavor, and the local route step 5 found it
needs, at a metric under the kernel's own route to the address (256);
at 1024 the kernel's won and D answered "unreachable route":

```
fc00:0:3:1::  encap seg6local action End.DT6 table main dev sr0
local 2001:db8:ff::3 dev lo table main metric 1
```

B's uA to D was tried three ways, each with `nh6` D's address:

| Case | Segments | DA at D | Pings |
| --- | --- | --- | --- |
| uN(B), End.DT6(D), not compressed | `fc00:0:2::`, `fc00:0:3:1::` | `fc00:0:3:1::` | 3 of 3 |
| one container: uN(B), D's End.DT6 | `fc00:0:2:3:1::` | `fc00:0:3:1::` | 3 of 3 |
| one container: uN(B), uN(D), End.DT6 at `fc00:0:3:d000::/64` | `fc00:0:2:3:d000::` | `fc00:0:3:d000::` | 3 of 3 |
| uA `fc00:0:2:e000::/64` with `nflen 16`, FRR's form, in a container | `fc00:0:2:e000:3:1::` | `fc00:0:e000:3:1::` | 0 of 3 |
| the same uA alone, then End.DT6 | `fc00:0:2:e000::`, `fc00:0:3:1::` | `fc00:0:e000::` | 0 of 3 |
| uA `/64` with `nflen 32`, in a container | `fc00:0:2:e000:3:1::` | `fc00:0:3:1::` | 3 of 3 |
| the same uA alone, then End.DT6 | `fc00:0:2:e000::`, `fc00:0:3:1::` | `fc00:0:3:1::` | 3 of 3 |
| the same uA, uN(D), End.DT6 `d000` | `fc00:0:2:e000:3:d000::` | `fc00:0:3:d000::` | 3 of 3 |
| uA as a local CSID, `fc00:0:e000::/48` `nflen 16`, after uN(B) | `fc00:0:2:e000:3:1::` | `fc00:0:3:1::` | 3 of 3 |

What this shows:

- **`nflen` is how far the kernel shifts.** With the uA at `/64` and
  `nflen 16`, the kernel takes the uA's function as the next CSID: the
  DA leaves B as `fc00:0:e000::`, which nothing routes. That is the
  route FRR 10.7.1 installed for its uA ("Measured on FRR 10.7.1"),
  whose SID Structure says node 16 and function 16. Whether FRR itself
  then drops a packet sent to its uA was not measured here: only the
  route it installed, in our kernel. The fault matrix's uSID entry
  measures FRR (step 9b).
- **With `nflen` the uA's node and function, 32, it works** alone and
  compressed, as does RFC 9800 5.2's local CSID after the uN. The first
  matches the SID Structure isisd advertises with the SID, so a source
  that compresses by RFC 9800 6.2 (S03, the SID's own LNFL) builds what
  the kernel forwards.
- **A plain End.DT6 can end a container** (9800 4.1: "the last CSID in
  the sequence is not required to have the NEXT-CSID flavor"): a `/128`
  at its function, taken by 6.2's S12.

### Step 9's design

From the measurement above, and from I3, "with `lblen` and `nflen` from
the structure":

- **Configuration.** A locator takes `usid: true`, the structure
  `usid-f3216`: block 32, node 16, function 16, argument 0, the lengths
  RFC 9800 section 4.1 says an implementation "MUST support". Other
  lengths with `usid` are refused, by name, until a lab needs them.
- **uN**: End with NEXT-CSID, behaviour 43, the SID the locator with
  function 0, installed as the locator's `/48`, `flavors next-csid lblen
  32 nflen 16` on the dummy. Its SID Structure: block 32, node 16,
  function 0, argument 80 (RFC 9800 6.1: "The AL is equal to
  128-LBL-LNL-FL").
- **uA**: End.X with NEXT-CSID, behaviour 52, one per adjacency and
  algorithm, at the same functions as End.X today, from 2, installed as
  a `/64`, `flavors next-csid lblen 32 nflen 32`, to the neighbour's
  link-local address with `oif`. Its SID Structure: 32, 16, 16, 64. Not
  FRR's `nflen 16`, which the measurement above found to mangle the DA.
- **End.DT6** stays behaviour 18 at function 1, a `/128`, structure 32,
  16, 16, 0: the CSID a repair ends on, by S12.
- **Reading** needs nothing new: the codec reads 43 and 52, and the
  locator routes the same.
- **Step 9a** is the above: configuration, origination, the kernel, the
  view. Built 2026-12-01: `usid: true` on a locator, refused with any
  other structure; the uN, uA and End.DT6 with their behaviours and SID
  Structures; `Forwarding::Netlink` writes the NEXT-CSID flavor as
  iproute2 6.19 does, captured with strace; `show.srv6` gives a locator
  `usid` and a flavored SID its `prefix`, `lblen` and `nflen`.
  `test/interop/kernel_usid_test.rb` installs them through isisd on
  `ti_lfa_p_and_q_adjacent` and pings D's loopback from S through B's
  uA and D's End.DT6, in one container and as two SIDs. A repair still
  names each SID uncompressed, which the kernel forwards (the table
  above, uA alone). **Step 9b** compresses TI-LFA's repair lists by RFC 9800 6.2:
  consecutive NEXT-CSID SIDs whose structure 6.1 calls valid, in
  containers, the End.DT6 taken in by S12; a SID with an invalid
  structure, FRR's with argument 0, goes uncompressed. Then the fault
  catalog's third SRv6 topology, a repair through a uSID node, against
  FRR.
- **Step 9b, built 2026-12-01.** `Spf::NextCsid` is 6.2's S01 to S16
  (read 2026-12-01): a run of NEXT-CSID SIDs, each valid by 6.1 with
  argument 0, in containers, each following SID's node and function at
  the top of what is left while its block is the container's and its
  LNFL fits, and the SID after the run taken in whole when its node,
  function and argument fit (S10 to S15); anything else as it is.
  `Spf::Srv6Backups` compresses each repair after its three rules, so
  the first SID's route is checked on the uncompressed list, which
  routes by the same locator, and the depth is the containers'. A
  backup keeps, for show.routes and show.ti_lfa, `segments`, the SIDs
  each container carries, when one carries more than one. The kernel
  takes such a backup: `kernel_usid_test.rb` has S's container, B's uA
  and D's End.DT6, `fc00:0:5:3:3:1::`, take over on carrier loss with
  S's isisd stopped, 1000 of 1000 pings at 5 ms reaching D on its
  first run. The simulator's `srv6` takes `usid: true`. The catalog
  has two uSID topologies, `ti_lfa_srv6_usid`, one container, and
  `ti_lfa_srv6_usid_figure_1`, three CSIDs filling 80 of 96 bits so the
  End.DT6 goes apart: both on simulated wires and in the fault matrix.

## The design

### Wire format

New classes, each registered under its parent, built four ways, with
`encode`, `parse`, `to_hash`, `to_s`, an entry in
`test/unit/to_hash_catalog.rb`, and hex tests from the RFC layouts and
from FRR 10.7.1's LSP above:

| Where | Type | Class | RFC |
| --- | --- | --- | --- |
| top | 27 | `Tlv::Srv6Locator`, entries of `Srv6Locator::Entry` | 9352 7.1 |
| TLV 27 | 5 | `SubTlv::Srv6EndSid` | 9352 7.2 |
| TLV 22 | 43 | `SubTlv::Srv6EndXSid` | 9352 8.1 |
| TLV 22 | 44 | `SubTlv::Srv6LanEndXSid` | 9352 8.2 |
| sub-TLVs 5, 43, 44 | 1 | `SubTlv::Srv6SidStructure`, a sub-sub-TLV | 9352 9 |
| TLV 242 | 25 | `SubTlv::Srv6Capabilities` | 9352 2 |
| TLV 242 | 23 | `SubTlv::NodeMsd` | 8491 2 |
| TLV 22 | 15 | `SubTlv::LinkMsd` | 8491 3 |
| TLVs 27, 135, 236 | 4 | `SubTlv::PrefixAttributeFlags`, X R N, and A at bit 4 | 7794 2.1, 9352 6 |

Points the classes must keep:

- **The locator** is written in the fewest octets for Loc-Size, as TLV
  236's prefix is. A Loc-Size of 0 or over 128 is kept and replayed;
  the parse reads `(size + 7) / 8` octets, capped at 16, and keeps
  what follows as it is. Building never validates.
- **TLV 27's sub-TLV list is framed by a length octet always**, as TLV
  22's is, not behind a bit as TLV 135's is. The Locator TLV joins the
  prefix sub-TLV registry (9352 11.1.2), so the Prefix Attribute Flags
  class registers once under 27, 135 and 236.
- **One registry of behaviours**, `ISIS::Srv6::BEHAVIORS`, from RFC
  8986's table 10.2.2 and RFC 9800's 12.1: number, name and flavors.
  The SID classes keep the number; `to_s` and `to_hash` give the name,
  and the number when the name is unknown.
- **Flags** hash as letters, `flags: ["B"]`, with `reserved:` when an
  unnamed bit came set, as the SR-MPLS classes do.
- **TLV 242's Router ID stays IPv4.** RFC 7981 section 2 allows 0.0.0.0
  with an IPv6 TE Router ID for a node without IPv4. isisd's labs are
  dual stack, so that waits; see "Out of scope".

### Configuration

```yaml
ipv6: true                    needed by srv6
router_id: 10.255.0.1         as today
srv6:                         SRv6, RFC 9352; off when absent
  locators:
    - name: main
      prefix: fc00:0:1::/48
      algorithm: 0            0 now; 128 to 255 with flex-algo
      structure: { block: 32, node: 16, function: 16, argument: 0 }
  interface: sr0              the dummy the End and End.DT6 SIDs sit on
  decap: true                 an End.DT6 SID per locator, for TI-LFA
  receive_policy: rfc         rfc, strict or lenient (Validation)
interfaces:
  - name: eth1
    end_x: true               default true when srv6 is set
    ti_lfa: link              as today; with srv6, the repair is SRv6
```

- **`srv6` absent means SRv6 off.** No TLV 27, no sub-TLV 25, no
  seg6local route. Today's LSPs stay byte for byte the same.
- **`srv6` needs `ipv6: true`**, and is refused without it, by name.
- **A locator's prefix** must be IPv6, its length the sum of `block`
  and `node`, and `block + node + function + argument` at most 128
  (8986 3.1). Two locators must not overlap. A locator prefix that is
  also one of `ipv6_prefixes` is refused: the locator already goes in
  TLV 236 (below).
- **`interface`** names a dummy device that must exist. The host
  checks it in `/sys/class/net` at start, and isisd logs an error and
  installs no SID if it is missing. isisd does not create it: the lab
  does, as FRR's labs do. See "Decisions", 4.
- **SR-MPLS and SRv6 may run together.** `segment_routing` and `srv6`
  are independent. With both, `ti_lfa` builds the MPLS backup for IPv4
  routes and the SRv6 backup for IPv6 routes (below). Today `ti_lfa`
  is refused without `segment_routing` (`Router.ti_lfa`); it is taken
  with either from then on.
- An unknown key under `srv6` is refused, as today for `interfaces`.

### Origination

- **SRv6 Capabilities** in TLV 242, O clear, one per level. TLV 242 is
  sent when `segment_routing` or `srv6` is set.
- **SR-Algorithm** lists 0, as today. With flex-algo, it lists each
  algorithm isisd takes part in, for SR-MPLS and SRv6 alike (9350 11.1).
- **TLV 27** per level: each locator, its metric 0 (as FRR), D clear,
  its algorithm, and its sub-TLVs: Prefix Attribute Flags (N clear, A
  clear, X clear: 9352 7.1's SHOULD), then the End SID, then the
  End.DT6 SID when `decap` is set. Each SID carries a SID Structure
  from the locator's `structure`.
- **The locator in TLV 236 too**, at the same metric, for algorithm 0
  only (9352 section 5).
- **End.X** in each TLV 22 entry to an adjacency that is Up and has
  `end_x`: one SID, behaviour End.X, algorithm 0, weight 0, B clear,
  P clear. On a LAN, LAN End.X SIDs in the TLV 22 entry to the DIS, one
  per neighbour (8.2).
- **Function allocation**, per locator: 0 for End, 1 for End.DT6, then
  2 upwards for End.X, an adjacency keeping its function while it is
  up. FRR uses 0 and then 1 for End.X (measured), so the two are told
  apart in a capture.
- **MSDs** are sent only once measured (see the kernel section). Until
  then, none: section 4 says a missing Max SL means 0, which only stops
  a headend that reads it from sending isisd an SRH. The open
  questions ask whether that wait is acceptable. Since step 4, TLV 242
  carries a Node MSD with Max SL 126, Max H.Encaps 127 and Max End D
  127 ("The MSDs, measured").
- **Leaking.** A locator leaked from Level 2 to Level 1 keeps its
  algorithm and metric rules, sets D, and carries Prefix Attribute
  Flags with R set (9352 7.1's MUST). Leaking follows `leak:` as for
  TLV 236. Summaries do not cover locators in the first version.

### Calculation

The locators join the existing calculation; SPF itself does not
change.

1. **Read each node's SRv6 state** from its LSPs: SRv6 Capabilities,
   the algorithms, its locators per algorithm, and its End, End.X and
   End.DT6 SIDs. A new reader, `Spf::Srv6`, beside `Spf::Labels`, runs
   after each level's SPF and runs the SRv6 rules in `validation.rb`.
2. **Locator routes.** `read_prefixes` reads TLV 27 entries of
   algorithm 0 as it reads TLV 236's, with the locator's metric and its
   D bit as up/down. Where the same prefix comes in TLV 236 from the
   same node, the TLV 236 entry is kept and the TLV 27 one only marks
   the route as a locator (9352 section 5's MUST). A locator of another
   algorithm is not read here; see "Flex-algo locators".
3. **Locators of nodes without SRv6 Capabilities are still routed.**
   Section 5 asks SRv6-capable routers to install them; it does not
   make the sender's capability a condition. The route is an IPv6 route
   like any other.
4. **Other nodes' SIDs are never installed** (section 5). They are kept
   for the view and for TI-LFA.
5. **Our own SIDs**: End and End.DT6 on `interface`; each End.X to its
   neighbour's link-local address with `oif`, as FRR does. Nothing for
   our own locator beyond its SIDs, as FRR 10.7.1 does.

The result is an SRv6 table per level, `{sid:, behavior:, kind: :end |
:end_x | :decap, adjacency:, locator:}` for our own SIDs, and per node
its locators and SIDs.

### Forwarding

`Forwarding::Netlink` gains two encaps:

- **seg6local**, `LWTUNNEL_ENCAP_SEG6_LOCAL` (7): `SEG6_LOCAL_ACTION`
  with the kernel's action number (End 1, End.X 2, End.DT6 7), then
  `SEG6_LOCAL_NH6` and `RTA_OIF` for End.X, `SEG6_LOCAL_TABLE` 254 for
  End.DT6. A /128, IPv6, protocol 187, on the `interface` dummy or the
  End.X's interface.
- **seg6**, `LWTUNNEL_ENCAP_SEG6` (5): a `seg6_iptunnel_encap`, the mode
  (encap.red, 3) then an SRH (`struct ipv6_sr_hdr`, `seg6.h`), for
  TI-LFA's backups. No gateway: the kernel routes the first SID.

`Forwarding.operations` diffs the SRv6 table as it diffs label tables.
The exact octets are checked against `ip -6 route` in a network
namespace, as the MPLS encoder was, before the encoder is written: the
routes in "Measured in the kernel" are the fixtures.

**The host.** `Router::Host#srv6` checks the dummy exists and is up.
isisd sets nothing for seg6local, since `seg6_enabled` is not needed
(measured). The outer source address of a backup is the kernel's
`tunsrc`; the labs set it to the loopback with `ip sr tunsrc set`,
since setting it from isisd needs generic netlink. isisd logs the
address it expects at start.

### TI-LFA over SRv6

`Spf::TiLfa` is unchanged: it gives P, Q and segments. A new
`Spf::Srv6Backups`, beside `Spf::Backups`, turns them into a SID list
for each IPv6 route behind a protected adjacency:

- `[:node, X]` becomes X's End SID; `[:adj, X, Y]` becomes X's End.X SID
  to Y. 9855 7.2: no node SID is needed before an End.X SID, since it is
  routed by X's locator. So in case 5.3 and 5.4 the list may start with
  P's End.X SID and leave P's End SID out. That is shorter, and the
  first build does it.
- **The list ends in a decapsulating SID.** The kernel drops a packet
  whose last SID is an End with an IPv6 packet inside (measured: errors
  3), and takes no USD flavor. So the last SID is Q's End.DT6, and Q
  forwards the inner packet on its own table, which after the failure
  is the post-convergence path by Q's definition.
- **Where Q is the destination's own node**, Q's End.DT6 with `table
  254` cannot deliver to Q itself (measured: "unreachable route"). The
  step measures two ways out before it builds either: the decap SID on
  a lookup that sees local addresses (an `ip -6 rule`, or `table 255`
  then 254), or ending the list one SID earlier, at the node before Q,
  when that node's own path to Q avoids the failure. Until then such a
  destination is unprotected, with the reason `decap_local`. **Step 5
  measured them and took the first**: a local route for each of Q's own
  addresses in its main table ("Step 5's gate"). The second rarely
  applies: Q is the first node after P in Q-space, so when Q is the
  destination no node between P and it is in Q-space, and its own path
  may cross the failure. `decap_local` is not used.
- **A node without an End.DT6 SID**, FRR today, cannot be Q. The route
  is unprotected with the reason `no_decap_sid`, unless another Q is
  found. FRR does not advertise one in IS-IS (measured: End only).
- The backup is a second IPv6 route at the route's priority plus 100,
  `encap seg6 mode encap.red`, out of the first hop's interface, as
  today's IP backups. The kernel takes it on carrier loss (measured).
- **SRv6 traffic itself is protected too.** A route to another node's
  locator is an IPv6 route, so its backup is built the same way. Unlike
  a label route, it has a metric, so the kernel switches it with no
  daemon. That is a gain over SR-MPLS's label routes.
- **IPv4 routes** keep their MPLS backup when `segment_routing` is set.
  Carrying IPv4 over an SRv6 repair needs End.DT4 or End.DT46, which
  were measured only over a VRF. Not in the first version.
- `show.ti_lfa` gains `data_plane: srv6` and `sids` beside `labels`.

### Flex-algo locators

This is where this spec meets `docs/design/flex-algo.md`, approved and
merged on 2026-11-25 (#134). Its "Out of
scope" lists "SRv6 flex-algo (P6)", so this spec owns it. It builds on
flex-algo's steps 4 (selection and participation) and 5 (the
calculation), and comes after them:

- **Participation** is flex-algo's: the SR-Algorithm sub-TLV, shared by
  SR-MPLS and SRv6 (9350 11.1). Nothing new.
- **A locator per algorithm.** `algorithm: 128` on a locator, for an
  algorithm in `flex_algo`. It is sent in TLV 27 only, never in TLV 236
  (9352 section 5's SHOULD NOT), and only while isisd takes part.
- **Its route comes from the algorithm's tree.** Flex-algo's
  calculation gives "routes keyed by prefix ... for the label table
  only. No IP route comes from an algorithm." **That changes here**: a
  locator of algorithm K is installed as an IPv6 route from K's tree
  (9350 14.2's MUST). It is the one kind of IP route an algorithm
  gives. A locator of an algorithm isisd does not take part in is not
  installed (14.2's MUST NOT). Flex-algo's spec should say so in its
  calculation section once both are approved.
- **The metric** is the locator's own; a FAPM in TLV 27 is ignored and
  reported (9350 section 8).
- **End.X SIDs per algorithm.** One End.X per adjacency per algorithm
  whose pruning keeps the link, from that algorithm's locator, with the
  algorithm in the SID. 9352 section 8: the algorithm is in each SID.
  Flex-algo lists "Flex-algo-specific Adj-SIDs" out of its scope for
  MPLS, since RFC 9350 has none. For SRv6 they are needed: 9350 14.2
  says LFA paths "MUST only use SRv6 SIDs advertised specifically for
  the given Flex-Algorithm".
- **TI-LFA per algorithm** uses flex-algo's graph per algorithm, and K's
  End, End.X and End.DT6 SIDs only.
- **The two longest-match hazards** of 9352 section 5 (another locator,
  or a TLV 236 prefix, longer than the locator) are reported as
  findings, not prevented.

**Built in step 8**, 2026-12-01, as above, with these choices the list
did not make:

- **`flex_algo` takes `srv6` alone.** It needed `segment_routing`, since
  participation is SR-Algorithm; 9350 11.1 shares that sub-TLV between
  SR-MPLS and SRv6, so either will do now. `algorithm_sids`, which are
  Prefix-SIDs, still need `segment_routing`. With `srv6` alone, TLV 242
  lists 0 and each algorithm taken part in, and carries the FADs, as
  `SegmentRouting#capabilities` does.
- **A locator's `algorithm`** is 0 or one of `flex_algo`'s; anything
  else is refused by name, algorithm 1 included (strict SPF is not run).
- **K's tree reads K's locators**, beside the Prefix-SIDs of K it read,
  with the locator's metric; a FAPM is ignored (9350 section 8) and a
  locator with D set is read too, at its metric: section 13.1, "the
  Metric field in the Locator TLV of IS-IS MUST be used irrespective of
  the M-flag". Those routes go into the IP routes, from K's tree, in
  place of any algorithm 0 route to the same prefix (14.2's MUST is about
  the locator). `show.routes` gives them `algorithm` K, and `show.flex_algo`
  `locator: true`.
- **End.X SIDs per algorithm** come from the first locator of that
  algorithm, at functions from 2 of it. Whether K keeps a link is
  9350 section 13's rules on the link's own attributes and IGP metric
  (`Spf::Calculation.flex_link`, shared with the calculation), asked of
  the winning FAD; a new winning FAD regenerates the LSP. A simulated
  system selects no FAD, so it keeps every link.
- **Our own SIDs of K are installed while our own LSP carries them**:
  the locator only while isisd takes part in K, its End.X SIDs only on
  links K keeps. `Spf::Srv6` reads that from our own LSPs, as anyone's.
  Algorithm 0's are as before.
- **An event of kind `srv6`**, `advertised` or `withdrawn`, with the
  locator and the algorithm, when taking part in K starts or stops our
  K locator. The others the spec lists (a locator learned or withdrawn,
  a SID installed or refused, a finding) carry the algorithm already.
- **The longest-match finding** stays one, `locator_not_longest`, its
  text naming which hazard: "another locator, P of algorithm K" or "a
  prefix, P". It is checked for algorithm 0's locators and for the
  locators routed from a flex-algo's tree, not for those of an algorithm
  isisd takes no part in, which it does not install.
- **The simulator**: `srv6` gains `flex_blocks`, a block per algorithm,
  and a router `flex_locators`, its own per algorithm (`docs/simulator.md`).
- **The fault catalog**: `ISIS::Fault::SRV6_FLEX_ALGO`, flex-algo's
  topologies over SRv6, and `SRV6_FLEX_TOPOLOGIES`, one of SRv6
  flex-algo's own, `fa_srv6_ti_lfa_end_x`, whose repair needs an End.X
  SID of 128 (`docs/protocol-testing.md`). They run on simulated wires
  (`test/unit/fault_srv6_flex_topology_test.rb`) and in network
  namespaces, isisd alone, for the fault matrix
  (`test/interop/srv6_flex_algo_topology_test.rb`, "SRv6 flex-algo
  topologies").

### API and CLI

- New `show.srv6`: our locators, our SIDs with behaviour, function and
  state in the kernel; per level, each node's capabilities, locators
  and SIDs; and the findings.
- `show.routes`: an IPv6 route gains `locator: true` when it came from
  TLV 27, and `algorithm`.
- `show.topology`: each node gains `locators` and `end_sids`, each link
  `end_x_sids`.
- `show.ti_lfa`: `data_plane` and `sids` (above).
- `show.routes`: an IPv6 route's `backup` gains `sids` and `mode`
  (`encap.red`) where an MPLS backup has `labels`; `case`, `protects`,
  `path`, `p` and `q` stay as they are.
- `show.overview` gains `srv6: true` when `srv6` is configured.
- A new event kind, `srv6`, beside `sr`: a locator learned or
  withdrawn, a SID of ours allocated, installed, refused by the kernel
  or withdrawn, and a finding.
- `policy.srv6`: a locator added or withdrawn while isisd runs, for
  scenarios. Checked as the file is.
  Built in step 6d: `{ advertise: a locator }` or `{ withdraw: its
  name }`, each checked as the file's `srv6` is, by the same code
  (`Srv6::Local.locator` and `.check`). The last locator is not
  withdrawn: `srv6` needs one. A locator advertised gives End and
  End.DT6 SIDs; End.X SIDs come from the first of each algorithm (step
  8), so withdrawing that one moves them to the next. Each is an event of
  kind `srv6`, `advertised` or `withdrawn`.
- `api.info` lists the new methods; routescope greys what an older
  isisd lacks.
- `isis-cli show srv6`.

New fields are added; none is renamed or removed.

### The simulator

The simulator's systems use the same originator. Its topology gains an
`srv6` section, as `segment_routing` is today:

```yaml
srv6:
  block: fc00:0::/32            each system's locator is block:N::/48
  structure: { block: 32, node: 16, function: 16, argument: 0 }
```

With it, each simulated system advertises a locator, its End SID, an
End.DT6 SID, and an End.X per link. A router may give its own
`locator:`. With flex-algo, as built in step 8, a system with
`flex_algo` advertises a locator per algorithm, numbered in that
algorithm's `flex_blocks` or given by its `flex_locators`. isis4r-sim
installs nothing: the simulated systems have no data plane.

### routescope

What routescope shows is a routescope specification of its own,
`docs/design/srv6-views.md` there, written after this one is approved.
It is not written here. What it will cover:

- the locators per node, and the SIDs with their behaviour, as a table
  beside `mpls_labels`, read from `show.srv6` on isisd, from FRR's
  `show segment-routing srv6 locator` and `show isis segment-routing
  srv6 node`, and from the kernel's `ip -j -6 route` (`seg6local` and
  `seg6` encaps, as above);
- seg6 routes, a backup's SID list, checked against the kernel as the
  Backup columns' Kernel check is for labels;
- a SID list on the map, as the TI-LFA repair path is drawn;
- scenario conditions and MCP actions: a locator route present, a SID
  installed, a backup's SIDs, `policy.srv6`.

## Built to the conventions

routescope's `docs/design/protocol-conventions.md`, part by part.

### 1. The codec

The classes above, on the object contract, each in the `to_hash`
catalog and in `docs/building-objects.md`, whose test finds them. FRR
10.7.1's uSID LSP is the first fixture, captured again in the codec's
pull request as `test/fixtures/frr-10.7.1-l2-lsp-srv6-usid.hex`, and
an uncompressed one beside it.

### 2. Validation on receive

New rules in `validation.rb`, run by `Spf::Srv6` on the decoded
database. Each with its clause and an action per policy:

| Finding | Channel | Clause | `:rfc` | `:strict` | `:lenient` |
| --- | --- | --- | --- | --- | --- |
| `locator_size_invalid` | errors | 9352 7.1, Loc-Size outside 1 to 128: "The entire TLV MUST be ignored" | ignore the TLV | ignore the node's SRv6 | use what parses |
| `locator_algorithm_conflict` | errors | 7.2, one MTID/locator, two algorithms: "all TLVs ... MUST be ignored" | ignore those TLVs | ignore the node's SRv6 | use the first |
| `end_sid_outside_locator` | errors | 7.2: "MUST be ignored" | ignore the SID | ignore the node's SRv6 | use |
| `end_x_sid_no_locator` | errors | 8: not "a subnet of a Locator with matching topology and algorithm" | ignore the SID | ignore the node's SRv6 | use |
| `sid_structure_twice` | errors | 9: "the parent sub-TLV MUST be ignored" | ignore the SID | ignore the node's SRv6 | use the first |
| `sid_structure_too_long` | errors | 9: a sum over 128 bits | ignore the SID | ignore the node's SRv6 | use |
| `behavior_not_allowed` | errors | 10: "MUST NOT be advertised" where Table 1 says N | ignore the SID | ignore the node's SRv6 | use |
| `behavior_unknown` | gaps | 7.2, 8.1: "ignored by the receiver" | ignore the SID | ignore the SID | ignore the SID |
| `anycast_and_node` | errors | 6: A and N set, "MUST ignore the N-flag" | ignore N | ignore the prefix | use both |
| `x_flag_mismatch` | errors | 6: TLV 236's flags "MUST be preferred" | use TLV 236's | ignore the locator | use TLV 27's |
| `fapm_in_locator` | errors | RFC 9350 8: "MUST be ignored" | ignore the FAPM | ignore the locator | ignore the FAPM |
| `locator_not_longest` | inconclusive | 9352 5: the locator must be the longest match | report | report | report |

`behavior_not_allowed` has no receiver action in 9352. Ignoring the SID
matches 7.2's treatment of an unsupported behaviour, and is the
answer taken at approval ("Decisions", 6).

### 3. Negative tests: the fault catalog

A fifth group, `SRV6`, in `ISIS::Fault`: an LSP with one wrong thing
in its SRv6 data, everything else correct, one entry per finding above
but `locator_not_longest`. A test checks the catalog and the rules
agree, as for SR-MPLS. Then:

- **Topologies**: TI-LFA's catalog topologies, run again with SRv6
  SIDs, each with the SID list RFC 9855 7.2 expects, written by hand.
  Plus three of SRv6's own: Q without an End.DT6 SID (unprotected,
  `no_decap_sid`), Q the destination's node (`decap_local`, until the
  step's measurement decides), and a repair through a uSID node named
  as single-CSID containers. **Built in 6c** as
  `ISIS::Fault::SRV6_TI_LFA` and `SRV6_TOPOLOGIES`: every topology but
  `ti_lfa_one_way`, and the first of the three,
  `ti_lfa_srv6_no_decap_sid`. The second needs no entry of its own:
  step 5 protected it with a local route at Q, and
  `ti_lfa_p_and_q_adjacent` is that case. The third waits for uSID,
  step 9. RFC 9855 7.2 gives less than the lists need: it says only
  that no Prefix-SID precedes an Adjacency SID. The End.DT6 at the end
  and the rule on the first SID are this design's, from what the
  kernel did, and each list says which rule made it
  (`docs/protocol-testing.md`). Two answers follow from the first-SID
  rule: on `ti_lfa_figure_1` S reaches R1's locator by N1 too, the
  failed node, so N2's End SID goes first; on `ti_lfa_figure_2` R2
  reaches every SID of R7's through R3, the failed node, so there is
  no repair, `first_sid_through_failure`. FRR 10.5.1 as the PLR, with
  SRv6 and TI-LFA on, shows no SRv6 backup on any of them, and on
  `ti_lfa_neighbor` a plain next hop through N, 5.1's empty list
  (measured 2026-11-30).
- **Behaviours**, in the simulator: a locator that flaps
  (`locator_flap`), End.X SIDs that change value every interval
  (`end_x_change`), and a locator advertised by two systems without the
  A flag (`locator_shared`). Read in step 6: section 6 gives no rule
  for that last one. It makes a locator anycast when "at least one of
  them sets the A-flag", and node specific when it is "advertised by a
  single node and without an A-flag"; two nodes without A are neither.
  So the behaviour records what each router does. This list said
  section 6 called it node specific; that was the paraphrase, not the
  clause.

### 4. The injector

isis4r-sim's `/api/fault` and `/api/plan` take the `SRV6` cases, with
`router` and `locator` as parameters. `/api/behave` takes the three
behaviours. Two new actions, `/api/locator.withdraw` and
`/api/locator.advertise` with `router`, withdraw or advertise a
simulated system's locator, as `prefixes.withdraw` and
`prefixes.advertise` do a prefix group; the same name and form as the
other actions, `sim.locator.withdraw` on the socket. All under the
`X-ISIS4R` header rule the other POSTs follow. An SRv6 case goes on a
locator of its own, `fc00:f:N::/48` unless `locator` gives one, beside
the system's own, whose Router Capability it keeps
(`docs/simulator.md`).

### 5 to 7. API, configuration, CLI

Above. An unknown key is refused, as `interfaces` is today.

### 8. Time

Nothing new runs on a timer. The SRv6 reader runs after SPF, which is
on the injected clock. The time guard needs no new entry.

### 9. Logs and capture

At info: a locator learned or withdrawn, a SID installed or refused by
the kernel (with errno), a backup with no decap SID. Each finding at
warn, with its clause.

**Capture.** Today `isis-capture` gives each TLV one field named by its
`to_s`, with its type, length and value as children
(`wire_capture/dissect.rb`); sub-TLVs are not split out. For SRv6:

- TLV 27's entries and their sub-TLVs, and the SRv6 sub-TLVs of TLVs
  22 and 242, become child fields, with their offsets.
- Every TLV and sub-TLV field gains a `key`: its registry name with
  hyphens for underscores. The registry names stay snake_case symbols,
  as today (`:adj_sid`). The new ones are chosen so the keys read as
  the RFC and CLI terms: `locator`, `end-sid`, `end-x-sid`,
  `lan-end-x-sid`, `srv6-capabilities`, `sid-structure`,
  `prefix-attribute-flags`, `node-msd`, `link-msd`. The existing classes
  get theirs the same way: `prefix-sid`, `adj-sid`, `lan-adj-sid`,
  `sr-capabilities`. routescope's capture filter matches on `key`
  (routescope #320), as it will on ospfv2's for SR in OSPF.
- `key` is added beside `name`; no field is renamed, so an older
  reader of the capture is not broken.

## Labs

One lab, `isis4r-srv6`, with FRR nodes in it, as the owner decided for
flex-algo (its decision 3: "One lab, `isis4r-flexalgo`, with an FRR
node") and as `isis4r-tilfa` has.

- six isisd in a ring with a chord, as `isis4r-tilfa`, Level 2, dual
  stack, SR-MPLS and SRv6 both on, a locator each from `fc00:0::/32`,
  `ti_lfa: node` on every link (CLAUDE.md "Our own Ruby code first");
- two FRR 10.7.1 nodes, f1 and f2, released, on the ring, so each SID
  behaviour is crossed both ways; f2's locator is uSID;
- an isis4r-sim behind one isisd, with a grid of SRv6 systems;
- two Linux hosts, one at each side, that send IPv6 traffic, and one
  with a static `ip -6 route ... encap seg6` to a SID list, since
  isisd builds no SR policy of its own;
- each node's start command creates `sr0` and sets `ip sr tunsrc`.

Scenarios:

- the locators converge, and every node, isisd and FRR, has a route to
  every other locator;
- a packet with a three-SID list crosses End, End.X and End.DT6, on
  isisd and on FRR (`flow` and `flow_lost`, routescope's scenario
  steps);
- f2's uSID locator is routed to, and named as a single container in a
  repair;
- a link fails and the kernel takes the SRv6 backup, with `flow_lost`
  under a bound. FRR computes no SRv6 repair (measured), so isisd is
  the only PLR; FRR is P and transit on isisd's repairs;
- the catalog's SRv6 entries, each refused as the finding says.

`ABOUT.md` says the lab runs on our own code, and that f1 and f2 are
the interop check.

## Tests

- Unit: each class four ways and its hex, against the RFC layouts and
  FRR's LSP; the behaviour registry; origination byte for byte; the
  locator rules in `read_prefixes`; each finding, and the catalog
  against the rules; `Spf::Srv6Backups` on the catalog's topologies.
- Scenario: pass-through equivalence with SRv6 on, so the new reader
  and the forwarding operations go through the controls.
- Interop, in network namespaces as root: `test/interop/kernel_srv6_test.rb`
  installs isisd's seg6local routes and an SRv6 backup through its own
  adapter, sends traffic through them, and takes a link down as
  `kernel_backup_test.rb` does; `test/interop/frr_srv6_test.rb` brings
  up isisd and FRR 10.7.1 and checks each reads the other.
- The fault matrix: the `SRV6` entries sent to isisd and to FRR,
  written to `docs/fault-matrix.md`.
- Lab: `isis4r-srv6`'s scenarios, through routescope.

## Work

One pull request each, in order. Each is small.

1. **Codec.** TLV 27, sub-TLVs 5, 43, 44, 25, 23, 15 and 4, the SID
   Structure, the behaviour registry. The FRR fixtures. Catalog entries
   and the codec's fault cases.
2. **Configuration and origination.** `srv6`, `end_x`; TLV 242's new
   sub-TLV, TLV 27, the locator in TLV 236, End and End.X SIDs, the
   leaking rules. Gate: FRR 10.7.1 lists isisd in `show isis
   segment-routing srv6 node` and decodes its SIDs.
3. **Reading and the calculation.** `Spf::Srv6`, locator routes, the
   validation rules, `show.srv6`, `show.topology`. Gate: each side has
   a route to the other's locator, from TLV 27 and 236 as section 5
   asks.
4. **Forwarding.** seg6local End, End.X, End.DT6 through `Netlink`, on
   the dummy; the MSDs measured and then advertised. Gate: traffic with
   a SID list crosses FRR and isisd both ways.
5. **TI-LFA over SRv6.** The `decap_local` measurement first, then
   `Spf::Srv6Backups` and the seg6 backups in the kernel. Gate: a link
   fails and the kernel takes the SRv6 backup, traffic loss measured.
6. **The injector**, in two pull requests. 6a: the simulator's
   `srv6`, the `SRV6` catalog through `/api/fault`, the three
   behaviours and the locator actions, against an ordinary Router on
   simulated wires (`test/unit/sim/srv6_test.rb`). 6b: the `SRV6`
   entries in the fault matrix, against isisd and FRR in network
   namespaces (`test/interop/frr_srv6_fault_test.rb`). 6c: the TI-LFA
   topologies with SRv6 SIDs, which need step 5's `Spf::Srv6Backups`,
   and SRv6's three of its own. 6b and 6c were one pull request in this
   list; the topologies need a lab of their own on real routers, as
   flex-algo's 7b did, so they are apart. 6c runs them on simulated
   wires (`test/unit/fault_srv6_topology_test.rb`) and in network
   namespaces (`test/interop/frr_srv6_ti_lfa_test.rb`, the fault
   matrix's "SRv6 topologies"). 6d: `policy.srv6`, a locator
   advertised or withdrawn while isisd runs, which "API and CLI" names
   and no step did; routescope's scenarios and MCP actions ask for it.
7. **`isis4r-srv6`.** The lab, with f1 and f2, and its scenarios.
8. **Flex-algo locators**, after flex-algo's steps 4 and 5: locators
   and End.X SIDs per algorithm, the locator route from K's tree, TI-LFA
   per algorithm over SRv6. Built 2026-12-01 ("Flex-algo locators").
9. **uSID**, RFC 9800's NEXT-CSID: uN and uA instantiated with
    `flavors next-csid`, and compressed repair lists (9800 6.2). Measured
    first ("Step 9, measured"), then in two: 9a, the SIDs, built
    2026-12-01; 9b, the compressed repair lists and the uSID topologies,
    built 2026-12-01.

Then routescope's `docs/design/srv6-views.md`, then its pull requests,
and the labs in CI there. Then the BGP half.

## The BGP half: RFC 9252 in bgp4rd

The next spec, `docs/design/srv6-services.md` in bgp4r, after this one
is approved. It is not written here. What it starts from:

- bgp4rd allocates End.DT4, End.DT6 and End.DT46 service SIDs for its
  VRFs, and End.DX4 and End.DX6 per CE, and advertises them in the
  BGP Prefix-SID attribute's SRv6 L3 Service TLV (RFC 9252).
- Its ingress PE puts VPN traffic in H.Encaps toward the remote PE's
  service SID. bgp4r's L3VPN PE (P2, `l3vpn-pe.md`) does this with
  labels today.
- The service SIDs come from a locator that isisd advertises, so the
  remote PE has a route to them. Who owns the locator, isisd's
  configuration or a shared one, is that spec's first question.
- End.DT4 and End.DT46 were measured over a VRF device with
  `net.vrf.strict_mode=1` (above). bgp4r's VRFs are VRF devices
  already.

## Out of scope

- SRv6 policies at the headend, other than TI-LFA's repairs. No SR
  Policy, no binding SID (End.B6.Encaps).
- End.T, End.DX*, End.DT4 and End.DT46 in isisd. Service SIDs are
  bgp4rd's.
- The PSP, USP and USD flavors: the kernel takes none for End.X and no
  USD at all (measured).
- Multi-topology, TLVs 222 and 237, and MTID other than 0.
- An IPv6-only node: TLV 242 with Router ID 0.0.0.0 and an IPv6 TE
  Router ID (RFC 7981 section 2).
- SRH HMAC (`CONFIG_IPV6_SEG6_HMAC` is there; nothing asks for it).
- Summaries of locators between levels.
- The O flag (RFC 9259).
- BGP-LS for SRv6 (RFC 9514).

## Answers for routescope's views

routescope's `docs/design/srv6-views.md` (routescope #320) asked ten
questions of this spec, I1 to I10. Its views follow these answers. Its
measurements on FRR 10.7.1, four routers in a square, found three things:
FRR computed no TI-LFA over SRv6 ("0 TI-LFA, 6 unprotected"); FRR
refuses SRv6 flex-algo ("SRv6 Flex-algo dataplane is not yet
supported") and takes one locator per IS-IS instance; and FRR installed
no seg6local route for its End SID. Both sides then measured again.
FRR installs its End SID when a dummy `sr0` exists: here it was made by
hand and named under `segment-routing srv6`; routescope found naming it
is not needed, since `sr0` is FRR's default. Without the dummy, FRR
installs none, and a ping through that End SID is lost. And
`seg6_enabled` is not needed: with it 0 on `all` and on each interface,
seg6local SIDs counted packets here, and pings through End, End.X and
End.DT6 passed in routescope's lab. The lab makes the dummy on
every node.

- **I1, which method.** One new method, `show.srv6`: our locators, our
  SIDs (End, End.DT6, and End.X per adjacency, with the adjacency), and
  per level each node's locators and SIDs. The other views gain fields
  as listed under "API and CLI". SRv6 is on when `show.overview` says
  `srv6: true`; `api.info` lists `show.srv6` once isisd has it.
- **I2, every router's locators.** Yes: per level, per node, each
  locator with its algorithm, metric, D bit and flags, its End SIDs
  with behaviour and SID Structure, and each End.X with its neighbour,
  algorithm, weight, flags and structure, as FRR's database shows.
- **I3, the kernel.** End and End.DT6 (`table 254`) as /128 routes on
  the dummy; each End.X as a /128 to the neighbour's link-local
  address with `oif`. No flavor. Protocol 187, shown as `proto isis`.
  With uSID (step 9), uN and uA follow FRR's measured form: End with
  `flavors next-csid` on the locator's /48, End.X with `flavors
  next-csid` on a /64, with `lblen` and `nflen` from the structure.
- **I4, TI-LFA.** Yes, step 5. A repair shows in `show.routes` as an
  MPLS one does: `backup` with `address`, `interface`, `case`,
  `protects`, `path`, `p`, `q`, and `sids` and `mode` in place of
  `labels`. `show.ti_lfa` gains `data_plane: srv6`. Where Q is the
  destination's own node, or has no decap SID, the route is
  `unprotected` with `decap_local` or `no_decap_sid`.
- **I5, the backup in the kernel.** A `seg6` route in `encap.red` mode,
  at the route's priority plus 100, as MPLS backups are. Not `inline`:
  see "Decisions", 3.
- **I6, SRv6 flex-algo.** Yes, step 8, after flex-algo's steps 4 and 5.
  A locator per algorithm, with `algorithm` on each locator, End.X SID
  and route in the API. FRR refuses it, so it is tested on isisd alone
  and against the simulator; there is no interop peer for it yet. Built
  2026-12-01: `algorithm` on `show.srv6`'s locators and SIDs and on
  each node's End.X SIDs, and on `show.routes` for a locator route.
- **I7, events.** The existing `spf` and `route` events cover the
  locator routes. A new kind, `srv6`, covers a locator learned or
  withdrawn, a SID allocated, installed, refused or withdrawn, and the
  findings, as `sr` does for SR-MPLS.
- **I8, the catalog.** Yes, step 6: the `SRV6` group in
  `ISIS::Fault`, served by isis4r-sim's `/api/fault` and `/api/plan`,
  its behaviours by `/api/behave`, and `/api/locator`.
- **I9, uSID.** Classic End and End.X in the first version; uN and uA
  in step 9 ("Decisions", 1). isisd reads and routes to FRR's uSID
  locators from the first version.
- **I10, LAN End.X.** Yes, in step 2: one LAN End.X SID per neighbour on
  a broadcast link, in the TLV 22 entry to the DIS (9352 8.2), each
  installed as a /128 End.X to that neighbour.

## Decisions

The owner approved the spec on 2026-11-25 with no separate answers.
Each of the draft's seven questions takes the answer the draft
recommended, as the default taken at approval. The owner may change
any of them before its step is built.

1. **uSID later**, step 9. The first version reads uSID SIDs, routes to
   their locators, and names them as single containers in repairs.
2. **The repair's last SID where Q is the destination's node**: the
   TI-LFA step measures the two ways out (a lookup that sees local
   addresses, or ending one SID earlier) and picks one before code.
   Until then such a destination is unprotected, reason `decap_local`.
   Measured in step 5 and picked: a local route in Q's main table for
   each of its own addresses, so Q's one End.DT6 delivers to them and
   forwards the rest ("Step 5's gate").
3. **A decap SID per node**, End.DT6 in the End SID sub-TLV, as the
   design has it, not the inline SRH. An FRR node cannot be Q
   (`no_decap_sid`).
4. **The lab makes the dummy and sets `tunsrc`**, as FRR's labs do.
   isisd checks and logs.
5. **No MSDs** until the forwarding step has measured them. Measured in
   step 4 and sent since: Max SL 126, Max H.Encaps 127, Max End D 127,
   no Max End Pop ("The MSDs, measured").
6. **`behavior_not_allowed`**: under `:rfc`, ignore the SID and report.
7. **This spec carries the flex-algo exception alone**: a locator of
   algorithm K is routed from K's tree. `flex-algo.md` is approved and
   is not changed by this pull request. Step 8 changed its calculation
   section to say so, as "Flex-algo locators" asked.
