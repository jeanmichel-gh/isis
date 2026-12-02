# The fault matrix

What isisd and FRR's isisd do with each entry of the fault catalog
(`ISIS::Fault`, `docs/protocol-testing.md`), beside what the RFC
expects. As bfd4r's and vtep4r's `docs/fault-matrix.md`.

**Generated** by `rake fault_matrix` on 2026-12-01, Linux 7.0.0-1020-azure,
isis4r 0.1.0, Ruby 3.3.14, FRR 10.5.1. Do not edit it by hand; run again, as root:

```sh
sudo env "PATH=$PATH" ISIS_FRR=1 rake fault_matrix
```

It runs the interop tests that measure each group, in network
namespaces, and writes what they found. A cell in bold differs from
what the RFC expects. isisd is held to the RFC by those tests, FRR
to what it did on its recorded version.

## SR data

`test/interop/frr_sr_fault_test.rb`. An isis4r-sim, s1, faces isisd
and FRR at once, with one simulated system, r, behind it. Each entry
goes in s1's own LSP, so s1 is the next hop whose SR data is at
fault. A cell says the receiver's label toward r's loopback, the
label routes the entry added or took away, and isisd's finding.

| Entry | What | RFC expects | isisd | FRR isisd |
| --- | --- | --- | --- | --- |
| `srgb_range_zero` | an SRGB descriptor with a range of 0 | ignore_srgb (RFC 8667 3.1) | no label toward r; adds 23999; drops 16002, 16005; finding srgb_range_zero | no label toward r; adds 25999 |
| `srgb_overlap` | two SRGB ranges that overlap by half | ignore_srgb (RFC 8660 2.3) | no label toward r; adds 23998; drops 16002, 16005; finding srgb_overlap | no label toward r; adds 25998 |
| `srgb_reserved` | an SRGB from label 8, among the reserved labels 0 to 15 | ignore_srgb (RFC 8660 2.3) | no label toward r; adds 23997; drops 16002, 16005; finding srgb_reserved | no label toward r; adds 25997 |
| `sr_capabilities_twice` | two SR-Capabilities sub-TLVs in one Router Capability | use_first (RFC 8667 3.1) | label 17005 toward r; adds 23996; finding sr_capabilities_twice | label 17005 toward r; adds 25996 |
| `prefix_sid_vl_invalid` | a Prefix-SID with V set and L clear | ignore_sid (RFC 8667 2.1.1.1) | label 17005 toward r; finding prefix_sid_vl_invalid | **discards s1's LSP, keeps the one before; label 17005 toward r** |
| `prefix_sid_label` | a Prefix-SID carried as a label, V and L set | a gap of isis4r (RFC 8667 2.1.1.1) | label 17005 toward r; finding prefix_sid_label | label 17005 toward r; adds 24994 |
| `algorithm_not_advertised` | a Prefix-SID for algorithm 0 from a system whose SR-Algorithm lists 1 only | ignore_sid (RFC 8667 2.1) | label 17005 toward r; finding algorithm_not_advertised | **label 17005 toward r; adds 25993** |
| `prefix_sid_duplicate` | one index on the loopback and on a second prefix | drop_both (RFC 8667 2.1) | label 17005 toward r; finding prefix_sid_duplicate | label 17005 toward r; adds 25992 |

`prefix_sid_label` is a gap: isis4r has no code for a Prefix-SID
carried as a label. `prefix_sid_duplicate` is recorded: RFC 8660 2.5
recommends a tie-break that keeps one of the colliding prefixes,
which isis4r does not build, so it leaves both out.

## Topologies

`test/interop/frr_ti_lfa_test.rb`, on real routers in network
namespaces: isisd at every system, the PLR isisd or FRR. A repair is
read as the routers forward it, from the first hop. `ti_lfa_one_way`
stays a unit test: two real routers report a link both ways or
neither.

| Entry | What | RFC expects | isisd | FRR isisd |
| --- | --- | --- | --- | --- |
| `ti_lfa_neighbor` | the neighbor on the post-convergence path is in P and Q: no segment | via N: Node-SID(D) | via N: Node-SID(D) | via N: Node-SID(D) |
| `ti_lfa_pq_node` | B is in A's P-space and in Q(D): B's Node-SID | via A: Node-SID(B), Node-SID(D) | via A: Node-SID(B), Node-SID(D) | **via A: Node-SID(B), Adj-SID(B-D)** |
| `ti_lfa_p_and_q_adjacent` | P is B, Q is D, adjacent: B's Node-SID then B's Adj-SID to D | via A: Node-SID(B), Adj-SID(B-D) | via A: Node-SID(B), Adj-SID(B-D) | via A: Node-SID(B), Adj-SID(B-D) |
| `ti_lfa_figure_1` | RFC 9855 Figure 1, node N1 fails: P R1 and Q R3 apart | via N2: Node-SID(R1), Adj-SID(R1-R2), Adj-SID(R2-R3), Node-SID(D) | via N2: Node-SID(R1), Adj-SID(R1-R2), Adj-SID(R2-R3), Node-SID(D) | **via N2: Node-SID(R1), Adj-SID(R1-R2), Adj-SID(R2-R3), Adj-SID(R3-D)** |
| `ti_lfa_figure_2` | RFC 9855 Figure 2, R2 protects against node R3: Adj-SIDs R7-R8 and R8-R4 | via R7: Adj-SID(R7-R8), Adj-SID(R8-R4), Node-SID(D) | via R7: Adj-SID(R7-R8), Adj-SID(R8-R4), Node-SID(D) | **via R7: Node-SID(R7), Adj-SID(R7-R8), Adj-SID(R8-R4), Adj-SID(R4-R5), Adj-SID(R5-D)** |
| `ti_lfa_no_path` | the failure cuts the destination off | unprotected, no_path | unprotected, no_path | no backup |
| `ti_lfa_ecmp` | another primary first hop survives: no repair list | ECMP | ECMP | no backup |
| `ti_lfa_overload` | the only other path crosses B, overloaded: no transit, so no repair | unprotected, no_path | unprotected, no_path | no backup |
| `ti_lfa_too_deep` | P and Q 30 hops apart: 31 labels, past the kernel's 30 | unprotected, too_deep | link fallback, via A0: Node-SID(D) | **via A0: Node-SID(A0), Adj-SID(A0-A1), Adj-SID(A1-A2), Adj-SID(A2-A3), Adj-SID(A3-A4), Adj-SID(A4-A5), Adj-SID(A5-A6), Adj-SID(A6-A7), Adj-SID(A7-A8), Adj-SID(A8-A9), Adj-SID(A9-A10), Adj-SID(A10-A11), Adj-SID(A11-A12), Adj-SID(A12-A13), Adj-SID(A13-A14), Adj-SID(A14-A15), Adj-SID(A15-A16), Adj-SID(A16-A17), Adj-SID(A17-A18), Adj-SID(A18-A19), Adj-SID(A19-A20), Adj-SID(A20-A21), Adj-SID(A21-A22), Adj-SID(A22-A23), Adj-SID(A23-A24), Adj-SID(A24-A25), Adj-SID(A25-A26), Adj-SID(A26-A27), Adj-SID(A27-A28), Adj-SID(A28-A29), Adj-SID(A29-A30), Adj-SID(A30-D) (32 labels)** |

isisd's node repair on `ti_lfa_too_deep` falls back to the link's,
as its node protection does (`docs/ti-lfa.md`). FRR shows no backup
where there is no repair, or another primary next hop.

## Flex-algo data

`test/interop/frr_flex_fault_test.rb`. The same s1 as for SR data,
with isisd and FRR each taking part in algorithm 128 and advertising
no FAD, so a FAD in s1's LSP is the only one. A link entry is a second
link from s1 toward FRR, 10.0.0.1 to 10.0.0.2. A cell says what the
receiver reads of it: isisd the attributes it uses, FRR what it
prints, which does not say which it uses; s1's FAD as the receiver
elects it; or the label routes it added.

| Entry | What | RFC expects | isisd | FRR isisd |
| --- | --- | --- | --- | --- |
| `asla_mask_too_long` | an ASLA sub-TLV with X and a SABM of 9 octets | ignore_subtlv (RFC 9479 4.2) | link with no attributes; finding asla_mask_too_long | prints nothing for the link |
| `asla_l_flag_values` | an ASLA sub-TLV with X and L set that carries a TE metric | ignore_values (RFC 9479 4.2) | link from the legacy sub-TLVs (L set); finding asla_l_flag_values | prints an ASLA with L, TE metric 100 |
| `asla_l_flag_mixed` | two ASLA sub-TLVs with X on one link, L set in one | legacy (RFC 9479 4.2) | link from the legacy sub-TLVs (L set); finding asla_l_flag_mixed | prints an ASLA with L; an ASLA, TE metric 100 |
| `asla_conflict` | two ASLA sub-TLVs with X on one link, TE metrics 100 and 200 | use_first (RFC 9479 4.2) | link te metric 100; finding asla_conflict | prints an ASLA, TE metric 100; an ASLA, TE metric 200 |
| `asla_srlg_no_link_id` | a TLV 238 with X and SRLG 10, and no link identifier | ignore_tlv (RFC 9479 4.3) | link te metric 100; finding asla_srlg_no_link_id | prints an ASLA, TE metric 100 |
| `admin_group_mismatch` | an ASLA sub-TLV with X, Admin Group 1 and Extended Admin Group 2 | use_ag (RFC 7308 2.3.1) | link affinity 1; finding admin_group_mismatch | prints an ASLA, Admin Group 1, Ext Admin Group 2 |
| `fad_algorithm_range` | a FAD for algorithm 127 | ignore_fad (RFC 9350 5.3) | no FAD, not taking part; finding fad_algorithm_range | no FAD, not taking part |
| `fad_subtlv_twice` | a FAD with two Exclude Admin Group sub-TLVs | ignore_fad (RFC 9350 6.1) | no FAD, not taking part; finding fad_subtlv_twice | **s1's FAD, priority 0, exclude 2, taking part** |
| `fad_split_differs` | two FADs for algorithm 128, priorities 100 and 200 | use_first (RFC 9350 6) | s1's FAD, priority 100, taking part; finding fad_split_differs | **s1's FAD, priority 200, taking part** |
| `fad_split_subtlv_twice` | two FADs for algorithm 128, each with an Exclude Admin Group | use_first (RFC 9350 6.1) | s1's FAD, priority 0, exclude 1, taking part; finding fad_split_subtlv_twice | **s1's FAD, priority 0, exclude 2, taking part** |
| `fad_s_bit` | a FAD for algorithm 128 in a Router Capability TLV with S set | ignore_fad (RFC 9350 5.1) | no FAD, not taking part; finding fad_s_bit | **s1's FAD, priority 0, taking part** |
| `fad_eag_length` | a FAD whose Exclude Admin Group is 5 octets | ignore_fad (RFC 9350 6.1) | no FAD, not taking part; finding fad_eag_length | **discards s1's LSP, keeps the one before** |
| `fad_unsupported` | a FAD for algorithm 128 with calculation type 1 | stop_participating (RFC 9350 5.3) | s1's FAD, priority 0, not taking part; finding fad_unsupported | s1's FAD, priority 0, not taking part |
| `fapm_algorithm_range` | a FAPM for algorithm 100 on the loopback | ignore_fapm (RFC 9350 8) | no FAPM read; finding fapm_algorithm_range | prints no FAPM |
| `fapm_twice` | two FAPMs for algorithm 128 on the loopback, metrics 10 and 20 | use_first (RFC 9350 8) | no FAPM read; finding fapm_twice | prints no FAPM |
| `prefix_sid_algorithm_twice` | two Prefix-SIDs for algorithm 0 on the loopback, indexes 3 and 4 | use_first (RFC 8402 3.1) | adds 23984; finding prefix_sid_algorithm_twice | adds 25984 |

isisd reads no FAPM: FAPMs wait for the M flag (`docs/design/flex-algo.md`,
decision 2). It uses the first of two Prefix-SIDs for one algorithm.
It names each finding on these three, from `Spf::PrefixMetrics`, in
`show.flex_algo`.

## Flex-algo topologies

`test/interop/frr_flex_algo_topology_test.rb`, on real routers in
network namespaces, as the topologies above: isisd at every system,
S isisd or FRR. Every system takes part in algorithm 128 but those
the entry leaves out. A cell says the FAD S selects, and S's route
to D in 128: its first hops and metric.

| Entry | What | RFC expects | isisd | FRR isisd |
| --- | --- | --- | --- | --- |
| `fa_exclude_any` | A to D is red; the FAD excludes red: by B | winner D; by B, metric 10 | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_include_any` | A's links are blue, B's green; the FAD includes any of green and yellow: by B | winner D; by B, metric 10 | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_include_all` | A's links have green only, B's green and blue; the FAD includes all of both: by B | winner D; by B, metric 10 | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_exclude_srlg` | A to D is in SRLG 10; the FAD excludes it: by B | winner D; by B, metric 10 | winner D; by B, metric 10 | **not taking part: winner D, disabled (unsupported definition)** |
| `fa_delay` | A's links 20 ms each, B's 2 ms; the FAD's metric is the delay: by B, 4 ms | winner D; by B, metric 4000 | winner D; by B, metric 4000 | **not taking part: winner D, disabled (unsupported definition)** |
| `fa_te_metric` | A's links TE metric 50 each, B's 3; the FAD's metric is TE: by B, 6 | winner D; by B, metric 6 | winner D; by B, metric 6 | **not taking part: winner D, disabled (unsupported definition)** |
| `fa_link_no_metric` | A to D has no delay; the FAD's metric is the delay: A to D is pruned, not 0, so by B | winner D; by B, metric 40000 | winner D; by B, metric 40000 | **not taking part: winner D, disabled (unsupported definition)** |
| `fa_last_resort` | S to A has a delay of 2^24 - 1, the only path: used, as a last resort | winner D; by A, metric 16777216 | winner D; by A, metric 16777216 | **not taking part: winner D, disabled (unsupported definition)** |
| `fa_node_not_participating` | A does not take part: it is pruned, so by B | winner D; by B, metric 10 | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_one_way` | D's link back to A is red, A's to D is not; the FAD excludes red: the two-way check is algorithm 0's, so by A | winner D; by A, metric 2 | winner D; by A, metric 2 | winner D; by A, metric 2 |
| `fa_partition` | the only path is red; the FAD excludes red: D unreachable, no label route | winner D; D unreachable | winner D; D unreachable | winner D; D unreachable |
| `fa_priority` | D's FAD, IGP, priority 100; B's, delay, priority 200: B's wins, so by B on delay | winner B; by B, metric 4000 | winner B; by B, metric 4000 | **not taking part: winner B, disabled (unsupported definition)** |
| `fa_system_id_tie` | A's FAD, IGP, and B's, delay, both priority 100: B has the greater System ID and wins, so by B on delay | winner B; by B, metric 4000 | winner B; by B, metric 4000 | **not taking part: winner B, disabled (unsupported definition)** |
| `fa_no_fad` | no system advertises a FAD: S does not take part | not taking part | not taking part | not taking part |
| `fa_ti_lfa_constraint` | S protects its link to F with TI-LFA; A to D is red, the FAD excludes red: the repair goes by B, where algorithm 0's goes by A | winner D; by F, metric 2; repair via B: Node-SID(D) | winner D; by F, metric 2; repair via B: Node-SID(D) | winner D; by F, metric 2; repair via B: Node-SID(D) |

## SRv6 data

`test/interop/frr_srv6_fault_test.rb`. The same s1 as for SR data,
with IPv6 and SRv6 on every system. Each entry goes in s1's own LSP
on a locator of its own, `fc00:f:N::/48`, beside s1's
`fc00:0:9::/48`, in TLV 27 and TLV 236. `L::` is that locator's
function 0. A cell says whether the receiver routes the locator,
and what it makes of the TLV 27 entry: isisd what it reads, FRR what
it prints, which does not say what it uses. FRR installs no SID of
another system's, so only its route is judged.

| Entry | What | RFC expects | isisd | FRR isisd |
| --- | --- | --- | --- | --- |
| `locator_size_invalid` | a locator with a Loc-Size of 129 | route it from TLV 236, ignore its TLV 27 (RFC 9352 7.1) | routes the locator; ignores its TLV 27; finding locator_size_invalid | **discards s1's LSP, keeps the one before** |
| `locator_algorithm_conflict` | the same locator in a second SRv6 Locator TLV, at algorithm 128 | route it from TLV 236, ignore its TLV 27 (RFC 9352 7.2) | routes the locator; ignores its TLV 27; finding locator_algorithm_conflict | routes the locator; prints 2 TLV 27 entries; End SIDs End L::, End L::; End.X L:1:: |
| `end_sid_outside_locator` | an End SID that is not in its locator | route it, read it, no End SID (RFC 9352 7.2) | routes the locator; reads it, no End SID; End.X L:1::; finding end_sid_outside_locator | routes the locator; prints 1 TLV 27 entry; End SIDs End fc00:0:99::; End.X L:1:: |
| `end_x_sid_no_locator` | an End.X SID that no locator of the system covers | route it, read it, no End.X (RFC 9352 8) | routes the locator; reads it, End SIDs End L::; finding end_x_sid_no_locator | routes the locator; prints 1 TLV 27 entry; End SIDs End L::; End.X fc00:0:99:1:: |
| `sid_structure_twice` | an End SID with two SID Structure sub-sub-TLVs | route it, read it, no End SID (RFC 9352 9) | routes the locator; reads it, no End SID; End.X L:1::; finding sid_structure_twice | routes the locator; prints 1 TLV 27 entry; End SIDs End L::; End.X L:1:: |
| `sid_structure_too_long` | an End SID whose SID Structure sums to 144 bits | route it, read it, no End SID (RFC 9352 9) | routes the locator; reads it, no End SID; End.X L:1::; finding sid_structure_too_long | routes the locator; prints 1 TLV 27 entry; End SIDs End L::; End.X L:1:: |
| `behavior_not_allowed` | an End SID with behaviour End.X, 5 | route it, read it, no End SID (RFC 9352 10) | routes the locator; reads it, no End SID; End.X L:1::; finding behavior_not_allowed | routes the locator; prints 1 TLV 27 entry; End SIDs End.X L::; End.X L:1:: |
| `behavior_unknown` | an End SID with behaviour 125, which IANA lists as unassigned | route it, read it, no End SID (RFC 9352 7.2) | routes the locator; reads it, no End SID; End.X L:1::; finding behavior_unknown | routes the locator; prints 1 TLV 27 entry; End SIDs Unspec L::; End.X L:1:: |
| `anycast_and_node` | a locator whose Prefix Attribute Flags set both N and A | route it, read it, flags A (RFC 9352 6) | routes the locator; reads it, flags A, End SIDs End L::; End.X L:1::; finding anycast_and_node | routes the locator; prints 1 TLV 27 entry; End SIDs End L::; End.X L:1:: |
| `x_flag_mismatch` | a locator with X set in TLV 27 and clear in TLV 236 | route it, read it, no flag (RFC 9352 6) | routes the locator; reads it, End SIDs End L::; End.X L:1::; finding x_flag_mismatch | routes the locator; prints 1 TLV 27 entry; End SIDs End L::; End.X L:1:: |
| `fapm_in_locator` | a FAPM for algorithm 128 in the SRv6 Locator TLV | route it, read it, End SIDs End L:: (RFC 9350 8) | routes the locator; reads it, End SIDs End L::; End.X L:1::; finding fapm_in_locator | routes the locator; prints 1 TLV 27 entry; End SIDs End L::; End.X L:1:: |

isisd reports `behavior_unknown` on the gaps channel: isis4r has no
code for behaviour 125, and RFC 9352 7.2 and 8.1 have a receiver
ignore a behaviour it does not know, as isisd does.

## SRv6 topologies

`test/interop/frr_srv6_ti_lfa_test.rb`, the topologies above on real
routers in network namespaces with SRv6 and no SR-MPLS: isisd at
every system with the locator `fc00:0:N::/48`, the PLR isisd or FRR
with the same. A cell says the PLR's backup to D's IPv6 loopback,
each SID named by the system that owns it. The expected lists were
written by hand (`ISIS::Fault::SRV6_TI_LFA`) from RFC 9855 7.2,
which leaves out P's End SID before P's End.X SID, and two rules
measured in the kernel, which the RFC does not give: the list ends
in Q's End.DT6, and the kernel routes the packet by its first SID,
so the PLR's own route to that SID must avoid the failure.
`ti_lfa_srv6_no_decap_sid` is SRv6's own: its Q sends no End.DT6.
The two `ti_lfa_srv6_usid` entries run with every locator uSID, and
the repair compressed by RFC 9800 6.2: `uSID[...]` is one container.
On `ti_lfa_neighbor` a backup through N with no SID agrees too, as
5.1's repair list is empty; isisd sends N's End.DT6 there all the
same, as on every list.

| Entry | What | RFC expects | isisd | FRR isisd |
| --- | --- | --- | --- | --- |
| `ti_lfa_neighbor` | the neighbor on the post-convergence path is in P and Q: no segment | via N: End.DT6(N) | via N: End.DT6(N) | via N: no SID |
| `ti_lfa_pq_node` | B is in A's P-space and in Q(D): B's Node-SID | via A: End.DT6(B) | via A: End.DT6(B) | **no backup** |
| `ti_lfa_p_and_q_adjacent` | P is B, Q is D, adjacent: B's Node-SID then B's Adj-SID to D | via A: End.X(B-D), End.DT6(D) | via A: End.X(B-D), End.DT6(D) | **no backup** |
| `ti_lfa_figure_1` | RFC 9855 Figure 1, node N1 fails: P R1 and Q R3 apart | via N2: End(N2), End.X(R1-R2), End.X(R2-R3), End.DT6(R3) | via N2: End(N2), End.X(R1-R2), End.X(R2-R3), End.DT6(R3) | **no backup** |
| `ti_lfa_figure_2` | RFC 9855 Figure 2, R2 protects against node R3: Adj-SIDs R7-R8 and R8-R4 | unprotected, first_sid_through_failure | unprotected, first_sid_through_failure | no backup |
| `ti_lfa_no_path` | the failure cuts the destination off | unprotected, no_path | unprotected, no_path | no backup |
| `ti_lfa_ecmp` | another primary first hop survives: no repair list | ECMP | ECMP | no backup |
| `ti_lfa_overload` | the only other path crosses B, overloaded: no transit, so no repair | unprotected, no_path | unprotected, no_path | no backup |
| `ti_lfa_too_deep` | P and Q 30 hops apart: 31 labels, past the kernel's 30 | via A0: End.X(A0-A1), End.X(A1-A2), ... End.DT6(A30) (31 SIDs) | via A0: End.X(A0-A1), End.X(A1-A2), ... End.DT6(A30) (31 SIDs) | **no backup** |
| `ti_lfa_srv6_no_decap_sid` | B is P and Q, as in ti_lfa_pq_node, but sends no End.DT6: no repair | unprotected, no_decap_sid | unprotected, no_decap_sid | no backup |
| `ti_lfa_srv6_usid` | ti_lfa_p_and_q_adjacent over uSID: B's uA to D and D's End.DT6 in one container | via A: uSID[End.X(B-D) End.DT6(D)] | via A: uSID[End.X(B-D) End.DT6(D)] | **no backup** |
| `ti_lfa_srv6_usid_figure_1` | ti_lfa_figure_1 over uSID: three CSIDs fill one container, End.DT6 apart | via N2: uSID[End(N2) End.X(R1-R2) End.X(R2-R3)], End.DT6(R3) | via N2: uSID[End(N2) End.X(R1-R2) End.X(R2-R3)], End.DT6(R3) | **no backup** |

On `ti_lfa_figure_2`, R2's route to R7's locator, and to every SID
of R7's, crosses R3, the node that failed, so no first SID can carry
the repair. On `ti_lfa_too_deep` the 31 SIDs fit the kernel's
H.Encaps depth of 127.

## SRv6 flex-algo topologies

`test/interop/srv6_flex_algo_topology_test.rb`, the flex-algo
topologies above on real routers in network namespaces with SRv6
and no SR-MPLS: isisd at every system, each with `fc00:0:N::/48` of
algorithm 0 and, while it takes part, `fc00:80:N::/48` of
128 (`docs/design/srv6.md`, "Flex-algo locators"). A cell says
the FAD S selects and S's route to D's locator of 128, from 128's
tree (RFC 9350 14.2); with a repair, S's backup to it, every SID of
128's, and algorithm 0's backup to D's other locator. The
expected values were written by hand (`ISIS::Fault::SRV6_FLEX_ALGO`).
`fa_srv6_ti_lfa_end_x` is SRv6 flex-algo's own: its repair needs an
End.X SID of 128. There is no FRR column: FRR 10.7.1 refuses SRv6
flex-algo ("SRv6 Flex-algo dataplane is not yet supported",
measured by routescope, `docs/design/srv6-views.md` there).

| Entry | What | RFC expects | isisd |
| --- | --- | --- | --- |
| `fa_exclude_any` | A to D is red; the FAD excludes red: by B | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_include_any` | A's links are blue, B's green; the FAD includes any of green and yellow: by B | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_include_all` | A's links have green only, B's green and blue; the FAD includes all of both: by B | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_exclude_srlg` | A to D is in SRLG 10; the FAD excludes it: by B | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_delay` | A's links 20 ms each, B's 2 ms; the FAD's metric is the delay: by B, 4 ms | winner D; by B, metric 4000 | winner D; by B, metric 4000 |
| `fa_te_metric` | A's links TE metric 50 each, B's 3; the FAD's metric is TE: by B, 6 | winner D; by B, metric 6 | winner D; by B, metric 6 |
| `fa_link_no_metric` | A to D has no delay; the FAD's metric is the delay: A to D is pruned, not 0, so by B | winner D; by B, metric 40000 | winner D; by B, metric 40000 |
| `fa_last_resort` | S to A has a delay of 2^24 - 1, the only path: used, as a last resort | winner D; by A, metric 16777216 | winner D; by A, metric 16777216 |
| `fa_node_not_participating` | A does not take part: it is pruned, so by B | winner D; by B, metric 10 | winner D; by B, metric 10 |
| `fa_one_way` | D's link back to A is red, A's to D is not; the FAD excludes red: the two-way check is algorithm 0's, so by A | winner D; by A, metric 2 | winner D; by A, metric 2 |
| `fa_partition` | the only path is red; the FAD excludes red: D unreachable, no label route | winner D; D unreachable | winner D; D unreachable |
| `fa_priority` | D's FAD, IGP, priority 100; B's, delay, priority 200: B's wins, so by B on delay | winner B; by B, metric 4000 | winner B; by B, metric 4000 |
| `fa_system_id_tie` | A's FAD, IGP, and B's, delay, both priority 100: B has the greater System ID and wins, so by B on delay | winner B; by B, metric 4000 | winner B; by B, metric 4000 |
| `fa_no_fad` | no system advertises a FAD: S does not take part | not taking part | not taking part |
| `fa_ti_lfa_constraint` | S protects its link to F with TI-LFA; A to D is red, the FAD excludes red: the repair goes by B, where algorithm 0's goes by A | winner D; by F, metric 2; repair via B: End.DT6(B); algorithm 0's via A: End.DT6(A) | winner D; by F, metric 2; repair via B: End.DT6(B); algorithm 0's via A: End.DT6(A) |
| `fa_srv6_ti_lfa_end_x` | S protects its link to F; A to D is red, the FAD excludes red: the repair needs B's End.X SID of 128 to D, where algorithm 0's goes by A alone | winner D; by F, metric 2; repair via A: End.X(B-D), End.DT6(D); algorithm 0's via A: End.DT6(A) | winner D; by F, metric 2; repair via A: End.X(B-D), End.DT6(D); algorithm 0's via A: End.DT6(A) |

## Packets at the PLR

`test/interop/kernel_ti_lfa_test.rb`, on `ti_lfa_pq_node`. The PLR's
daemons are stopped before the link to F loses carrier, so what
follows is the kernel's alone, under the routes each PLR installed.
H sends each packet; A and H capture. `packet_prefix_sid` is a
known gap of isisd: a label route has no backup in the kernel
(routescope `docs/design/ti-lfa.md`, step 2c).

| Entry | What | RFC expects | isisd | FRR isisd |
| --- | --- | --- | --- | --- |
| `packet_ip` | an IPv4 packet to the destination | the repair, then D's label in Q's SRGB | reaches A: Node-SID(B), Node-SID(D), TTL 63 | **dropped; ICMP 3/0 back** |
| `packet_prefix_sid` | the destination's Prefix-SID, as the PLR's SRGB gives it, over IPv4 | the repair, then D's label in Q's SRGB | **dropped** | **dropped** |
| `packet_ip_ttl_1` | an IPv4 packet to the destination with a TTL of 1 | record | dropped; ICMP 11/0 back | dropped; ICMP 3/0 back |
| `packet_mpls_ttl_1` | the destination's Prefix-SID with a TTL of 1 | record | dropped | dropped |
| `packet_unknown_label` | a label the PLR holds no route for | record | dropped | dropped |
| `packet_adj_sid` | the PLR's Adj-SID to the failed neighbor, over IPv4; isisd does not protect Adj-SIDs | record | dropped | dropped |

## Behaviours

The catalog's behaviours act over time and are not in the matrix.
`test/unit/sim/behaviour_test.rb` runs each against a PLR.

Differs from the RFC: `fad_subtlv_twice` (FRR isisd), `fad_split_differs` (FRR isisd), `fad_split_subtlv_twice` (FRR isisd), `fad_s_bit` (FRR isisd), `fad_eag_length` (FRR isisd), `locator_size_invalid` (FRR isisd), `prefix_sid_vl_invalid` (FRR isisd), `algorithm_not_advertised` (FRR isisd), `packet_ip` (FRR isisd), `packet_prefix_sid` (FRR isisd), `packet_prefix_sid` (isisd), `ti_lfa_figure_1` (FRR isisd), `ti_lfa_figure_2` (FRR isisd), `ti_lfa_too_deep` (FRR isisd), `ti_lfa_pq_node` (FRR isisd), `fa_te_metric` (FRR isisd), `fa_delay` (FRR isisd), `fa_priority` (FRR isisd), `fa_system_id_tie` (FRR isisd), `fa_link_no_metric` (FRR isisd), `fa_exclude_srlg` (FRR isisd), `fa_last_resort` (FRR isisd), `ti_lfa_pq_node` (FRR isisd), `ti_lfa_srv6_usid` (FRR isisd), `ti_lfa_p_and_q_adjacent` (FRR isisd), `ti_lfa_figure_1` (FRR isisd), `ti_lfa_too_deep` (FRR isisd), `ti_lfa_srv6_usid_figure_1` (FRR isisd).
