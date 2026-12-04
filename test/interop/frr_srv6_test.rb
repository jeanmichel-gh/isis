# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/frr_lab"

# SRv6 between isisd and FRR's isisd on one point to point link, at Level
# 1. Step 2's gate (docs/design/srv6.md): FRR lists isisd in `show isis
# segment-routing srv6 node`, and decodes its locator, its End and
# End.DT6 SIDs and its End.X SID. Step 3's: each side routes to the
# other's locator, from TLV 236 and TLV 27 as RFC 9352 section 5 asks,
# and isisd reads FRR's SIDs.
#
# isisd is 0000.0000.0001 with the locator fc00:0:1::/48, FRR
# 0000.0000.0002 with fc00:0:2::/48, both block 32, node 16, function 16.
#
# Runs only as root with FRR installed and ISIS_FRR=1.
class TestFrrSrv6 < Minitest::Test
  def setup
    ok, why = FrrLab.available?
    flunk "FRR interop asked for and cannot run: #{why}" if !ok && ENV["ISIS_FRR"] == "1"
    skip why unless ok
    @lab = FrrLab.new("s6#{Process.pid % 10_000}")
  end

  def teardown
    @lab&.stop
  end

  # FRR's locator is zebra's, so it goes in through vtysh with the line
  # that names it under router isis, once FRR is up.
  def start(**more)
    @lab.start(daemon: true, ipv6: true, frr_loopback6: "2001:db8:ff::2/128", **more,
               isis4r: { hostname: "isisd", router_id: "10.255.0.1",
                         srv6: { locators: [{ name: "main", prefix: "fc00:0:1::/48",
                                              structure: { block: 32, node: 16, function: 16, argument: 0 } }] } },
               frr_zebra: ["segment-routing", "srv6", "locators", "locator MAIN",
                           "prefix fc00:0:2::/48 block-len 32 node-len 16 func-bits 16", "exit", "exit", "exit", "exit",
                           "router isis LAB", "segment-routing srv6", "locator MAIN"])
    assert @lab.wait_for(40) { adjacency_up? && frr_holds_isisd? }, "adjacency and LSPs\n#{probe}"
  end

  def adjacency_up?
    @lab.isisd("show.adjacencies").any? { _1["state"] == "up" } && @lab.frr_adjacency_state == "Up"
  rescue SystemCallError
    false
  end

  def frr_holds_isisd? = frr_lsp.include?("SRv6 End.X SID")

  # FRR's decode of isisd's LSP.
  def frr_lsp = @lab.vtysh("show isis database detail isisd.00-00")

  def probe
    [@lab.vtysh("show isis neighbor"), @lab.vtysh("show isis database detail"),
     @lab.vtysh("show isis segment-routing srv6 node")].join("\n")
  end

  def test_frr_reads_isisds_srv6
    start
    nodes = @lab.vtysh("show isis segment-routing srv6 node")
    # By System ID, algorithm 0, with isisd's MSDs: Max SL 126, no Max End
    # Pop, which FRR shows as 0 (RFC 9352 section 4.2), Max H.Encaps 127
    # and Max End D 127, the kernel's (Srv6::Local::MSDS).
    assert_match(/^ #{FrrLab::ISIS4R_ID}\s+SPF\s+126\s+0\s+127\s+127\s*$/, nodes, "FRR lists isisd as an SRv6 node")

    lsp = frr_lsp
    assert_match(/SRv6: O:0/, lsp)
    assert_match(%r{SRv6 Locator: fc00:0:1::/48 \(Metric: 0\)}, lsp)
    assert_match(/SRv6 End SID Endpoint Behavior: End, SID value: fc00:0:1::$/, lsp)
    assert_match(/SRv6 End SID Endpoint Behavior: End\.DT6, SID value: fc00:0:1:1::$/, lsp)
    assert_match(/SRv6 End\.X SID: fc00:0:1:2::, Algorithm: SPF, Weight: 0, Endpoint Behavior: End\.X, Flags: B:0, S:0, P:0/,
                 lsp)
    assert_match(/Locator Block length: 32, Locator Node length: 16, Function length: 16, Argument length: 0/, lsp)
    assert_match(%r{IPv6 Reachability: fc00:0:1::/48 \(Metric: 0\)}, lsp)

    # The locator in TLV 236 gives FRR a route to it through isisd.
    route = -> { @lab.vtysh("show ipv6 route fc00:0:1::/48") }
    assert @lab.wait_for(20) { route.call.match?(/Routing entry for fc00:0:1::\/48.*Known via "isis"/m) },
           "FRR routes to isisd's locator\n#{route.call}"
  end

  # isisd routes to FRR's locator, marked as one, through FRR's
  # link-local address, and reads FRR's End and End.X SIDs with no
  # finding.
  def test_isisd_reads_frrs_srv6
    start
    # The route can come before FRR's hellos carry its link-local address
    # (TLV 232), which FRR adds once the interface has one; isisd then
    # gives the route its next hop's address. And FRR can send its End.X
    # SIDs in a later LSP than its locator. So each is waited for, not
    # read once: with LSPs flooded at once (docs/design/lsp-flooding.md,
    # option 2) isisd often has the route first (2026-12-04).
    locator = -> { @lab.isisd("show.routes").find { _1["prefix"] == "fc00:0:2::/48" } }
    assert @lab.wait_for(20) { locator.call&.dig("next_hops", 0, "address") },
           "isisd routes to FRR's locator through an address\n#{@lab.isisd('show.routes')}"
    r = locator.call
    assert_equal [true, 0, 10], r.values_at("locator", "algorithm", "metric")
    assert_match(/\Afe80:/, r["next_hops"].first["address"])

    node = -> { @lab.isisd("show.srv6")["levels"]["1"]["nodes"].find { _1["system_id"] == "0000.0000.0002" } }
    @lab.wait_for(20) { node.call&.fetch("end_x_sids", nil)&.any? }
    srv6 = @lab.isisd("show.srv6")
    frr = srv6["levels"]["1"]["nodes"].find { _1["system_id"] == "0000.0000.0002" }
    refute_nil frr, "show.srv6 lists FRR\n#{srv6}"
    assert_equal({ "o" => false }, frr["capabilities"])
    loc = frr["locators"].find { _1["prefix"] == "fc00:0:2::/48" }
    assert_equal [{ "sid" => "fc00:0:2::", "behavior" => "End", "structure" => [32, 16, 16, 0] }], loc["end_sids"]
    assert_equal ["End.X"], frr["end_x_sids"].map { _1["behavior"] }
    assert(frr["end_x_sids"].all? { _1["sid"].start_with?("fc00:0:2:") })
    assert_empty srv6["levels"]["1"]["findings"]
  end

  # Step 4's gate (docs/design/srv6.md): traffic with a SID list
  # crosses FRR and isisd both ways. A host behind isisd, 2001:db8:203::2,
  # and FRR's loopback, 2001:db8:ff::2; sr0 in each namespace for the End
  # and End.DT6 SIDs, as the design's decision 4 has the lab make it.
  #
  # The test is each headend, with `ip route ... encap seg6`: isisd and
  # FRR install only their SIDs and routes. Each list ends in isisd's
  # End.DT6, the one decapsulating SID here (FRR 10.5.1 gives none
  # without a VPN), whose lookup in the main table finds the inner
  # destination: a lookup there finds no local address (the design's
  # "Measured in the kernel"), so the inner packet goes to a host or to
  # FRR, never to isisd itself.
  def test_traffic_crosses_both_ways
    start(host: true, srv6_dummy: true)
    isisd_sids = %w[fc00:0:1:: fc00:0:1:1:: fc00:0:1:2::]
    assert @lab.wait_for(20) { (isisd_sids + %w[fc00:0:2::/48]).all? { kernel(@lab.isis_ns).include?(_1) } },
           "isisd's SIDs and FRR's locator in isisd's kernel\n#{kernel(@lab.isis_ns)}"
    # FRR's End.X SID, as isisd read it from FRR's LSP.
    frr_end_x = lambda do
      node = @lab.isisd("show.srv6")["levels"]["1"]["nodes"].find { _1["system_id"] == "0000.0000.0002" }
      node && node["end_x_sids"].first&.fetch("sid")
    end
    assert @lab.wait_for(20) { frr_end_x.call && kernel(@lab.frr_ns).match?(/^#{frr_end_x.call} .*End\.X/) && route?(@lab.frr_ns, "fc00:0:1::/48") },
           "FRR's End.X and isisd's locator in FRR's kernel\n#{kernel(@lab.frr_ns)}"

    # What the kernel shows for each of isisd's SIDs: End and End.DT6 on
    # the dummy, the End.X to FRR's link-local address with oif.
    k = @lab.ns_exec(@lab.isis_ns, "ip -6 route")
    ll = @lab.ns_exec(@lab.frr_ns, "ip -6 -br addr show veth0")[/fe80::[0-9a-f:]+/]
    assert_includes k, "fc00:0:1::  encap seg6local action End dev sr0 proto isis metric 21 pref medium"
    assert_includes k, "fc00:0:1:1::  encap seg6local action End.DT6 table main dev sr0 proto isis metric 21 pref medium"
    assert_includes k, "fc00:0:1:2::  encap seg6local action End.X nh6 #{ll} oif veth0 dev veth0 proto isis metric 21 pref medium"
    srv6 = @lab.isisd("show.srv6")
    assert_equal ["on", %w[installed] * 3], [srv6["kernel"], srv6["sids"].map { _1["kernel"] }]

    # From FRR's side: isisd's End, then isisd's End.X back to FRR, then
    # FRR's End, then isisd's End.DT6, which hands the ping to the host.
    via_isisd = "fc00:0:1::,fc00:0:1:2::,fc00:0:2::,fc00:0:1:1::"
    @lab.ns_exec(@lab.frr_ns, "ip -6 route add 2001:db8:203::2/128 metric 1 encap seg6 mode encap segs #{via_isisd} dev veth0")
    assert ping(@lab.frr_ns, "-I 2001:db8:ff::2 2001:db8:203::2"), "FRR to the host through isisd's SIDs\n#{probe_forwarding}"

    # From the host's side, isisd's kernel the headend: FRR's End, FRR's
    # End.X back to isisd (fc00:0:2:1:: on FRR 10.5.1), then isisd's End.DT6, which sends the ping on
    # to FRR by the main table. The encap route sits in a table of its
    # own for packets from the host, since End.DT6's lookup is the main
    # table's and would otherwise take the encap route again.
    via_frr = "fc00:0:2::,#{frr_end_x.call},fc00:0:1:1::"
    @lab.ns_exec(@lab.isis_ns, "ip -6 route add 2001:db8:ff::2/128 table 100 encap seg6 mode encap segs #{via_frr} dev veth0; " \
                               "ip -6 rule add iif host0 lookup 100 pref 100")
    assert ping(@lab.host_ns, "2001:db8:ff::2"), "the host to FRR through FRR's SIDs\n#{probe_forwarding}"

    # And the SIDs are what carries it: a function nobody gave out stops
    # the same ping at isisd, which has no route for it.
    @lab.ns_exec(@lab.frr_ns, "ip -6 route replace 2001:db8:203::2/128 metric 1 encap seg6 mode encap " \
                              "segs fc00:0:1:99::,fc00:0:1:1:: dev veth0")
    refute ping(@lab.frr_ns, "-I 2001:db8:ff::2 2001:db8:203::2"), "a SID isisd never installed"
  end

  def kernel(ns) = @lab.ns_exec(ns, "ip -6 route show proto isis")

  def route?(ns, prefix) = @lab.ns_exec(ns, "ip -6 route show #{prefix}").include?(prefix.split("/").first)

  def ping(ns, args) = @lab.ns_exec(ns, "ping -6 -c 3 -i 0.2 -W 1 #{args} >/dev/null 2>&1 && echo ok").include?("ok")

  def probe_forwarding
    [@lab.isis_ns, @lab.frr_ns].map { |ns| "#{ns}:\n#{@lab.ns_exec(ns, 'ip -6 route; ip -6 rule')}" }.join("\n")
  end
end
