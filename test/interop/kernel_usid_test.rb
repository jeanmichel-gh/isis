# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/topology_lab"

# uSID in the Linux kernel (docs/design/srv6.md, "Step 9's design", 9a):
# the topology ti_lfa_p_and_q_adjacent, isisd everywhere with SRv6 and no
# SR-MPLS, each locator fc00:0:N::/48 with usid: true, each isisd
# installing its SIDs. Each installs its uN on its locator's /48 and each
# uA on a /64 with the NEXT-CSID flavor, its End.DT6 a /128 with none.
#
# Then S pings D's loopback through B's uA to D and D's End.DT6, by a
# seg6 route of S's own at metric 1, under isisd's: once compressed in
# one container, B's uA then D's End.DT6 (RFC 9800 4.1 and 6.2's S12),
# once as two SIDs. Both pass in the kernel only because the uA shifts
# by its node and function, 32 bits (step 9, measured). The lists are
# written here; isisd compresses none yet (9b).
#
# Root, iproute2, FRR's paths as FrrLab checks them (the lab shares its
# harness). Runs only with ISIS_FRR=1.
class TestKernelUsid < Minitest::Test
  TOPOLOGY = :ti_lfa_p_and_q_adjacent

  # TopologyLab's SRv6 lab with every locator uSID.
  class Lab < TopologyLab
    def srv6_config(name)
      c = super
      c.merge("srv6" => c["srv6"].merge("locators" => c["srv6"]["locators"].map { _1.merge("usid" => true) }))
    end
  end

  def setup
    ok, why = FrrLab.available?
    flunk "FRR interop asked for and cannot run: #{why}" if !ok && ENV["ISIS_FRR"] == "1"
    skip why unless ok
    @lab = Lab.new("ku#{Process.pid % 1000}", TOPOLOGY, srv6: true).start
  end

  def teardown
    @lab&.stop
  end

  def kernel(name, cmd) = `ip -n #{@lab.ns(name)} #{cmd}`
  def sids(name) = @lab.isisd(name, "show.srv6")["sids"]
  def d = @lab.loopback6("D")
  def s = @lab.loopback6("S")

  # Every isisd has its SIDs in its kernel, and S a route to D.
  def settled?
    @lab.systems.each do |n|
      left = sids(n).reject { _1["kernel"] == "installed" }
      @why = "#{n}'s SIDs not in its kernel: #{left}"
      return false unless left.empty?
    end
    @why = "S has no route to D"
    @lab.isisd("S", "show.routes").any? { _1["prefix"] == "#{d}/128" }
  end

  # 3 pings from S's loopback to D's, through a seg6 route of S's own.
  def pings(segs)
    kernel("S", "sr tunsrc set #{s}")
    system("ip", "-n", @lab.ns("S"), "-6", "route", "replace", "#{d}/128", "metric", "1", "encap", "seg6", "mode",
           "encap.red", "segs", segs.join(","), "dev", "toA", exception: true)
    out = `ip netns exec #{@lab.ns('S')} ping -6 -c 3 -W 1 -i 0.3 -I #{s} #{d} 2>&1`
    out[/(\d+) received/, 1].to_i
  end

  def test_usid_sids_in_the_kernel_and_through_them
    assert @lab.wait_for(120) { settled? }, "the lab whole: #{@why}"
    b = sids("B")
    un = b.find { _1["kind"] == "end" }
    ua = b.find { _1["kind"] == "end_x" && _1["neighbor"] == "D" }
    assert_equal ["fc00:0:5::/48", "End with NEXT-CSID", 16], un.values_at("prefix", "behavior", "nflen")
    assert_equal ["/64", "End.X with NEXT-CSID", 32], [ua["prefix"][/\/\d+\z/], ua["behavior"], ua["nflen"]]
    routes = kernel("B", "-6 route show proto isis")
    assert_match(%r{^fc00:0:5::/48\s+encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0}, routes)
    assert_match(/^#{Regexp.escape(ua['prefix'])}\s+encap seg6local action End.X nh6 fe80:\S+ oif toD flavors next-csid lblen 32 nflen 32 dev toD/,
                 routes)
    dt6 = sids("D").find { _1["kind"] == "decap" }["sid"]
    assert_equal "fc00:0:3:1::", dt6

    # B's uA, fc00:0:5:F::, then D's End.DT6 node and function, 3:1, in
    # the container's argument: fc00:0:5:F:3:1::.
    function = ua["sid"].split(":")[3]
    container = "fc00:0:5:#{function}:3:1::"
    # The control plane is settled; the last of the data plane (D's local
    # route for its End.DT6, neighbour discovery) may still be coming, so
    # each is tried for up to 30 s, and the last count is the one held.
    got = nil
    @lab.wait_for(30) { (got = pings([container])) == 3 }
    assert_equal 3, got, "one container: B's uA, D's End.DT6"
    @lab.wait_for(30) { (got = pings([ua["sid"], dt6])) == 3 }
    assert_equal 3, got, "two SIDs: B's uA, D's End.DT6"
  end
end
