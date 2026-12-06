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
# by its node and function, 32 bits (step 9, measured). Those lists are
# written here.
#
# And S's own backup to D (step 9b): S protects its link to F, and its
# repair, B's uA then D's End.DT6, is compressed by RFC 9800 6.2 into one
# container, which the kernel takes when the link loses carrier with S's
# isisd stopped, as kernel_srv6_test.rb measures the uncompressed one.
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
    @lab = Lab.new("ku#{Process.pid % 1000}", TOPOLOGY, srv6: true, sender: true).start
  end

  def teardown
    @lab&.stop
  end

  def kernel(name, cmd) = `ip -n #{@lab.ns(name)} #{cmd}`
  def sids(name) = @lab.isisd(name, "show.srv6")["sids"]
  def d = @lab.loopback6("D")
  def s = @lab.loopback6("S")

  # Every isisd has its SIDs in its kernel, an End.X toward each of its
  # neighbours, each named by its hostname, and S a route to D.
  #
  # The End.X SIDs are waited for by name: an End.X comes with its
  # adjacency, and show.srv6 names its neighbour by hostname only once
  # the neighbour's LSP is in the database, by system ID before. Measured
  # 2026-12-06 on ospflab, six runs: the rest held 1.3 to 2.7 s after
  # start and B's End.X toward D came 0.07 to 0.12 s later; in one run B
  # named A 0000.0000.0004 at that moment. Without this wait the test
  # read B's SIDs in that window, and found no End.X named D (CI, three
  # runs in a row from e43d011).
  def settled?
    @lab.systems.each do |n|
      own = sids(n)
      left = own.reject { _1["kernel"] == "installed" }
      @why = "#{n}'s SIDs not in its kernel: #{left}"
      return false unless left.empty?

      named = own.select { _1["kind"] == "end_x" }.map { _1["neighbor"] }.sort
      @why = "#{n}'s End.X SIDs name #{named}, not each neighbour by hostname"
      return false unless named == @lab.interfaces(n).map(&:last).sort
    end
    @why = "S has no route to D"
    @lab.isisd("S", "show.routes").any? { _1["prefix"] == "#{d}/128" }
  end

  # D may still be named by System ID when the adjacency SID is installed.
  def end_x_to_d(rows)
    rows.find do |row|
      row["kind"] == "end_x" && row["interface"] == "toD" &&
        ["D", @lab.system_id("D")].include?(row["neighbor"])
    end
  end

  def required_sids
    b = sids("B")
    rows = [b.find { _1["kind"] == "end" }, end_x_to_d(b),
            sids("D").find { _1["kind"] == "decap" }]
    return rows if rows.all? { _1 && _1["kernel"] == "installed" }

    @why = "B's uN and B-to-D uA, or D's decap SID is missing or uninstalled: #{rows.inspect}"
    nil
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
    ready = nil
    assert @lab.wait_for(120) { settled? && (ready = required_sids) }, "the lab whole: #{@why}"
    un, ua, decap = ready
    assert_equal ["fc00:0:5::/48", "End with NEXT-CSID", 16], un.values_at("prefix", "behavior", "nflen")
    assert_equal ["/64", "End.X with NEXT-CSID", 32], [ua["prefix"][/\/\d+\z/], ua["behavior"], ua["nflen"]]
    routes = kernel("B", "-6 route show proto isis")
    assert_match(%r{^fc00:0:5::/48\s+encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0}, routes)
    assert_match(/^#{Regexp.escape(ua['prefix'])}\s+encap seg6local action End.X nh6 fe80:\S+ oif toD flavors next-csid lblen 32 nflen 32 dev toD/,
                 routes)
    dt6 = decap["sid"]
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

  INTERVAL = 0.005
  COUNT = 1_000

  def backup = @lab.isisd("S", "show.routes").find { _1["prefix"] == "#{d}/128" }&.fetch("backup", nil)

  # Icmp6InEchos in D's namespace, absolute.
  def echos_at_d = `ip netns exec #{@lab.ns('D')} nstat -az Icmp6InEchos`[/Icmp6InEchos\s+(\d+)/, 1].to_i

  # +count+ pings from H to D, +INTERVAL+ apart; how many D counted.
  def pings_at_d(count)
    before = echos_at_d
    system("ip", "netns", "exec", @lab.sender_ns, "ping", "-6", "-q", "-i", INTERVAL.to_s, "-c", count.to_s, d,
           %i[out err] => File::NULL)
    echos_at_d - before
  end

  def test_the_kernel_takes_the_compressed_backup
    ready = nil
    ok = @lab.wait_for(120) do
      next false unless settled? && (ready = required_sids)

      @why = "S has no backup SIDs to D"
      next false unless backup&.key?("sids")

      @why = "H's pings do not all reach D"
      pings_at_d(100) == 100
    end
    assert ok, "S's backup to D, and the lab whole: #{@why}"
    ua = ready.fetch(1).fetch("sid")
    container = "#{ua.delete_suffix('::')}:3:1::"
    assert_equal [[container], [[ua, "fc00:0:3:1::"]], "toA"], backup.values_at("sids", "segments", "interface")
    assert_match(/^#{d}\s+encap seg6 mode encap.red segs 1 \[ #{container} \] dev toA proto isis metric 121/,
                 kernel("S", "-6 route show #{d}"))

    @lab.freeze("S")
    before = echos_at_d
    pinger = Process.spawn("ip", "netns", "exec", @lab.sender_ns, "ping", "-6", "-q", "-i", INTERVAL.to_s,
                           "-c", COUNT.to_s, d, %i[out err] => File::NULL)
    sleep 1
    @lab.far_end_down("S", "F")
    Process.wait(pinger)
    got = echos_at_d - before
    lost = COUNT - got
    via = kernel("S", "-6 route get #{d}")
    @lab.thaw("S")
    puts "\nuSID backup: #{got} of #{COUNT} echo requests reached D, #{lost} lost; then #{via.lines.first.strip}"

    assert_match(/encap seg6 mode encap.red segs 1 \[ #{container} \] dev toA/, via, "the kernel took the backup")
    # The bound kernel_srv6_test.rb holds the uncompressed backup to.
    assert_operator lost, :<, 200, "the kernel switched within a second"
    assert_operator got, :>, COUNT / 2, "traffic flowed on the backup"
  end
end
