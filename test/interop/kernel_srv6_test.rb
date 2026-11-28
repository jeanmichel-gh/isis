# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/topology_lab"

# TI-LFA over SRv6 in the Linux kernel (docs/design/srv6.md, step 5's
# gate): the topology ti_lfa_p_and_q_adjacent, isisd everywhere with
# SRv6 and no SR-MPLS, each installing its routes and SIDs, and a host H
# behind the PLR S. S protects its link to F. The repair to D's
# loopback is P = B, Q = D: B's End.X SID to D, then D's End.DT6, which
# delivers to D itself through the local route D's isisd puts in its
# main table.
#
# H sends pings to D every 5 ms. S's isisd is stopped (SIGSTOP), then the
# link S-F loses carrier: what follows is the kernel's alone. D counts
# the echo requests that reach it, so the loss is one way, the protected
# way, and D's replies, whose own route back may still cross F, do not
# count.
#
# Root, iproute2, FRR's paths as FrrLab checks them (the lab shares its
# harness). Runs only with ISIS_FRR=1.
class TestKernelSrv6 < Minitest::Test
  TOPOLOGY = :ti_lfa_p_and_q_adjacent
  INTERVAL = 0.005
  COUNT = 1_000

  def setup
    ok, why = FrrLab.available?
    flunk "FRR interop asked for and cannot run: #{why}" if !ok && ENV["ISIS_FRR"] == "1"
    skip why unless ok
    @lab = TopologyLab.new("k6#{Process.pid % 1000}", TOPOLOGY, sender: true, srv6: true).start
  end

  def teardown
    @lab&.stop
  end

  def d = @lab.loopback6("D")

  def backup = @lab.isisd("S", "show.routes").find { _1["prefix"] == "#{d}/128" }&.fetch("backup", nil)

  def log(name) = File.readlines(File.join(@lab.dir, "#{name}.log"))

  def kernel(name, cmd) = `ip -n #{@lab.ns(name)} #{cmd}`

  # Icmp6InEchos in D's namespace, absolute.
  def echos_at_d = `ip netns exec #{@lab.ns('D')} nstat -az Icmp6InEchos`[/Icmp6InEchos\s+(\d+)/, 1].to_i

  # +count+ pings from H to D, +INTERVAL+ apart; how many D counted.
  def pings_at_d(count)
    before = echos_at_d
    system("ip", "netns", "exec", @lab.sender_ns, "ping", "-6", "-q", "-i", INTERVAL.to_s, "-c", count.to_s, d,
           %i[out err] => File::NULL)
    echos_at_d - before
  end

  # Every isisd has its SIDs in its kernel, S its backup, and H's pings
  # reach D, all of them: the lab is whole before anything fails. A run
  # that starts sooner measures the network still converging.
  def settled?
    @why = "S has no SRv6 backup to D: #{backup.inspect}"
    return false unless backup&.key?("sids")

    @lab.systems.each do |n|
      left = @lab.isisd(n, "show.srv6")["sids"].reject { _1["kernel"] == "installed" }
      @why = "#{n}'s SIDs not in its kernel: #{left}"
      return false unless left.empty?
    end
    got = pings_at_d(100)
    @why = "#{got} of 100 pings reached D"
    got == 100
  end

  def test_the_kernel_takes_the_srv6_backup
    assert @lab.wait_for(120) { settled? }, "S's SRv6 backup to D, and the lab whole: #{@why}\n#{log('S').grep(/warn|error/i).first(10).join}"
    b = backup
    b_end_x = @lab.isisd("B", "show.srv6")["sids"].find { _1["kind"] == "end_x" && _1["neighbor"] == "D" }["sid"]
    assert_equal [[b_end_x, "fc00:0:3:1::"], "encap.red", "toA", "p_and_q_adjacent"],
                 b.values_at("sids", "mode", "interface", "case")

    routes = kernel("S", "-6 route show #{d}")
    assert_match(/^#{d} via fe80:\S+ dev toF proto isis metric 21/, routes)
    assert_match(/^#{d}\s+encap seg6 mode encap.red segs 2 \[ #{b_end_x} fc00:0:3:1:: \] dev toA proto isis metric 121/,
                 routes)
    assert_match(/^local #{d} dev lo proto isis metric 21/, kernel("D", "-6 route show table all"),
                 "D's local route, for its End.DT6")
    assert_match(/dev toF/, kernel("S", "-6 route get #{d}"))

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
    puts "\nSRv6 backup: #{got} of #{COUNT} echo requests reached D, #{lost} lost at #{(INTERVAL * 1000).round} ms " \
         "apart, about #{(lost * INTERVAL * 1000).round} ms; then #{via.lines.first.strip}"

    assert_match(/encap seg6 mode encap.red segs 2 \[ #{b_end_x} fc00:0:3:1:: \] dev toA/, via, "the kernel took the backup")
    # Measured on ospflab, ten runs, 2026-11-28: 0, 0, 0, 0, 64, 0, 1, 1,
    # 0 and 99 lost, so at most about 0.5 s. A second, as the MPLS backup
    # test waits for its switch (kernel_backup_test.rb), leaves room for a
    # loaded CI runner.
    assert_operator lost, :<, 200, "the kernel switched within a second"
    assert_operator got, :>, COUNT / 2, "traffic flowed on the backup"
  end
end
