# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/sim_host"

# End.X functions in a fixed order (docs/design/endx-numbering.md): m has
# point-to-point links x to a and y to b. Whichever adjacency comes Up
# first, x takes function 2 and y 3; a pin takes its own, with P; a new
# neighbour on x keeps x's SID; a LAN neighbour cannot take a reserved one.
class TestRouterEndXNumbering < Minitest::Test
  STRUCTURE = { block: 32, node: 16, function: 16, argument: 0 }.freeze

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    @routers = []
    @hosts = {}
  end

  def router(n, interfaces, macs, **more)
    host = SimHost.new(@wires, macs)
    config = { system_id: "0000.0000.000#{n}", hostname: "r#{n}", minimum_lsp_interval: 1, ipv6: true,
               router_id: "10.255.0.#{n}", interfaces: interfaces,
               srv6: { locators: [{ name: "main", prefix: "fc00:0:#{n}::/48", structure: STRUCTURE }] } }.merge(more)
    r = ISIS::Router.new(config, clock: @clock, scheduler: @scheduler, log: @log, host: host)
    @hosts[r] = host
    @routers << r
    r
  end

  def run_for(seconds, step: 0.5)
    (seconds / step).ceil.times do
      @scheduler.advance(step)
      @routers.each { |r| r.step(wait: 0) if r.instance_variable_get(:@started) }
    end
  end

  def link(name, **more) = { name: name, hello_interval: 1, hello_multiplier: 3 }.merge(more)

  def m(x: {}, y: {}, **more)
    router(1, [link("x", **x), link("y", **y)], { "x" => "00:00:00:00:01:0a", "y" => "00:00:00:00:01:0b" },
           forwarding: true, **more)
  end

  def neighbour(n, wire, mac) = router(n, [link(wire)], { wire => mac })

  # m's End.X SIDs as its own LSP carries them: neighbour => [SID, flags].
  def end_x(r)
    lsp = r.databases[1][r.originators[1].lsp_id].lsp
    lsp.tlvs.to_a.grep(ISIS::Tlv::ExtendedIsReachability).flat_map(&:entries).to_h do |e|
      x = e.subtlvs.to_a.grep(ISIS::SubTlv::Srv6EndXSid).first
      [ISIS::SystemId.from_bytes(e.neighbor.byteslice(0, 6)).to_s, x && [x.sid, x.flag_letters]]
    end
  end

  # b, on y, comes Up 5 s before a, on x. Before the reservation, y took
  # function 2, as r1's link to f1 sometimes did in isis4r-srv6.
  def test_configured_order_not_up_order
    mid = m.start
    neighbour(3, "y", "00:00:00:00:00:0b").start
    run_for(5)
    assert_equal({ "0000.0000.0003" => ["fc00:0:1:3::", []] }, end_x(mid))
    neighbour(2, "x", "00:00:00:00:00:0a").start
    run_for(10)
    assert_equal({ "0000.0000.0002" => ["fc00:0:1:2::", []], "0000.0000.0003" => ["fc00:0:1:3::", []] }, end_x(mid))
  end

  # A pin on y: y takes 2 with P, x the next free, 3.
  def test_a_pin_with_p
    mid = m(y: { end_x: 2 }).start
    neighbour(2, "x", "00:00:00:00:00:0a").start
    neighbour(3, "y", "00:00:00:00:00:0b").start
    run_for(15)
    assert_equal({ "0000.0000.0002" => ["fc00:0:1:3::", []], "0000.0000.0003" => ["fc00:0:1:2::", %w[P]] }, end_x(mid))
  end

  # A restart, a new router from the same config with the adjacencies Up
  # in the other order, sends the same SIDs; so does a flap.
  def test_restart_and_flap_keep_the_sids
    first = m(y: { end_x: 7 }).start
    a = neighbour(2, "x", "00:00:00:00:00:0a").start
    b = neighbour(3, "y", "00:00:00:00:00:0b").start
    run_for(15)
    want = { "0000.0000.0002" => ["fc00:0:1:2::", []], "0000.0000.0003" => ["fc00:0:1:7::", %w[P]] }
    assert_equal want, end_x(first)

    first.stop
    @routers.delete(first)
    [a, b].each { _1.stop; @routers.delete(_1) }
    run_for(5)
    again = m(y: { end_x: 7 }).start
    neighbour(3, "y", "00:00:00:00:00:0b").start
    run_for(5)
    neighbour(2, "x", "00:00:00:00:00:0a").start
    run_for(10)
    assert_equal want, end_x(again), "after a restart, y Up first"

    x = @routers.find { _1.system_id_s == "0000.0000.0002" }
    x.stop
    run_for(6)
    assert_equal({ "0000.0000.0003" => ["fc00:0:1:7::", %w[P]] }, end_x(again))
    x.start
    run_for(10)
    assert_equal want, end_x(again), "after a flap"
  end

  # A new neighbour on x keeps x's SID: the kernel's End.X goes, then
  # comes back with the new neighbour's link-local address.
  def test_a_new_neighbour_keeps_the_sid
    mid = m.start
    old = neighbour(2, "x", "00:00:00:00:00:0a").start
    neighbour(3, "y", "00:00:00:00:00:0b").start
    run_for(15)
    assert_equal ["fc00:0:1:2::", []], end_x(mid)["0000.0000.0002"]
    ops = @hosts[mid].adapters[1].operations
    ops.clear

    old.stop
    @routers.delete(old)
    run_for(6)
    refute end_x(mid).key?("0000.0000.0002")
    sid_ops = -> { ops.grep(ISIS::Forwarding::SidOperation).select { _1.sid.sid == "fc00:0:1:2::" } }
    assert_equal [:withdraw], sid_ops.call.map(&:kind), "no adjacency Up, no End.X in the kernel"

    neighbour(4, "x", "00:00:00:00:00:0c").start
    run_for(10)
    assert_equal ["fc00:0:1:2::", []], end_x(mid)["0000.0000.0004"]
    installed = sid_ops.call.last
    assert_equal :install, installed.kind
    assert_equal "fe80::c", installed.sid.adjacency.address6, "the new neighbour's link-local address"
  end

  # A LAN neighbour Up first cannot take x's or y's function.
  def test_lan_first_takes_no_reserved_function
    mid = router(1, [link("x"), link("y"), link("lan", network: "broadcast")],
                 { "x" => "00:00:00:00:01:0a", "y" => "00:00:00:00:01:0b", "lan" => "00:00:00:00:01:0c" }).start
    router(5, [link("lan", network: "broadcast")], { "lan" => "00:00:00:00:00:05" }).start
    run_for(15)
    neighbour(2, "x", "00:00:00:00:00:0a").start
    neighbour(3, "y", "00:00:00:00:00:0b").start
    run_for(15)
    got = end_x(mid)
    assert_equal ["fc00:0:1:2::", []], got["0000.0000.0002"]
    assert_equal ["fc00:0:1:3::", []], got["0000.0000.0003"]
    lsp = mid.databases[1][mid.originators[1].lsp_id].lsp
    lan = lsp.tlvs.to_a.grep(ISIS::Tlv::ExtendedIsReachability).flat_map(&:entries)
             .flat_map { _1.subtlvs.to_a.grep(ISIS::SubTlv::Srv6LanEndXSid) }
    assert_equal [["0000.0000.0005", "fc00:0:1:4::"]], lan.map { [_1.neighbor_id.to_s, _1.sid] }
  end

  # The configuration refuses what cannot be numbered, by name.
  def test_refused
    refuse = lambda do |interfaces|
      assert_raises(ArgumentError) { router(1, interfaces, {}) }.message
    end
    assert_match(/interface x: end_x pins a point-to-point link's function; a broadcast one takes none/,
                 refuse.call([link("x", network: "broadcast", end_x: 3)]))
    assert_match(/interface x: end_x is true, false or a function of 2 or more, not 1/, refuse.call([link("x", end_x: 1)]))
    assert_match(/end_x is true, false or a function of 2 or more, not "3"/, refuse.call([link("x", end_x: "3")]))
    assert_match(/interfaces x and y both pin End.X function 3/,
                 refuse.call([link("x", end_x: 3), link("y", end_x: 3)]))
  end

  # policy.srv6 refuses a locator whose function bits cannot hold a
  # reserved function, and changes nothing.
  def test_policy_srv6_refuses_a_narrow_locator
    mid = m(y: { end_x: 9 })
    narrow = { "name" => "narrow", "prefix" => "fc00:0:11::/48",
               "structure" => { "block" => 32, "node" => 16, "function" => 3, "argument" => 0 } }
    e = assert_raises(ArgumentError) { mid.set_srv6("advertise" => narrow) }
    assert_match(/locator narrow has 3 function bits, too few for interface y's End.X function 9/, e.message)
    assert_equal %w[main], mid.srv6.locators.map(&:name)
  end
end
