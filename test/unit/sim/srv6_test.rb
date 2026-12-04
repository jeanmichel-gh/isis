# frozen_string_literal: true

require_relative "../../test_helper"
require_relative "../../support/sim_host"

# isis4r-sim's SRv6 (docs/design/srv6.md, "Work", 6): the topology's
# srv6, the SRV6 catalog through #fault, the locator actions and the
# three SRv6 behaviours, against an ordinary Router, the DUT, that runs
# SRv6 and reads what the simulated systems send:
#
#   dut -- s1 -- p1 -- p2
#
# s1 is the simulator's own system, fc00:0:9::/48 from its own srv6; p1
# and p2 are simulated, fc00:0:101::/48 and fc00:0:102::/48 from the
# topology's block and their System IDs.
class TestSimSrv6 < Minitest::Test
  HELLO = { hello_interval: 1, hello_multiplier: 3 }.freeze
  STRUCTURE = { "block" => 32, "node" => 16, "function" => 16 }.freeze
  P1 = "fc00:0:101::/48"
  P2 = "fc00:0:102::/48"

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
  end

  def topology_hash
    { "simulator" => { "system_id" => "0000.0000.0009", "hostname" => "s1", "areas" => ["49.0001"], "level" => 1,
                       "minimum_lsp_interval" => 1, "ipv6" => true, "router_id" => "10.255.0.9",
                       "srv6" => { "locators" => [{ "name" => "main", "prefix" => "fc00:0:9::/48", "structure" => STRUCTURE }] },
                       "interfaces" => [{ "name" => "a" }.merge(HELLO.transform_keys(&:to_s))] },
      "srv6" => {},
      "routers" => [{ "name" => "p1", "system_id" => "0000.0000.0101", "loopback" => "10.255.1.1" },
                    { "name" => "p2", "system_id" => "0000.0000.0102", "loopback" => "10.255.1.2" }],
      "links" => [{ "from" => "s1", "to" => "p1" }, { "from" => "p1", "to" => "p2" }] }
  end

  def start
    @topology = ISIS::Sim::Topology.from_hash(@hash || topology_hash)
    @sim = ISIS::Sim::Simulator.new(@topology, clock: @clock, scheduler: @scheduler, log: @log,
                                               host: SimHost.new(@wires, { "a" => "00:00:00:00:00:09" }))
    @dut = ISIS::Router.new({ system_id: "0000.0000.0001", hostname: "dut", minimum_lsp_interval: 1, ipv6: true,
                              router_id: "10.255.0.1",
                              srv6: { locators: [{ name: "main", prefix: "fc00:0:1::/48",
                                                   structure: { block: 32, node: 16, function: 16 } }] },
                              interfaces: [{ name: "a", **HELLO }] }.merge(@dut_more || {}),
                            clock: @clock, scheduler: @scheduler, log: @log,
                            host: SimHost.new(@wires, { "a" => "00:00:00:00:00:01" }))
    @sim.start
    @dut.start
    run_for(15)
  end

  def run_for(seconds, step: 0.5)
    (seconds / step).ceil.times do
      @scheduler.advance(step)
      @sim.step(wait: 0)
      @dut.step(wait: 0)
    end
  end

  def srv6 = ISIS::Daemon::Views.new(@dut).srv6[:levels][1]
  def node(id) = srv6[:nodes].find { _1[:system_id] == id }
  def route(prefix) = @dut.decisions[1].routes[prefix]
  def findings = srv6[:findings].map { _1[:name] }

  def end_x(id) = node(id)[:end_x_sids].map { _1[:sid] }.sort

  # Each simulated system sends what isisd sends: its locator in TLV 27
  # with an End and an End.DT6 SID, the locator in TLV 236, an End.X SID
  # per link; the DUT reads it, with no finding, and routes to it.
  def test_each_system_is_an_srv6_node
    start
    p1 = node("0000.0000.0101")
    assert p1[:capabilities], "SRv6 Capabilities in p1's TLV 242"
    assert_equal [P1], p1[:locators].map { _1[:prefix] }
    sids = p1[:locators].first[:end_sids].map { [_1[:behavior], _1[:sid]] }
    assert_equal [["End", "fc00:0:101::"], ["End.DT6", "fc00:0:101:1::"]], sids
    assert_equal %w[fc00:0:101:2:: fc00:0:101:3::], end_x("0000.0000.0101"), "one per link, s1 and p2"
    assert_equal ["fc00:0:102:2::"], end_x("0000.0000.0102")
    assert_empty findings
    assert_equal 30, route(P2)&.metric
    state = @sim.state[:systems].find { _1[:name] == "p2" }
    assert_equal [P2, false], state.values_at(:locator, :locator_withdrawn)
  end

  # With usid (step 9b), each simulated system sends a uN and uAs, with
  # RFC 9800's behaviours and SID Structures, as isisd with usid does;
  # the DUT reads them with no finding and routes to the locators.
  def test_usid
    @hash = topology_hash.merge("srv6" => { "usid" => true })
    start
    p1 = node("0000.0000.0101")
    sids = p1[:locators].first[:end_sids].map { [_1[:behavior], _1[:sid], _1[:structure]] }
    assert_equal [["End with NEXT-CSID", "fc00:0:101::", [32, 16, 0, 80]], ["End.DT6", "fc00:0:101:1::", [32, 16, 16, 0]]],
                 sids
    assert_equal [["End.X with NEXT-CSID", [32, 16, 16, 64]]], p1[:end_x_sids].map { _1.values_at(:behavior, :structure) }.uniq
    assert_empty findings
    assert_equal 30, route(P2)&.metric
  end

  # Each SRV6 entry in p2's LSPs, on a locator of its own: the DUT makes
  # the entry's finding, and still routes to p2's own locator.
  def test_each_entry_makes_its_finding
    start
    ISIS::Fault.srv6_names.each do |name|
      answer = @sim.fault(name, router: "p2")
      assert_equal "fc00:f:#{(@sim.faults.size).to_s(16)}::/48", answer[:context][:locator]
      refute(answer[:tlvs].any? { _1[:hex].start_with?("f2") }, "p2 keeps its own TLV 242")
      run_for(4)
      assert_includes findings, name.to_s, name
      assert route(P2), "#{name}: p2's own locator is still routed"
      @sim.fault_clear("p2")
      run_for(4)
      assert_empty findings, "#{name} cleared"
    end
  end

  def test_a_plan_injects_nothing
    start
    answer = @sim.fault(:behavior_unknown, router: "p2", locator: "fc00:e:1::/48", plan: true)
    assert_equal [true, "fc00:e:1::/48"], [answer[:plan], answer[:context][:locator]]
    assert_empty @sim.faults
  end

  # A system whose locator is withdrawn is not an SRv6 node, so an entry
  # there tests nothing; and an SR entry still needs segment routing.
  def test_an_srv6_entry_needs_a_locator
    start
    @sim.locator_withdraw("p2")
    e = assert_raises(ArgumentError) { @sim.fault(:behavior_unknown, router: "p2") }
    assert_match(/withdrawn/, e.message)
    e = assert_raises(ArgumentError) { @sim.fault(:srgb_overlap, router: "p1") }
    assert_match(/no segment routing/, e.message)
  end

  def test_locator_withdraw_and_advertise
    start
    @sim.locator_withdraw("p2")
    run_for(4)
    assert_nil route(P2)
    assert_nil node("0000.0000.0102")&.dig(:capabilities), "TLV 242's SRv6 sub-TLVs went too"
    assert_equal %w[fc00:0:101:2:: fc00:0:101:3::], end_x("0000.0000.0101"), "p1's End.X SIDs stay"
    @sim.locator_advertise("p2")
    run_for(4)
    assert_equal 30, route(P2)&.metric
    assert_raises(ArgumentError) { @sim.locator_withdraw("s1") }
  end

  # Down 5 s, up 5 s, twice, from at once: no route to p2's locator
  # while down.
  def test_locator_flap
    start
    answer = @sim.behave(:locator_flap, router: "p2", count: 2, down: 5, up: 5)
    assert_equal [P2, 15.0], answer.values_at(:locator, :ends_in)
    seen = []
    32.times do
      run_for(0.5)
      seen << (route(P2) ? :up : :down)
    end
    assert_equal %i[down up down up], seen.chunk_while { _1 == _2 }.map(&:first)
    assert_nil @sim.behaviour, "it ends on its own"
  end

  # Every interval, p1's End.X SIDs move past the ones before; an
  # interval after the last, the first values come back and it ends. Its
  # End and End.DT6 SIDs stay.
  def test_end_x_change
    start
    first = end_x("0000.0000.0101")
    @sim.behave(:end_x_change, router: "p1", count: 3, interval: 6)
    seen = [first]
    run_for(3)
    3.times do
      run_for(6)
      seen << end_x("0000.0000.0101")
    end
    assert_equal 4, seen.uniq.size, seen.inspect
    assert_equal ["fc00:0:101:8::", "fc00:0:101:9::"], seen.last
    assert_equal "fc00:0:101::", node("0000.0000.0101")[:locators].first[:end_sids].first[:sid]
    run_for(6)
    assert_equal first, end_x("0000.0000.0101")
    assert_nil @sim.behaviour, "it ends on its own"
  end

  # p2 sends p1's locator as well, the A flag clear; RFC 9352 section 6
  # has no rule for it. What the DUT does is recorded: here it reads the
  # locator in both nodes, and routes it through both, p1 the nearer.
  def test_locator_shared
    start
    @sim.behave(:locator_shared, router: "p1", other: "p2")
    run_for(4)
    assert_equal [P2, P1], node("0000.0000.0102")[:locators].map { _1[:prefix] }
    assert_equal 20, route(P1)&.metric
    @sim.behave_stop
    run_for(4)
    assert_equal [P2], node("0000.0000.0102")[:locators].map { _1[:prefix] }
  end

  # Flex-algo locators (docs/design/srv6.md, "Flex-algo locators"): with
  # flex_blocks, each simulated system in 128 advertises a locator of 128
  # numbered in 128's block, p1 fc00:80:101::/48, or its own flex_locators,
  # p2 fc00:81:2::/48; in TLV 27 only, with End.X SIDs of 128 on every
  # link. s1 and the DUT take part too, the DUT with the FAD, so the DUT
  # routes to each from 128's tree.
  def test_flex_algo_locators
    flex = [{ "algorithm" => 128, "advertise" => false }]
    @hash = topology_hash
    @hash["srv6"] = { "flex_blocks" => { "128" => "fc00:80::/32" } }
    @hash["simulator"]["flex_algo"] = flex
    @hash["simulator"]["srv6"]["locators"] << { "name" => "flex", "prefix" => "fc00:80:9::/48", "algorithm" => 128,
                                               "structure" => STRUCTURE }
    @hash["routers"][0]["flex_algo"] = flex
    @hash["routers"][1].merge!("flex_algo" => flex, "flex_locators" => { "128" => "fc00:81:2::/48" })
    @dut_more = { flex_algo: [{ algorithm: 128 }],
                  srv6: { locators: [{ name: "main", prefix: "fc00:0:1::/48", structure: { block: 32, node: 16, function: 16 } },
                                     { name: "flex", prefix: "fc00:80:1::/48", algorithm: 128,
                                       structure: { block: 32, node: 16, function: 16 } }] } }
    start
    p1 = node("0000.0000.0101")
    assert_equal [[P1, 0], ["fc00:80:101::/48", 128]], p1[:locators].map { [_1[:prefix], _1[:algorithm]] }
    assert_equal [["fc00:80:101:2::", 128], ["fc00:80:101:3::", 128]],
                 p1[:end_x_sids].select { _1[:algorithm] == 128 }.map { [_1[:sid], _1[:algorithm]] }.sort
    assert_equal [[P2, 0], ["fc00:81:2::/48", 128]], node("0000.0000.0102")[:locators].map { [_1[:prefix], _1[:algorithm]] }
    assert_empty findings
    assert_equal [20, 128], [route("fc00:80:101::/48").metric, route("fc00:80:101::/48").locator.algorithm]
    assert_equal [30, 128], [route("fc00:81:2::/48").metric, route("fc00:81:2::/48").locator.algorithm]
    reach = @dut.databases[1].entries.filter_map(&:lsp).flat_map { _1.tlvs.to_a }.grep(ISIS::Tlv::Ipv6Reachability)
                .flat_map(&:entries).map(&:prefix)
    assert_empty reach.grep(/\Afc00:8[01]:/), "no locator of 128 in TLV 236"
  end

  def test_flex_locators_refused
    hash = topology_hash
    hash["routers"][0]["flex_locators"] = { "128" => "fc00:80:1::/48" }
    e = assert_raises(ISIS::Sim::Topology::Error) { ISIS::Sim::Topology.from_hash(hash) }
    assert_match(/flex_locators: 128 is not an algorithm of its flex_algo/, e.message)
    hash = topology_hash.except("srv6")
    hash["simulator"].delete("srv6")
    hash["routers"][0].merge!("flex_algo" => [{ "algorithm" => 128 }], "flex_locators" => { "128" => "fc00:80:1::/48" })
    e = assert_raises(ISIS::Sim::Topology::Error) { ISIS::Sim::Topology.from_hash(hash.merge("segment_routing" => {})) }
    assert_match(/p1.flex_locators: needs an srv6 section/, e.message)
    hash = topology_hash
    hash["srv6"] = { "flex_blocks" => { "12" => "fc00:80::/32" } }
    e = assert_raises(ISIS::Sim::Topology::Error) { ISIS::Sim::Topology.from_hash(hash) }
    assert_match(/12 is not an algorithm, 128 to 255/, e.message)
  end
end
