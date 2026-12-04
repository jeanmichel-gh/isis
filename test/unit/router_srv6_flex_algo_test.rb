# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/sim_host"

# SRv6 flex-algo locators (docs/design/srv6.md, "Flex-algo locators",
# step 8) between routers on simulated wires, SRv6 alone, no SR-MPLS: a
# square, S to A at 1, A to D at 1 and red, S to B at 5, B to D at 5. D
# advertises algorithm 128's FAD, excluding red; every system takes part
# in 128 unless the test says not, and has two locators, fc00:0:N::/48 of
# algorithm 0 and fc00:80:N::/48 of 128 (32, 16, 16).
#
# The expectations are this reader's arithmetic from RFC 9350 sections 8,
# 13 and 14.2 and RFC 9352 sections 5 and 8, not the library's output.
class TestRouterSrv6FlexAlgo < Minitest::Test
  K = 128
  STRUCTURE = { block: 32, node: 16, function: 16, argument: 0 }.freeze
  SQUARE = [["S", "A", 1, {}], ["A", "D", 1, { affinity: %w[red] }], ["S", "B", 5, {}], ["B", "D", 5, {}]].freeze

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @sink = []
    logger = TestLogs.logger(@clock)
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: logger, tracer: TestLogs.tracer(@clock))
    @log.on_event { |e| @sink << e }
    @routers = {}
    @macs = 0
  end

  def teardown
    @routers.each_value(&:stop)
  end

  def run_for(seconds, step: 0.5)
    (seconds / step).ceil.times do
      @scheduler.advance(step)
      @routers.each_value { |r| r.step(wait: 0) }
    end
  end

  WireNames = Struct.new(:wires, :names) do
    def [](iface) = wires[names.fetch(iface)]
  end

  # The systems of +links+, numbered from 1 as they first appear.
  def build(links = SQUARE, not_taking_part: [], more: {})
    systems = links.flat_map { |a, b,| [a, b] }.uniq
    @number = systems.each_with_index.to_h { |s, i| [s, i + 1] }
    ifaces = Hash.new { |h, k| h[k] = [] }
    links.each do |a, b, metric, attrs|
      [[a, b], [b, a]].each do |me, peer|
        c = { name: "to#{peer}", metric: metric, hello_interval: 1, hello_multiplier: 3 }.merge(attrs)
        ifaces[me] << [c, [a, b].join("-")]
      end
    end
    ifaces.each do |id, list|
      n = @number[id]
      wires = list.to_h { |c, wire| [c[:name], wire] }
      macs = list.to_h { |c, _| [c[:name], format("00:00:00:%02x:00:%02x", n, @macs += 1)] }
      fad = { algorithm: K, priority: 100, advertise: id == "D", exclude_any: %w[red],
              participate: !not_taking_part.include?(id) }
      conf = { system_id: format("0000.0000.%04x", n), hostname: id, minimum_lsp_interval: 1,
               interfaces: list.map(&:first), forwarding: true, ipv6: true, router_id: "10.255.0.#{n}",
               affinity_map: { "red" => 1 }, flex_algo: [fad],
               ipv6_prefixes: [{ prefix: format("2001:db8:ff::%x/128", n), metric: 0 }],
               srv6: { locators: [{ name: "main", prefix: format("fc00:0:%x::/48", n), structure: STRUCTURE },
                                  { name: "red", prefix: format("fc00:80:%x::/48", n), algorithm: K,
                                    structure: STRUCTURE }] } }.merge(more.fetch(id, {}))
      @routers[id] = ISIS::Router.new(conf, clock: @clock, scheduler: @scheduler, log: @log,
                                            host: SimHost.new(WireNames.new(@wires, wires), macs))
    end
    @routers.each_value(&:start)
    run_for(20)
  end

  def flex(name) = format("fc00:80:%x::/48", @number.fetch(name))
  def base(name) = format("fc00:0:%x::/48", @number.fetch(name))
  def lsp(of, by = "S") = @routers[by].databases[1][@routers[of].originators[1].lsp_id].lsp
  def grep(lsp, klass) = lsp.tlvs.to_a.grep(klass)

  # The End.X SIDs of +of+'s TLV 22 entry to +to+, as [SID, algorithm].
  def end_x(of, to)
    id = (ISIS::Pdu.dotted_octets(format("0000.0000.%04x", @number.fetch(to))) + "\x00".b).b
    entry = grep(lsp(of), ISIS::Tlv::ExtendedIsReachability).flat_map(&:entries).find { _1.neighbor.b == id }
    entry.subtlvs.to_a.grep(ISIS::SubTlv::Srv6EndXSid).map { [_1.sid, _1.algorithm] }
  end

  def hops(route) = route.adjacencies.map { _1.circuit.delete_prefix("to") }.sort

  # S says it takes part in 128 in SR-Algorithm, with SRv6 alone; sends its
  # 128 locator in TLV 27 and not in TLV 236 (RFC 9352 section 5: "SHOULD
  # NOT be advertised in Prefix Reachability TLVs"); and an End.X SID of
  # 128 on each link 128 keeps, from the 128 locator. A's link to D is red,
  # which D's FAD excludes, so it has algorithm 0's End.X alone.
  def test_origination
    build
    cap = grep(lsp("S"), ISIS::Tlv::RouterCapability).flat_map { _1.subtlvs.to_a }
    assert_equal [0, K], cap.grep(ISIS::SubTlv::SrAlgorithm).first.algorithms.to_a
    assert_equal [K], grep(lsp("D"), ISIS::Tlv::RouterCapability).flat_map { _1.subtlvs.to_a }
                       .grep(ISIS::SubTlv::Fad).map(&:algorithm)
    entries = grep(lsp("S"), ISIS::Tlv::Srv6Locator).flat_map(&:entries)
    assert_equal [[base("S"), 0], [flex("S"), K]], entries.map { [_1.locator, _1.algorithm] }
    assert_equal [%w[fc00:80:1:: End], %w[fc00:80:1:1:: End.DT6]],
                 entries.last.subtlvs_of(ISIS::SubTlv::Srv6EndSid).map { [_1.sid, _1.behavior_name] }
    reach = grep(lsp("S"), ISIS::Tlv::Ipv6Reachability).flat_map(&:entries).map(&:prefix)
    assert_includes reach, base("S")
    refute_includes reach, flex("S")

    # Functions from 2, per locator: A's links are S, then D.
    assert_equal [["fc00:0:2:2::", 0], ["fc00:80:2:2::", K]], end_x("A", "S")
    assert_equal [["fc00:0:2:3::", 0]], end_x("A", "D")
    assert_equal [["fc00:0:3:2::", 0]], end_x("D", "A")
    assert_equal 2, end_x("B", "D").size
  end

  # S's route to D's 128 locator comes from 128's tree, by B at 10, where
  # algorithm 0's goes by A at 2 (RFC 9350 section 14.2's MUST); it is in
  # S's IP routes and installed, with algorithm 128 in show.routes. S's own
  # End.X SIDs of 128 are installed beside algorithm 0's, and show.srv6
  # gives each its algorithm.
  def test_the_route_comes_from_the_algorithm
    build
    d = @routers["S"].decisions[1]
    r = d.routes.fetch(flex("D"))
    assert_equal [10, ["B"], K], [r.metric, hops(r), r.locator.algorithm]
    assert_equal [2, ["A"]], [d.routes.fetch(base("D")).metric, hops(d.routes.fetch(base("D")))]
    assert_equal [5, ["B"]], [d.routes.fetch(flex("B")).metric, hops(d.routes.fetch(flex("B")))]
    installed = @routers["S"].adapters[1].operations.grep(ISIS::Forwarding::Operation)
                             .select { _1.kind == :install }.map { _1.route.prefix }
    assert_includes installed, flex("D")

    views = ISIS::Daemon::Views.new(@routers["S"])
    row = views.routes.find { _1[:prefix] == flex("D") }
    assert_equal [true, K, 10], row.values_at(:locator, :algorithm, :metric)
    assert_equal 0, views.routes.find { _1[:prefix] == base("D") }[:algorithm]

    own = d.srv6_table.own.map { [_1.sid, _1.kind, _1.algorithm] }
    assert_includes own, ["fc00:80:1::", :end, K]
    assert_includes own, ["fc00:80:1:2::", :end_x, K]
    sids = views.srv6[:sids]
    assert_equal [K, "toA"], sids.find { _1[:sid] == "fc00:80:1:2::" }.values_at(:algorithm, :interface)
    assert_equal "installed", sids.find { _1[:sid] == "fc00:80:1:2::" }[:kernel]
    nodes = views.srv6[:levels][1][:nodes]
    d_node = nodes.find { _1[:hostname] == "D" }
    assert_equal [0, K], d_node[:locators].map { _1[:algorithm] }
    assert_includes d_node[:end_x_sids].map { _1[:algorithm] }, K
  end

  # S takes no part in 128: it sends no 128 locator and no End.X of 128,
  # SR-Algorithm lists 0 alone, and it installs no locator of 128 (RFC
  # 9350 section 14.2: "MUST NOT be installed"). The others still route
  # each other's.
  def test_not_taking_part
    build(not_taking_part: ["S"])
    assert_equal [0], grep(lsp("S"), ISIS::Tlv::RouterCapability).flat_map { _1.subtlvs.to_a }
                        .grep(ISIS::SubTlv::SrAlgorithm).first.algorithms.to_a
    assert_equal [base("S")], grep(lsp("S"), ISIS::Tlv::Srv6Locator).flat_map(&:entries).map(&:locator)
    assert_equal [["fc00:0:1:2::", 0]], end_x("S", "A")
    routes = @routers["S"].decisions[1].routes
    assert_empty routes.keys.grep(/\Afc00:80:/)
    assert_empty @routers["S"].decisions[1].srv6_table.own.reject { _1.algorithm.zero? }
    assert routes.key?(base("D"))
    assert_equal [5, ["D"]], [@routers["B"].decisions[1].routes.fetch(flex("D")).metric,
                               hops(@routers["B"].decisions[1].routes.fetch(flex("D")))]
    refute @routers["B"].decisions[1].routes.key?(flex("S"))
  end

  # S stops taking part while running (policy.flex_algo): its 128 locator
  # and End.X SIDs go, the routes to the others' 128 locators are withdrawn,
  # and an event of kind srv6 says the locator was withdrawn. Taking part
  # again brings them back.
  def test_taking_part_changes
    build
    @routers["S"].set_flex_algo(K, { participate: false })
    run_for(5)
    assert_empty @routers["S"].decisions[1].routes.keys.grep(/\Afc00:80:/)
    refute @routers["A"].decisions[1].routes.key?(flex("S"))
    withdrawn = @sink.find { _1.kind == :srv6 && _1.data[:change] == :withdrawn && _1.data[:algorithm] == K }
    assert withdrawn, "an srv6 event for the withdrawn locator"
    assert_equal flex("S"), withdrawn.data[:locator]
    ops = @routers["S"].adapters[1].operations.grep(ISIS::Forwarding::Operation)
    assert(ops.any? { _1.kind == :withdraw && _1.route.prefix == flex("D") })
    sids = @routers["S"].adapters[1].operations.grep(ISIS::Forwarding::SidOperation)
    assert(sids.any? { _1.kind == :withdraw && _1.sid.sid == "fc00:80:1:2::" }, "S's End.X SID of 128 withdrawn")

    @routers["S"].set_flex_algo(K, { participate: true })
    run_for(5)
    assert_equal 10, @routers["S"].decisions[1].routes.fetch(flex("D")).metric
    assert @routers["A"].decisions[1].routes.key?(flex("S"))
  end

  # The FAD changes to exclude nothing: A's link to D is kept, so A sends
  # an End.X of 128 on it, and S's 128 route to D goes by A at 2.
  def test_a_new_fad_moves_the_end_x_sids
    build
    @routers["D"].set_flex_algo(K, { exclude_any: [] })
    run_for(10)
    assert_equal [["fc00:0:2:3::", 0], ["fc00:80:2:3::", K]], end_x("A", "D")
    r = @routers["S"].decisions[1].routes.fetch(flex("D"))
    assert_equal [2, ["A"]], [r.metric, hops(r)]
  end

  # A FAPM in TLV 27 is ignored and reported (RFC 9350 section 8: "MUST
  # be ignored"; "the Algorithm and Metric fields ... MUST be used
  # instead"): D's second 128 locator at metric 7 with a FAPM of 1000 is
  # reached at 10 + 7.
  def test_a_fapm_in_the_locator_is_ignored
    build
    entry = { locator: "fc00:81:3::/48", metric: 7, algorithm: K, subtlvs: [{ fapm: { algorithm: K, metric: 1000 } }] }
    @routers["D"].originators[1].inject([ISIS::Tlv::Srv6Locator.new(entries: [entry])], "a FAPM in TLV 27")
    run_for(5)
    r = @routers["S"].decisions[1].routes.fetch("fc00:81:3::/48")
    assert_equal [17, ["B"], K], [r.metric, hops(r), r.locator.algorithm]
    assert_includes @routers["S"].decisions[1].srv6_table.findings.map(&:name), :fapm_in_locator
  end

  # RFC 9352 section 5's two longest-match hazards, reported, inconclusive,
  # and nothing prevented: B advertises fc00:80:3::/64 in TLV 236, longer
  # than D's 128 locator and covering its End SID; and a locator of
  # algorithm 0, fc00:80:3::/56, also longer.
  def test_the_longest_match_hazards
    build
    reach = ISIS::Tlv::Ipv6Reachability.new([{ prefix: "fc00:80:3::/64", metric: 0 }])
    loc = ISIS::Tlv::Srv6Locator.new(entries: [{ locator: "fc00:80:3::/56", metric: 0, algorithm: 0 }])
    @routers["B"].originators[1].inject([reach], "a longer prefix")
    run_for(5)
    texts = @routers["S"].decisions[1].srv6_table.findings.select { _1.name == :locator_not_longest }.map(&:to_s)
    assert(texts.any? { _1.include?("SID fc00:80:3:: of locator fc00:80:3::/48 (algorithm 128): a prefix, fc00:80:3::/64") },
           texts.inspect)
    @routers["B"].originators[1].inject([loc], "a longer locator")
    run_for(5)
    texts = @routers["S"].decisions[1].srv6_table.findings.select { _1.name == :locator_not_longest }.map(&:to_s)
    assert(texts.any? { _1.include?("another locator, fc00:80:3::/56 of algorithm 0, is a longer match") }, texts.inspect)
    assert_equal :inconclusive, @routers["S"].decisions[1].srv6_table.findings.find { _1.name == :locator_not_longest }.channel
    assert @routers["S"].decisions[1].routes.key?(flex("D"))
  end
end
