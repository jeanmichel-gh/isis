# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/sim_host"

# Flex-algo's topologies over SRv6 (ISIS::Fault.srv6_flex_topologies,
# docs/design/srv6.md step 8), on real routers on simulated wires and a
# manual clock: every system an ordinary Router running SRv6 alone, no
# SR-MPLS, with fc00:0:N::/48 of algorithm 0 and fc00:80:N::/48 of 128
# (32, 16, 16), End function 0, End.DT6 1, End.X from 2, while it takes
# part in 128. S's route to D's 128 locator, and with a repair its
# backups, must be what the entry expects, written by hand
# (Fault::SRV6_FLEX_ALGO). test/interop/srv6_flex_algo_topology_test.rb
# runs the same in network namespaces, for the fault matrix.
class TestFaultSrv6FlexTopology < Minitest::Test
  K = ISIS::Fault::FLEX_ALGO
  STRUCTURE = { block: 32, node: 16, function: 16 }.freeze

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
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

  def colors(groups) = Array(groups).map { "b#{_1}" }

  # +name+'s flex_algo, as FlexTopologyLab writes it, or nil for a system
  # that takes no part.
  def flex_config(entry, name)
    return nil if entry[:not_taking_part].include?(name)

    fad = entry[:fads][name] or return [{ algorithm: K, advertise: false }]
    c = { algorithm: K, priority: fad.fetch(:priority, 128) }
    c[:metric_type] = fad[:metric_type] if fad[:metric_type]
    Array(fad[:subtlvs]).each do |sub|
      key, value = sub.first
      case key
      when :fad_exclude_admin_group then c[:exclude_any] = colors(value[:groups])
      when :fad_include_any_admin_group then c[:include_any] = colors(value[:groups])
      when :fad_include_all_admin_group then c[:include_all] = colors(value[:groups])
      when :fad_exclude_srlg then c[:exclude_srlg] = value[:srlgs]
      end
    end
    [c]
  end

  def build(entry)
    systems = entry[:links].flat_map { |a, b,| [a, b] }.uniq
    @number = systems.each_with_index.to_h { |s, i| [s, i + 1] }
    repair = entry[:expect][:repair]
    used = entry[:links].flat_map { |_, _, _, a, b| [a, b].compact.flat_map { Array(_1[:affinity]) } } +
           entry[:fads].values.flat_map { |f| Array(f[:subtlvs]).flat_map { Array(_1.values.first[:groups]) } }
    ifaces = Hash.new { |h, k| h[k] = [] }
    entry[:links].each_with_index do |(a, b, metric, attrs, back), k|
      [[a, b, attrs, 1], [b, a, back || attrs, 2]].each do |me, peer, at, end_n|
        c = { name: "to#{peer}", metric: Integer(metric), hello_interval: 1, hello_multiplier: 3,
              ip_addresses: ["10.1.#{k}.#{end_n}"] }
        c[:affinity] = colors(at[:affinity]) if at[:affinity]
        c[:delay] = at[:delay] if at[:delay]
        c[:te_metric] = at[:te_metric] if at[:te_metric]
        c[:srlg] = at[:srlg] if at[:srlg]
        c[:ti_lfa] = "link" if repair && me == "S" && peer == repair[:link]
        ifaces[me] << [c, [a, b].join("-")]
      end
    end
    ifaces.each do |id, list|
      n = @number[id]
      wires = list.to_h { |c, wire| [c[:name], wire] }
      macs = list.to_h { |c, _| [c[:name], format("00:00:00:%02x:00:%02x", n, @macs += 1)] }
      flex = flex_config(entry, id)
      locators = [{ name: "main", prefix: format("fc00:0:%x::/48", n), structure: STRUCTURE }]
      locators << { name: "flex", prefix: format("fc00:80:%x::/48", n), algorithm: K, structure: STRUCTURE } if flex
      conf = { system_id: format("0000.0000.%04x", n), hostname: id, minimum_lsp_interval: 1,
               interfaces: list.map(&:first), ipv6: true, router_id: "10.255.0.#{n}",
               ipv6_prefixes: [{ prefix: format("2001:db8:ff::%x/128", n), metric: 0 }],
               srv6: { locators: locators } }
      conf[:flex_algo] = flex if flex
      conf[:affinity_map] = used.uniq.to_h { ["b#{_1}", _1] } unless used.empty?
      @routers[id] = ISIS::Router.new(conf, clock: @clock, scheduler: @scheduler, log: @log,
                                            host: SimHost.new(WireNames.new(@wires, wires), macs))
    end
    @routers.each_value(&:start)
    run_for(20)
  end

  def flex(name) = format("fc00:80:%x::/48", @number.fetch(name))
  def base(name) = format("fc00:0:%x::/48", @number.fetch(name))

  # Every own SID of +algorithm+ of every router, symbolically: { sid =>
  # [:end, X] }. A SID of another algorithm is not named, so a repair
  # that uses one reads [:unknown, SID].
  def sid_names(algorithm)
    @routers.flat_map do |id, r|
      r.decisions[1].srv6_table.own.select { _1.algorithm == algorithm }.map do |s|
        [s.sid, s.kind == :end_x ? [:end_x, id, s.adjacency.circuit.delete_prefix("to")] : [s.kind, id]]
      end
    end.to_h
  end

  def backup(b, algorithm)
    case b
    when ISIS::Spf::Backups::Backup
      names = sid_names(algorithm)
      { case: b.repair.case, first_hop: b.adjacency.circuit.delete_prefix("to"),
        sids: b.sids.map { names.fetch(_1, [:unknown, _1]) } }
    when ISIS::Spf::Backups::Unprotected then { unprotected: b.reason }
    when ISIS::Spf::Backups::Ecmp then { ecmp: true }
    else { none: b }
    end
  end

  # What S holds, as Fault::SRV6_FLEX_ALGO writes it.
  def reading(entry)
    s = @routers["S"]
    status = s.flex_algos[1].statuses[K]
    return { taking_part: false } unless status&.participating

    winner = @number.key(Integer(status.origin.split(".").last, 16))
    out = { winner: winner }
    r = s.decisions[1].routes[flex("D")]
    if r
      out[:first_hops] = r.adjacencies.map { _1.circuit.delete_prefix("to") }.sort
      out[:metric] = r.metric
      assert_equal K, r.locator.algorithm
    else
      out[:unreachable] = true
    end
    return out unless entry[:expect][:repair]

    out.merge(repair: backup(s.decisions[1].flex_srv6_backups[K].routes[flex("D")], K),
              base_repair: backup(s.decisions[1].srv6_backups.routes[base("D")], 0))
  end

  ISIS::Fault.srv6_flex_topology_names.each do |name|
    define_method(:"test_#{name}") do
      entry = ISIS::Fault.srv6_flex_topologies.find { _1[:name] == name }
      build(entry)
      assert_equal entry[:srv6], reading(entry), entry[:description]
      # A locator of 128 is never in TLV 236 (RFC 9352 section 5).
      reach = @routers["S"].decisions[1].database.entries.filter_map(&:lsp).flat_map { _1.tlvs.to_a }
                           .grep(ISIS::Tlv::Ipv6Reachability).flat_map(&:entries).map(&:prefix)
      assert_empty reach.grep(/\Afc00:80:/)
    end
  end

  # Every flex topology runs over SRv6, then SRv6 flex-algo's own; and an
  # own one's SR-MPLS repair is the one TI-LFA gives on 128's graph, as
  # test/unit/fault_topology_test.rb holds TOPOLOGIES' to it.
  def test_every_flex_topology_is_there
    assert_equal ISIS::Fault.flex_topology_names, ISIS::Fault::SRV6_FLEX_ALGO.keys
    assert_equal ISIS::Fault.flex_topology_names + [:fa_srv6_ti_lfa_end_x], ISIS::Fault.srv6_flex_topology_names
  end

  def test_an_own_topology_repairs_as_ti_lfa_does
    entry = ISIS::Fault.srv6_flex_topologies.find { _1[:name] == :fa_srv6_ti_lfa_end_x }
    build(entry)
    b = @routers["S"].decisions[1].flex_srv6_backups[K].routes[flex("D")]
    want = entry[:expect][:repair]
    name = ->(id) { @number.key(Integer(ISIS::SystemId.from_bytes(id.byteslice(0, 6)).to_s.split(".").last, 16)) }
    segments = b.repair.segments.map { |s| s[:node] ? [:node, name.(s[:node])] : [:adj, *s[:adj].map(&name)] }
    assert_equal [want[:case], want[:first_hop], want[:segments]], [b.repair.case, name.(b.repair.first_hop), segments]
  end
end
