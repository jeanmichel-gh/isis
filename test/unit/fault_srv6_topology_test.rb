# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/sim_host"

# TI-LFA's topologies over SRv6 (ISIS::Fault.srv6_topologies), on real
# routers on simulated wires and a manual clock: every system an
# ordinary Router running SRv6 alone, no SR-MPLS, with the locator
# fc00:0:N::/48 (32, 16, 16), End function 0, End.DT6 1, End.X from 2,
# and 2001:db8:ff::N/128. The PLR protects its link to the failure's
# neighbor, or the node, and its backup to D's loopback must be the SIDs
# the entry expects, which were written by hand (Fault::SRV6_TI_LFA).
# test/interop/frr_srv6_ti_lfa_test.rb runs the same in network
# namespaces, for the fault matrix.
class TestFaultSrv6Topology < Minitest::Test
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

  # The routers of +entry+, as TopologyLab numbers them: system N is
  # 0000.0000.NNNN, its interface toward Y "toY".
  def build(entry)
    systems = ISIS::Fault.topology_systems(entry[:name])
    @number = systems.each_with_index.to_h { |s, i| [s, i + 1] }
    kind, neighbor = entry[:failure]
    ifaces = Hash.new { |h, k| h[k] = [] }
    entry[:links].each do |a, b, metric|
      [[a, b], [b, a]].each do |me, peer|
        c = { name: "to#{peer}", metric: Integer(metric), hello_interval: 1, hello_multiplier: 3 }
        c[:ti_lfa] = kind.to_s if me == entry[:plr] && peer == neighbor
        ifaces[me] << [c, [a, b].join("-")]
      end
    end
    ifaces.each do |id, list|
      n = @number[id]
      wires = list.to_h { |c, wire| [c[:name], wire] }
      # The last octet names the link-local address (SimHost), so each is
      # the lab's own.
      macs = list.to_h { |c, _| [c[:name], format("00:00:00:%02x:00:%02x", n, @macs += 1)] }
      srv6 = { locators: [{ name: "main", prefix: format("fc00:0:%x::/48", n), structure: { block: 32, node: 16, function: 16 } }] }
      srv6[:decap] = false if entry[:no_decap].include?(id)
      srv6[:locators].first[:usid] = true if entry[:usid]
      conf = { system_id: format("0000.0000.%04x", n), hostname: id, minimum_lsp_interval: 1,
               interfaces: list.map(&:first), forwarding: true, ipv6: true, router_id: "10.255.0.#{n}",
               overload: entry[:overloaded].include?(id),
               ipv6_prefixes: [{ prefix: format("2001:db8:ff::%x/128", n), metric: 0 }], srv6: srv6 }
      @routers[id] = ISIS::Router.new(conf, clock: @clock, scheduler: @scheduler, log: @log,
                                            host: SimHost.new(WireNames.new(@wires, wires), macs))
    end
    @routers.each_value(&:start)
    run_for(systems.size > 10 ? 40 : 20)
  end

  # SimHost names a wire by its interface; here both ends of a link share
  # the link's wire, whatever each end calls its interface.
  WireNames = Struct.new(:wires, :names) do
    def [](iface) = wires[names.fetch(iface)]
  end

  # Every own SID of every router, symbolically: { sid => [:end, X] }.
  def sid_names
    @routers.flat_map do |id, r|
      r.decisions[1].srv6_table.own.map do |s|
        sym = case s.kind
              when :end_x then [:end_x, id, s.adjacency.circuit.delete_prefix("to")]
              else [s.kind, id]
              end
        [s.sid, sym]
      end
    end.to_h
  end

  # The PLR's backup to D's loopback, as Fault::SRV6_TI_LFA writes it.
  def repair(entry)
    d = format("2001:db8:ff::%x/128", @number.fetch(entry[:destination]))
    b = @routers[entry[:plr]].decisions[1].srv6_backups.routes[d]
    case b
    when ISIS::Spf::Backups::Backup
      names = sid_names
      { case: b.repair.case, first_hop: b.adjacency.circuit.delete_prefix("to"),
        sids: ISIS::Fault.sid_symbols(b.sids, b.segments) { names.fetch(_1, [:unknown, _1]) } }
    when ISIS::Spf::Backups::Unprotected then { unprotected: b.reason }
    when ISIS::Spf::Backups::Ecmp then { ecmp: true }
    else { none: b }
    end
  end

  ISIS::Fault.srv6_topology_names.each do |name|
    define_method(:"test_#{name}") do
      entry = ISIS::Fault.topology(name) && ISIS::Fault.srv6_topologies.find { _1[:name] == name }
      build(entry)
      assert_equal entry[:srv6], repair(entry), entry[:description]
    end
  end

  # Each SRv6 entry is a topology of the catalog or SRv6's own, and an
  # own one's SR-MPLS repair is the one TI-LFA gives on its graph, as
  # test/unit/fault_topology_test.rb holds TOPOLOGIES' to it.
  def test_every_topology_on_real_routers_is_there
    assert_equal ISIS::Fault.topology_names - [:ti_lfa_one_way], ISIS::Fault::SRV6_TI_LFA.keys
    ISIS::Fault.srv6_topologies.each do |e|
      assert_match(/\ARFC 9855 /, e[:rfc], e[:name])
      assert_includes ISIS::Fault.topology_systems(e[:name]), e[:plr]
    end
  end
end
