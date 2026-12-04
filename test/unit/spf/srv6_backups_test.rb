# frozen_string_literal: true

require_relative "../../test_helper"
require_relative "../../support/sim_host"

# TI-LFA over SRv6 (Spf::Srv6Backups, docs/design/srv6.md, "TI-LFA over
# SRv6"), on real routers on simulated wires and a manual clock: s
# protects its link to f (ti_lfa: link), and each IPv6 route through f
# gets a backup, the SIDs RFC 9855 section 7.2 gives it. Every router
# runs SRv6 alone, no SR-MPLS, with the locator fc00:0:N::/48 (32, 16,
# 16): End function 0, End.DT6 1, End.X from 2; and advertises
# 2001:db8:ff::N/128.
class TestSpfSrv6Backups < Minitest::Test
  NUMBERS = { "s" => 1, "f" => 2, "d" => 3, "a" => 4, "b" => 5 }.freeze

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    @routers = {}
  end

  def run_for(seconds, step: 0.5)
    (seconds / step).ceil.times do
      @scheduler.advance(step)
      @routers.each_value { |r| r.step(wait: 0) }
    end
  end

  def n(id) = NUMBERS.fetch(id)

  # Routers joined by +links+, [x, y, metric], each a wire named xy; s's
  # interface to f has ti_lfa. +more+ is merged into one router's file.
  def build(links, more: {}, segment_routing: false, usid: false)
    ifaces = Hash.new { |h, k| h[k] = [] }
    links.each do |x, y, metric|
      [x, y].each do |id|
        c = { name: "#{x}#{y}", metric: Integer(metric), hello_interval: 1, hello_multiplier: 3 }
        c[:ti_lfa] = "link" if [id, c[:name]] == %w[s sf]
        ifaces[id] << c
      end
    end
    ifaces.each do |id, list|
      macs = list.to_h { |c| [c[:name], format("00:00:00:00:%02x:%02x", n(id), list.index(c) + 1)] }
      conf = { system_id: format("0000.0000.%04x", n(id)), hostname: id, minimum_lsp_interval: 1, interfaces: list,
               forwarding: true, ipv6: true, router_id: "10.255.0.#{n(id)}",
               ipv6_prefixes: [{ prefix: "2001:db8:ff::#{n(id)}/128", metric: 0 }],
               srv6: { locators: [{ name: "main", prefix: "fc00:0:#{n(id)}::/48",
                                    structure: { block: 32, node: 16, function: 16 }, usid: usid }] } }
      if segment_routing
        conf[:prefixes] = [{ prefix: "10.255.0.#{n(id)}/32", metric: 0, sid: n(id) }]
        conf[:segment_routing] = { srgb: [{ start: 16_000, size: 8_000 }] }
      end
      @routers[id] = ISIS::Router.new(conf.merge(more.fetch(id, {})), clock: @clock, scheduler: @scheduler, log: @log,
                                                                      host: SimHost.new(@wires, macs))
    end
    @routers.each_value(&:start)
    run_for(20)
    @routers["s"]
  end

  def backup(prefix) = @routers["s"].decisions[1].srv6_backups.routes[prefix]

  def loopback(id) = "2001:db8:ff::#{n(id)}/128"

  # +id+'s own End.X SID to +to+, as its SRv6 table holds it.
  def end_x(id, to)
    @routers[id].decisions[1].srv6_table.own.find { _1.kind == :end_x && _1.adjacency.circuit.include?(to) }.sid
  end

  def dt6(id) = "fc00:0:#{n(id)}:1::"

  # 5.3, ti_lfa_p_and_q_adjacent: P is b, Q is d, the destination's own
  # node. b's End SID is left out before b's End.X SID to d (section
  # 7.2), and the list ends in d's End.DT6.
  def test_p_and_q_adjacent
    build([%w[s f 1], %w[f d 1], %w[s a 1], %w[a b 1], %w[b d 5]])
    b = backup(loopback("d"))
    assert_kind_of ISIS::Spf::Backups::Backup, b
    assert_equal [:p_and_q_adjacent, "sa"], [b.repair.case, b.adjacency.circuit]
    assert_equal [end_x("b", "d"), dt6("d")], b.sids
    assert_nil b.labels
    # Every IPv6 route behind f is protected, d's locator included.
    assert_kind_of ISIS::Spf::Backups::Backup, backup("fc00:0:3::/48")
    assert_equal :srv6, @routers["s"].decisions[1].srv6_backups.data_plane
    assert_nil @routers["s"].decisions[1].backups, "no segment_routing, no MPLS backups"
  end

  # The same with every locator uSID (step 9b): b's uA and d's End.DT6
  # in one container by RFC 9800 6.2, fc00:0000 | 0005 F | 0003 0001,
  # the form step 9's measurement forwarded; segments keeps the two.
  def test_p_and_q_adjacent_compressed
    s = build([%w[s f 1], %w[f d 1], %w[s a 1], %w[a b 1], %w[b d 5]], usid: true)
    b = backup(loopback("d"))
    ua = end_x("b", "d")
    assert_match(/\Afc00:0:5:\h+::\z/, ua)
    assert_equal ["#{ua.delete_suffix('::')}:3:1::"], b.sids
    assert_equal [[ua, dt6("d")]], b.segments
    row = ISIS::Daemon::Views.new(s).routes(level: 1).find { _1[:prefix] == loopback("d") }
    assert_equal [b.sids, [[ua, dt6("d")]]], row[:backup].values_at(:sids, :segments)
    op = s.instance_variable_get(:@host).adapters[1].operations.grep(ISIS::Forwarding::BackupOperation)
          .find { _1.prefix == loopback("d") }
    assert_equal b.sids, op.sids
  end

  # Without uSID nothing is compressed and no segments are given.
  def test_not_usid_not_compressed
    s = build([%w[s f 1], %w[f d 1], %w[s a 1], %w[a b 1], %w[b d 5]])
    assert_nil backup(loopback("d")).segments
    row = ISIS::Daemon::Views.new(s).routes(level: 1).find { _1[:prefix] == loopback("d") }
    refute row[:backup].key?(:segments)
  end

  # 5.2, ti_lfa_pq_node: b is P and Q, so b's End.DT6 alone; f's own
  # loopback, behind the failed link only, through b too.
  def test_pq_node
    build([%w[s f 1], %w[f d 1], %w[s a 1], %w[a b 1], %w[b d 3]])
    b = backup(loopback("d"))
    assert_equal [:pq_node, [dt6("b")]], [b.repair.case, b.sids]
  end

  # Q sends no End.DT6 (decap: false): no repair, :no_decap_sid.
  def test_no_decap_sid
    build([%w[s f 1], %w[f d 1], %w[s a 1], %w[a b 1], %w[b d 3]],
          more: { "b" => { srv6: { decap: false, locators: [{ name: "main", prefix: "fc00:0:5::/48",
                                                               structure: { block: 32, node: 16, function: 16 } }] } } })
    assert_equal :no_decap_sid, backup(loopback("d")).reason
  end

  # The kernel routes the packet by its first SID alone (measured in step
  # 5). Here a is the repair's first hop and Q, its End.DT6 the only SID,
  # but s reaches a's locator through f, the failure: s-f-d-b-a is 4,
  # s-a 10. a's End SID would go the same way, so no repair.
  def test_first_sid_through_failure
    build([%w[s f 1], %w[f d 1], %w[s a 10], %w[a b 1], %w[b d 1]])
    assert_equal :first_sid_through_failure, backup(loopback("d")).reason
  end

  # With SR-MPLS too, IPv4 routes keep their MPLS backup and IPv6 ones
  # take SRv6; show.routes and show.ti_lfa say which.
  def test_both_data_planes
    s = build([%w[s f 1], %w[f d 1], %w[s a 1], %w[a b 1], %w[b d 3]], segment_routing: true)
    d = s.decisions[1]
    assert d.backups.routes.key?("10.255.0.3/32")
    refute d.backups.routes.key?(loopback("d")), "IPv6 routes are SRv6's"
    v = ISIS::Daemon::Views.new(s)
    row = v.routes(level: 1).find { _1[:prefix] == loopback("d") }
    assert_equal [[dt6("b")], "encap.red", "sa"], row[:backup].values_at(:sids, :mode, :interface)
    refute row[:backup].key?(:labels)
    assert v.routes(level: 1).find { _1[:prefix] == "10.255.0.3/32" }[:backup].key?(:labels)
    assert_equal %w[mpls srv6], v.ti_lfa[:levels][1][:protecting].map { _1[:data_plane] }.sort
  end

  # The backup goes to the forwarding as an SRv6 BackupOperation, at the
  # adapter's backup priority, and is withdrawn when ti_lfa goes.
  def test_installed_and_withdrawn
    s = build([%w[s f 1], %w[f d 1], %w[s a 1], %w[a b 1], %w[b d 5]])
    host = s.instance_variable_get(:@host)
    ops = host.adapters[1].operations.grep(ISIS::Forwarding::BackupOperation)
    op = ops.find { _1.prefix == loopback("d") }
    assert_equal [:install, [end_x("b", "d"), dt6("d")], "sa"], [op.kind, op.sids, op.adjacency.circuit]
    host.adapters[1].operations.clear
    s.set_ti_lfa("sf", "off")
    run_for(2)
    withdrawn = host.adapters[1].operations.grep(ISIS::Forwarding::BackupOperation).select { _1.kind == :withdraw }
    assert_includes withdrawn.map(&:prefix), loopback("d")
  end
end
