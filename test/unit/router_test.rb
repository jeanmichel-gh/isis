# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/sim_host"

# A Router from one configuration, on simulated wires and a manual clock.
# What is asserted is what the configuration should build, and that the
# routers it builds route: the mechanisms themselves have their own tests.
#
# ISIS_LOG=info or ISIS_LOG=debug prints each test's log as it runs.
class TestRouter < Minitest::Test
  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    @routers = []
  end

  def router(config, macs)
    host = SimHost.new(@wires, macs)
    r = ISIS::Router.new(config, clock: @clock, scheduler: @scheduler, log: @log, host: host)
    @routers << [r, host]
    r
  end

  def run_for(seconds, step: 0.5)
    (seconds / step).ceil.times do
      @scheduler.advance(step)
      @routers.each { |r, _| r.step(wait: 0) }
    end
  end

  def pair(a = {}, b = {})
    a = router({ system_id: "0000.0000.000a", hostname: "a", minimum_lsp_interval: 1,
                 interfaces: [{ name: "ab", ip_addresses: ["10.0.12.1"], hello_interval: 1, hello_multiplier: 3 }],
                 prefixes: [{ prefix: "192.0.2.10/32", metric: 1 }] }.merge(a), { "ab" => "00:00:00:00:00:0a" })
    b = router({ system_id: "0000.0000.000b", hostname: "b", minimum_lsp_interval: 1,
                 interfaces: [{ name: "ab", ip_addresses: ["10.0.12.2"], hello_interval: 1, hello_multiplier: 3 }],
                 prefixes: [{ prefix: "192.0.2.11/32", metric: 1 }] }.merge(b), { "ab" => "00:00:00:00:00:0b" })
    [a, b]
  end

  def test_point_to_point_pair_routes
    a, b = pair
    [a, b].each(&:start)
    run_for(10)
    assert_equal "up", a.interfaces.first.circuits[1].three_way_state.to_s
    route = a.decisions[1].routes.values.find { |r| r.prefix.to_s == "192.0.2.11/32" }
    assert route, "A has no route to B's prefix"
    assert_equal 11, route.metric
    refute_nil b.decisions[1].routes.values.find { |r| r.prefix.to_s == "192.0.2.10/32" }
  end

  # hello_padding per interface, as FRR's `isis hello padding`: hellos are
  # padded to the LSP buffer size by default (RFC 1142 8.2.3 c, 8.4.1),
  # and not with disabled.
  def test_hello_padding_per_interface
    a, b = pair({ lsp_buffer_size: 1000 },
                { interfaces: [{ name: "ab", ip_addresses: ["10.0.12.2"], hello_padding: "disabled" }] })
    assert_equal 1000, a.interfaces.first.circuits[1].build_hello.encode.bytesize
    assert_operator b.interfaces.first.circuits[1].build_hello.encode.bytesize, :<, 100
    host = SimHost.new(@wires, { "ab" => "00:00:00:00:00:0c" })
    host.mtus["ab"] = 1500
    c = ISIS::Router.new({ system_id: "0000.0000.000c", interfaces: [{ name: "ab" }] },
                         clock: @clock, scheduler: @scheduler, log: @log, host: host)
    assert_equal 1497, c.interfaces.first.circuits[1].build_hello.encode.bytesize, "the MTU less LLC's 3"
    e = assert_raises(ArgumentError) { pair({ interfaces: [{ name: "ab", hello_padding: "often" }] }) }
    assert_match(/hello_padding/, e.message)
  end

  # The hostname goes in the LSP (TLV 137), and the interfaces' addresses
  # in TLV 132 when the configuration gives none of its own.
  def test_lsp_carries_the_hostname_and_the_interface_addresses
    a, = pair
    a.start
    tlvs = a.databases[1][a.originators[1].lsp_id].lsp.tlvs.to_a
    assert_equal ["a"], tlvs.grep(ISIS::Tlv::DynamicHostname).map(&:to_hash)
    assert_equal "84040a000c01", tlvs.grep(ISIS::Tlv::IpInterfaceAddresses).map(&:to_shex).join
  end

  def test_configured_ip_addresses_win
    a, = pair(ip_addresses: ["192.0.2.10"])
    a.start
    tlvs = a.databases[1][a.originators[1].lsp_id].lsp.tlvs.to_a
    assert_equal "8404c000020a", tlvs.grep(ISIS::Tlv::IpInterfaceAddresses).map(&:to_shex).join
  end

  # JSON and YAML give string keys.
  def test_string_keys
    r = router({ "system_id" => "0000.0000.000c", "level" => "1-2",
                 "interfaces" => [{ "name" => "lan", "network" => "broadcast" }] }, { "lan" => "00:00:00:00:00:0c" })
    assert_equal [1, 2], r.levels
    assert r.interfaces.first.broadcast?
  end

  # A broadcast interface at both levels has a LAN circuit per level, named
  # for its level, with circuit type 3; a point to point one has one
  # circuit for both.
  def test_both_levels
    r = router({ system_id: "0000.0000.000c", level: "1-2",
                 interfaces: [{ name: "lan", network: "broadcast" }, { name: "p2p" }] },
               { "lan" => "00:00:00:00:00:0c", "p2p" => "00:00:00:00:00:1c" })
    lan, p2p = r.interfaces
    assert_equal %w[lan-l1 lan-l2], lan.circuits.values.map(&:name)
    assert_equal [1, 2], lan.circuits.values.map(&:level)
    assert_equal %i[l1l2 l1l2], lan.circuits.values.map(&:circuit_type)
    assert_equal 1, p2p.circuits.values.uniq.size
    assert_equal [1, 2], p2p.circuits[1].levels.keys
    assert_equal 3, r.originators[1].is_type
    assert r.leak
    assert r.summary
  end

  def test_one_level_has_no_leak_or_summary
    a, = pair
    assert_nil a.leak
    assert_nil a.summary
  end

  # Each point to point circuit has its own circuit ID, from 1.
  def test_circuit_ids
    r = router({ system_id: "0000.0000.000c", interfaces: [{ name: "x" }, { name: "y" }] },
               { "x" => "00:00:00:00:00:0c", "y" => "00:00:00:00:00:1c" })
    assert_equal [1, 2], r.interfaces.map { |i| i.circuits[1].local_circuit_id }
  end

  # With forwarding, an adapter per level, flushed when built; at both
  # levels a LAN circuit's name maps to its interface.
  def test_forwarding
    r = router({ system_id: "0000.0000.000c", level: "1-2", forwarding: true,
                 interfaces: [{ name: "lan", network: "broadcast" }] }, { "lan" => "00:00:00:00:00:0c" })
    host = @routers.last.last
    assert_equal [1, 2], r.adapters.keys
    assert_equal [1, 1], host.adapters.values.map(&:flushes)
    assert_equal({ "lan-l1" => "lan", "lan-l2" => "lan" }, host.adapters[1].interfaces)
  end

  # source: reaches each level's adapter, so the routes it installs send
  # from the loopback; a prefix or a word in its place is refused.
  def test_forwarding_with_a_source
    router({ system_id: "0000.0000.000c", level: "1-2", forwarding: true, source: "10.255.0.12",
             interfaces: [{ name: "lan", network: "broadcast" }] }, { "lan" => "00:00:00:00:00:0c" })
    assert_equal({ 1 => "10.255.0.12", 2 => "10.255.0.12" }, @routers.last.last.sources)
  end

  def test_a_source_must_be_one_address
    ["10.255.0.0/24", "loopback"].each do |bad|
      e = assert_raises(ArgumentError) do
        router({ system_id: "0000.0000.000c", level: "1", forwarding: true, source: bad,
                 interfaces: [{ name: "lan", network: "broadcast" }] }, { "lan" => "00:00:00:00:00:0c" })
      end
      assert_match(/source:/, e.message)
    end
  end

  def test_forwarding_installs_routes
    a, b = pair({ forwarding: true })
    [a, b].each(&:start)
    run_for(10)
    host = @routers.first.last
    assert(host.adapters[1].operations.any? { |o| o.route.prefix.to_s == "192.0.2.11/32" })
  end

  def test_ipv6_link_local_in_hellos
    r = router({ system_id: "0000.0000.000c", ipv6: true, interfaces: [{ name: "x" }] }, { "x" => "00:00:00:00:00:0c" })
    assert_equal %i[ipv4 ipv6], r.originators[1].protocols
    peer = ISIS::Link::SimulatedTransport.new(@wires["x"])
    r.start
    _llc, octets = Datalink::LLC.parse(peer.receive.sdu)
    hello = ISIS::Pdu.factory(ISIS::Octets.new(octets))
    assert_equal ["fe80::c"], hello.tlvs.to_a.grep(ISIS::Tlv::Ipv6InterfaceAddresses).flat_map { _1.to_hash }
  end

  # isisd read an interface's link-local addresses once, at start, so one
  # started before the kernel had assigned them (DAD) sent no TLV 232 for
  # the whole run, and its neighbour had no IPv6 next hop through it (SRv6
  # step 5, #156). B starts with none; once its host has one, B's next
  # hello carries it, A runs SPF again, and A's route to B's IPv6 prefix
  # goes through it, replaced at the adapter.
  def test_a_link_local_that_appears_after_start_reaches_the_neighbours_next_hop
    a, b = pair({ ipv6: true, forwarding: true },
                { ipv6: true, ipv6_prefixes: [{ prefix: "2001:db8::b/128", metric: 1 }] })
    a_host = @routers.first.last
    b_host = @routers.last.last
    b_host.link_locals["ab"] = []
    b.refresh_link_locals
    assert_empty b.interfaces.first.circuits[1].ipv6_addresses
    [a, b].each(&:start)
    run_for(10)
    route = -> { a.decisions[1].routes.values.find { |r| r.prefix.to_s == "2001:db8::b/128" } }
    assert route.(), "A has no route to B's IPv6 prefix"
    assert_nil route.().adjacencies.first.address6
    ops = -> { a_host.adapters[1].operations.select { |o| o.route.prefix.to_s == "2001:db8::b/128" } }
    assert_equal [:install], ops.().map(&:kind)

    b_host.link_locals["ab"] = ["fe80::b"]
    run_for(ISIS::Router::LINK_LOCAL_INTERVAL + 2)
    assert_equal ["fe80::b"], b.interfaces.first.circuits[1].ipv6_addresses
    assert_equal "fe80::b", route.().adjacencies.first.address6.to_s
    assert_equal %i[install replace], ops.().map(&:kind)
    assert_equal "fe80::b", ops.().last.route.adjacencies.first.address6.to_s
  end

  # The same on a LAN: both LAN circuits of B take the address.
  def test_a_link_local_that_appears_after_start_reaches_a_lan_neighbour
    lan = ->(ip) { { interfaces: [{ name: "ab", network: "broadcast", ip_addresses: [ip], hello_interval: 1 }] } }
    a, b = pair(lan.("10.0.12.1").merge(ipv6: true),
                lan.("10.0.12.2").merge(ipv6: true, ipv6_prefixes: [{ prefix: "2001:db8::b/128", metric: 1 }]))
    b_host = @routers.last.last
    b_host.link_locals["ab"] = []
    b.refresh_link_locals
    [a, b].each(&:start)
    run_for(10)
    route = -> { a.decisions[1].routes.values.find { |r| r.prefix.to_s == "2001:db8::b/128" } }
    assert_nil route.().adjacencies.first.address6
    b_host.link_locals["ab"] = ["fe80::b"]
    run_for(ISIS::Router::LINK_LOCAL_INTERVAL + 2)
    assert_equal "fe80::b", route.().adjacencies.first.address6.to_s
  end

  def test_leak_policy_changes
    r = router({ system_id: "0000.0000.000c", level: "1-2", leak: ["10.0.0.0/8"], interfaces: [] }, {})
    refute_same ISIS::Spf::Leak::NONE, r.leak.policy
    r.leak_prefixes = []
    assert_same ISIS::Spf::Leak::NONE, r.leak.policy
  end

  # Redistribution per level, reading the host's route source.
  def test_redistribution_per_level
    r = router({ system_id: "0000.0000.000c", level: "1-2", redistribute: { kinds: ["static"], interval: 2 },
                 interfaces: [] }, {})
    assert_equal [[:static], [:static]], r.redistributions.map(&:kinds)
    assert_equal [2, 2], r.redistributions.map(&:interval)
    r.redistribute = ["connected"]
    assert_equal [[:connected], [:connected]], r.redistributions.map(&:kinds)
  end

  def test_refusals
    assert_raises(ArgumentError) { router({ interfaces: [] }, {}) }
    assert_raises(ArgumentError) { router({ system_id: "0000.0000.000c", level: 3 }, {}) }
    assert_raises(ArgumentError) do
      router({ system_id: "0000.0000.000c", interfaces: [{ name: "x", network: "nbma" }] }, { "x" => "00:00:00:00:00:0c" })
    end
  end

  # lsp_generation turns on the backoff, the defaults filled in, for the
  # system's LSPs and a LAN's pseudonode alike; without it, RFC 1142's
  # fixed hold (docs/design/lsp-generation.md).
  def test_lsp_generation
    r = router({ system_id: "0000.0000.000c", lsp_generation: { "secondary" => 2 },
                 interfaces: [{ name: "x", network: "broadcast" }] }, { "x" => "00:00:00:00:00:0c" })
    t = r.originators.fetch(1).generation_timer
    assert_instance_of ISIS::GenerationTimer::Backoff, t
    assert_equal [0, 2, 30], [t.initial, t.secondary, t.maximum]
    assert_instance_of ISIS::GenerationTimer::Backoff, r.interface("x").circuits.fetch(1).pseudonode.generation_timer
    t = router({ system_id: "0000.0000.000d" }, {}).originators.fetch(1).generation_timer
    assert_instance_of ISIS::GenerationTimer::Fixed, t
    assert_equal 30, t.minimum
  end

  def test_lsp_generation_refusals
    e = assert_raises(ArgumentError) { router({ system_id: "0000.0000.000c", lsp_generation: { inital: 0 } }, {}) }
    assert_equal "lsp_generation: unknown key inital", e.message
    e = assert_raises(ArgumentError) do
      router({ system_id: "0000.0000.000c", lsp_generation: {}, minimum_lsp_interval: 1 }, {})
    end
    assert_match(/give one/, e.message)
    assert_raises(ArgumentError) { router({ system_id: "0000.0000.000c", lsp_generation: 5 }, {}) }
  end

  # A's link to B with attributes for flex-algo, B's plain.
  def flex_pair(attributes = {})
    iface = { name: "ab", ip_addresses: ["10.0.12.1"], hello_interval: 1, hello_multiplier: 3,
              affinity: %w[red far], delay: 5000, te_metric: 100, srlg: [10, 20] }.merge(attributes)
    a, b = pair({ affinity_map: { "red" => 1, "far" => 40 }, interfaces: [iface] })
    [a, b].each(&:start)
    run_for(10)
    [a, b]
  end

  # One ASLA sub-TLV with X alone, L clear (RFC 9350 section 12), and no
  # legacy sub-TLVs (decision 4): the EAG, the TE metric, the average and
  # min/max delays. Then TLV 238 with X, naming the link by its two IPv4
  # addresses. B reads them back as flex-algo's.
  def test_link_attributes_go_in_an_asla_and_tlv_238
    a, b = flex_pair
    tlvs = a.databases[1][a.originators[1].lsp_id].lsp.tlvs.to_a
    entry = tlvs.grep(ISIS::Tlv::ExtendedIsReachability).flat_map(&:entries).first
    subs = entry.subtlvs.to_a
    assert_equal 1, subs.grep(ISIS::SubTlv::Asla).size
    asla = subs.grep(ISIS::SubTlv::Asla).first
    assert_equal({ applications: ["X"], subtlvs: [{ extended_admin_group: { groups: [1, 40] } },
                                                  { te_default_metric: { metric: 100 } },
                                                  { link_delay: { delay: 5000 } },
                                                  { min_max_link_delay: { min: 5000, max: 5000 } }] }, asla.to_hash)
    legacy = [ISIS::SubTlv::AdminGroup, ISIS::SubTlv::ExtendedAdminGroup, ISIS::SubTlv::TeDefaultMetric,
              ISIS::SubTlv::LinkDelay, ISIS::SubTlv::MinMaxLinkDelay]
    assert_empty subs.select { legacy.include?(_1.class) }
    assert_equal [{ neighbor: "0000.0000.000b.00", applications: ["X"],
                    links: [{ ipv4_interface_address: "10.0.12.1" }, { ipv4_neighbor_address: "10.0.12.2" }],
                    srlgs: [10, 20] }], tlvs.grep(ISIS::Tlv::AslaSrlg).map(&:to_hash)
    copy = b.databases[1][a.originators[1].lsp_id].lsp
    read = ISIS::Spf::LinkAttributes.new([copy])
    assert_empty read.findings
    assert_equal({ affinity: [1, 40], te_metric: 100, delay: { min: 5000, max: 5000, average: 5000 }, srlg: [10, 20] },
                 read.for(entry).to_hash)
  end

  # SRLGs past one TLV's 255 octets go in a second TLV 238. The first
  # holds 58: 255 octets less 23 (neighbour 7, mask 3, length 1, the two
  # addresses 12), over 4.
  def test_many_srlgs_take_two_tlvs
    a, = flex_pair(srlg: (1..70).to_a)
    tlvs = a.databases[1][a.originators[1].lsp_id].lsp.tlvs.to_a.grep(ISIS::Tlv::AslaSrlg)
    assert_equal [58, 12], tlvs.map { _1.srlgs.size }
    assert_equal [255, 23 + 48], tlvs.map { _1.encode.bytesize - 2 }
    assert_equal (1..70).to_a, tlvs.flat_map(&:srlgs)
  end

  # Without attributes, no ASLA and no TLV 238.
  def test_no_link_attributes_no_asla
    a, = pair
    a.start
    run_for(10)
    tlvs = a.databases[1][a.originators[1].lsp_id].lsp.tlvs.to_a
    assert_empty tlvs.grep(ISIS::Tlv::ExtendedIsReachability).flat_map(&:entries).flat_map { _1.subtlvs.to_a }
                     .grep(ISIS::SubTlv::Asla)
    assert_empty tlvs.grep(ISIS::Tlv::AslaSrlg)
  end

  def test_link_attribute_refusals
    refuse = lambda do |config, iface|
      assert_raises(ArgumentError) do
        ISIS::Router.normalize({ interfaces: [{ name: "eth1", ip_addresses: ["10.0.0.1"] }.merge(iface)] }.merge(config))
      end.message
    end
    assert_equal "interface eth1: affinity blue is not in affinity_map (red)",
                 refuse.call({ affinity_map: { red: 1 } }, { affinity: ["blue"] })
    assert_equal "interface eth1: affinity red is not in affinity_map", refuse.call({}, { affinity: ["red"] })
    assert_equal "affinity_map: big is a group from 0 to 1023, not 1024",
                 refuse.call({ affinity_map: { big: 1024 } }, { affinity: ["big"] })
    assert_equal "interface eth1: delay is 0 to 16777215, not 16777216", refuse.call({}, { delay: 16_777_216 })
    assert_equal "interface eth1: te_metric is 0 to 16777215, not \"5\"", refuse.call({}, { te_metric: "5" })
    assert_equal "interface eth1: an SRLG is 0 to 4294967295, not -1", refuse.call({}, { srlg: [-1] })
    assert_equal "interface eth1: srlg needs ip_addresses, which TLV 238 names the link by",
                 refuse.call({}, { srlg: [1], ip_addresses: [] })
  end

  # A misspelt interface key is refused, naming the key and the interface,
  # where it used to be kept and do nothing. String keys, as YAML reads.
  def test_an_unknown_interface_key_is_refused
    e = assert_raises(ArgumentError) do
      ISIS::Router.normalize({ "system_id" => "0000.0000.000c", "interfaces" => [{ "name" => "eth1", "bdf" => true }] })
    end
    assert_match(/\Ainterface eth1: unknown key bdf; the keys are name, network, /, e.message)
    e = assert_raises(ArgumentError) do
      ISIS::Router.normalize({ interfaces: [{ name: "eth2", metirc: 5, helo_interval: 1 }] })
    end
    assert_match(/\Ainterface eth2: unknown keys metirc, helo_interval;/, e.message)
  end

  def test_every_interface_key_is_taken
    i = ISIS::Router::INTERFACE_KEYS.to_h { [_1, nil] }.merge(name: "eth1", network: "broadcast")
    assert_equal ISIS::Router::INTERFACE_KEYS.sort, ISIS::Router.normalize({ interfaces: [i] })[:interfaces][0].keys.sort
  end

  # INTERFACE_KEYS is the interface block of Router's class comment, key for
  # key, so neither can change alone.
  def test_interface_keys_are_the_ones_the_comment_lists
    source = File.read(File.expand_path("../../lib/isis/router.rb", __dir__))
    block = source[/^  #   interfaces:\n(.*?)^  #\n/m, 1]
    refute_nil block, "Router's comment has an interfaces: block"
    listed = block.scan(/^  #     (?:- |  )(\w+):/).flatten.map(&:to_sym)
    assert_equal ISIS::Router::INTERFACE_KEYS.sort, listed.sort
  end

  # A line of three, a - b - c, where b - c comes up before a starts, as
  # in a lab whose systems start in any order. b has to pass a's LSP on to
  # c (RFC 1142 7.3.15.1 e 1 ii). isis4r sends no periodic CSNP on a point
  # to point circuit, so nothing else would bring it to c.
  def test_a_system_in_the_middle_passes_lsps_on
    conf = lambda do |id, name, ifaces|
      { system_id: "0000.0000.000#{id}", hostname: name, minimum_lsp_interval: 1,
        interfaces: ifaces.map { |i, ip| { name: i, ip_addresses: [ip], hello_interval: 1, hello_multiplier: 3 } } }
    end
    a = router(conf.("a", "a", [["ab", "10.0.12.1"]]), { "ab" => "00:00:00:00:00:0a" })
    b = router(conf.("b", "b", [["ab", "10.0.12.2"], ["bc", "10.0.23.2"]]),
               { "ab" => "00:00:00:00:00:1b", "bc" => "00:00:00:00:00:2b" })
    c = router(conf.("c", "c", [["bc", "10.0.23.3"]]), { "bc" => "00:00:00:00:00:0c" })
    [b, c].each(&:start)
    run_for(10)
    assert_equal "up", c.interfaces.first.circuits[1].three_way_state.to_s, "b - c is up before a starts"
    a.start
    run_for(10)
    a_lsp = a.originators[1].lsp_id
    assert b.databases[1][a_lsp], "b has a's LSP"
    held = c.databases[1][a_lsp]
    assert held && !held.placeholder?, "c has a's LSP, through b"
    assert_equal a.databases[1][a_lsp].sequence, held.sequence
  end

  # The host says the link lost carrier (Link::Carrier on Linux): the
  # adjacency goes on the next turn, not at its holding time, 3 s here,
  # and B's route with it; carrier back, it comes Up again.
  def test_carrier_loss_takes_the_adjacency_down_on_the_next_turn
    a, b = pair
    carrier = ISIS::Link::SimulatedCarrier.new
    @routers.first.last.carrier = carrier
    [a, b].each(&:start)
    run_for(10)
    circuit = a.interfaces.first.circuits[1]
    assert circuit.up?
    carrier.set("ab", false)
    a.step(wait: 0)
    refute circuit.up?
    assert_equal :carrier, @log.events.select { |e| e.kind == :adjacency }.last.data[:reason]
    run_for(1)
    assert_nil a.decisions[1].routes.values.find { |r| r.prefix.to_s == "192.0.2.11/32" }
    carrier.set("ab", true)
    run_for(4)
    assert circuit.up?
    refute_nil a.decisions[1].routes.values.find { |r| r.prefix.to_s == "192.0.2.11/32" }
  end

  # A link carrying traffic always has a frame waiting, since the socket
  # takes IP as well as IS-IS. Here A's transport hands it an IPv4 frame
  # every millisecond for 3 s, each taking a millisecond to read, as a
  # TI-LFA repair's traffic did on ospflab (2026-12-04). A turn still
  # ends within its wait and the timers run: A's new LSP, held 0.1 s,
  # reaches B well within a second, where it waited for the traffic to
  # stop, 3 s.
  def test_traffic_on_a_link_does_not_hold_the_timers_back
    a, b = pair
    [a, b].each(&:start)
    run_for(10)
    traffic_until = @clock.now + 3
    ip = ["0000000000a0000000000b0800", "00" * 46].join.then { [_1].pack("H*") }
    transport = a.interfaces.first.transport
    clock = @clock
    transport.define_singleton_method(:receive) do |timeout: nil|
      frame = super(timeout: timeout)
      next frame if frame || clock.now >= traffic_until

      clock.set(clock.now + 0.001)
      Datalink::Frame.parse(ip)
    end

    lsp_id = a.originators[1].lsp_id
    sequence = a.databases[1][lsp_id].sequence
    a.originators[1].overload = true
    assert_operator a.databases[1][lsp_id].sequence, :>, sequence, "A generates at once"
    made = @clock.now
    reached = nil
    until reached || @clock.now > traffic_until
      a.step(wait: 0.05)
      b.step(wait: 0)
      @clock.set(@clock.now + 0.001)
      reached = @clock.now if b.databases[1][lsp_id].sequence > sequence
    end
    assert reached, "B did not get A's new LSP while the traffic lasted"
    assert_operator reached - made, :<, 0.5
  end

  # A hub whose links all have frames waiting, each read in 4 ms, as
  # ti_lfa_too_deep's F did while its area synchronised (ospflab,
  # 2026-12-05). Read one interface after the other for FRAMES_PER_TURN
  # frames each, a turn took 3 s, so H's hellos came 3 s apart, its
  # neighbours' holding time, and they dropped it. Read in rounds within
  # TURN_BUDGET, the timers run every turn of about 0.6 s, and every
  # adjacency stays Up for the 20 s the traffic lasts.
  def test_a_hub_with_every_link_busy_keeps_its_adjacencies
    hub = router({ system_id: "0000.0000.0001", hostname: "h", minimum_lsp_interval: 1,
                   interfaces: %w[hb hc hd].map { { name: _1, hello_interval: 1, hello_multiplier: 3 } } },
                 { "hb" => "00:00:00:00:01:01", "hc" => "00:00:00:00:01:02", "hd" => "00:00:00:00:01:03" })
    spokes = %w[b c d].each_with_index.map do |n, k|
      router({ system_id: "0000.0000.000#{k + 2}", hostname: n, minimum_lsp_interval: 1,
               interfaces: [{ name: "h#{n}", hello_interval: 1, hello_multiplier: 3 }] },
             { "h#{n}" => "00:00:00:00:02:0#{k}" })
    end
    [hub, *spokes].each(&:start)
    run_for(10)
    assert hub.interfaces.all? { _1.circuits[1].up? }, "the hub's adjacencies came up"

    traffic_until = @clock.now + 20
    ip = ["0000000000a0000000000b0800", "00" * 46].join.then { [_1].pack("H*") }
    clock = @clock
    hub.interfaces.each do |i|
      i.transport.define_singleton_method(:receive) do |timeout: nil|
        frame = super(timeout: timeout)
        next frame if frame || clock.now >= traffic_until

        clock.set(clock.now + 0.004)
        Datalink::Frame.parse(ip)
      end
    end
    downs = -> { @log.events.count { |e| e.kind == :adjacency && e.data[:to].to_s != "up" && e.data[:from].to_s == "up" } }
    before = downs.call
    longest = 0
    while @clock.now < traffic_until
      t = @clock.now
      hub.step(wait: 0.05)
      longest = [longest, @clock.now - t].max
      spokes.each { _1.step(wait: 0) }
      @clock.set(@clock.now + 0.001)
    end
    assert_equal before, downs.call, "an adjacency left Up while every link was busy"
    assert hub.interfaces.all? { _1.circuits[1].up? }
    assert spokes.all? { _1.interfaces.first.circuits[1].up? }
    assert_operator longest, :<, 1.0, "a turn of the hub's"
  end

  # A hello behind a few hundred LSPs on its link, each handled in 20 ms,
  # as ti_lfa_too_deep's F had them in CI (2026-12-05). Handled in the
  # order they came, FRAMES_PER_ROUND a round within TURN_BUDGET, B's
  # hellos waited some 6 s, twice A's holding time, and A took B down
  # while B, hearing A's hellos, kept it Up. Hellos first, A keeps B Up
  # throughout, and still handles every LSP.
  def test_a_hello_is_not_left_behind_the_lsps_on_its_link
    a, b = pair
    [a, b].each(&:start)
    run_for(10)
    assert a.interfaces.first.circuits[1].up?, "A's adjacency came up"

    sent = []
    b.interfaces.first.transport.define_singleton_method(:send) do |frame|
      sent << frame.encode.b
      super(frame)
    end
    b.originators[1].overload = true
    run_for(5)
    lsp = sent.find { ISIS::Link.isis_llc?(_1[14..]) && _1.getbyte(14 + 3 + 4) & 0x1f == ISIS::L1_LSP }
    refute_nil lsp, "B sent its LSP"
    300.times { a.interfaces.first.transport.enqueue(lsp) }

    clock = @clock
    handled = 0
    a.interfaces.first.circuits[1].define_singleton_method(:receive_frame) do |frame|
      unless ISIS::Link.hello?(frame.sdu)
        clock.set(clock.now + 0.02)
        handled += 1
      end
      super(frame)
    end
    downs = -> { @log.events.count { |e| e.kind == :adjacency && e.data[:from].to_s == "up" } }
    before = downs.call
    until @clock.now > (start ||= @clock.now) + 10
      a.step(wait: 0.05)
      b.step(wait: 0)
      @clock.set(@clock.now + 0.001)
    end
    assert_equal before, downs.call, "an adjacency left Up while A worked through B's LSPs"
    assert_operator handled, :>=, 300, "A handled every LSP"
  end

  # An interface without carrier when the router starts is told so.
  def test_no_carrier_at_start
    a, = pair
    carrier = ISIS::Link::SimulatedCarrier.new
    carrier.set("ab", false)
    @routers.first.last.carrier = carrier
    a.start
    refute a.interfaces.first.circuits[1].carrier?
  end

  def test_stop_stops_the_circuits
    a, b = pair
    [a, b].each(&:start)
    run_for(5)
    a.stop
    run_for(5)
    refute_equal "up", b.interfaces.first.circuits[1].three_way_state.to_s
  end
end

# bfd: true on an interface, through a Router: the circuits get the Bfd
# mechanism on the host's client, TLV 148 goes out, and the adjacencies
# view says what BFD does (routescope docs/design/bfd-clients.md).
class TestRouterBfd < Minitest::Test
  require_relative "../support/fake_bfd"

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @logs = {}
    @fakes = {}
    @routers = {}
  end

  def router(who, interface, network: "point-to-point")
    @logs[who] = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    host = SimHost.new(@wires, { "ab" => "00:00:00:00:00:0#{who}" })
    host.bfd_client = @fakes[who] = FakeBfd.new
    @routers[who] = ISIS::Router.new(
      { system_id: "0000.0000.000#{who}", hostname: who, minimum_lsp_interval: 1,
        interfaces: [{ name: "ab", network: network, ip_addresses: ["10.0.12.#{who == 'a' ? 1 : 2}"],
                       hello_interval: 1, hello_multiplier: 3 }.merge(interface)] },
      clock: @clock, scheduler: @scheduler, log: @logs[who], host: host
    )
  end

  def run_for(seconds, step: 0.25)
    (seconds / step).ceil.times do
      @scheduler.advance(step)
      @routers.each_value do |r|
        r.step(wait: 0)
        r.bfd&.poll(@clock.now)
      end
    end
  end

  def view(who) = ISIS::Daemon::Views.new(@routers[who]).adjacencies.first

  def test_bfd_true_gives_the_circuit_the_mechanism
    a = router("a", { bfd: true })
    circuit = a.interfaces.first.circuits[1]
    assert_same a.bfd, circuit.bfd
    assert_same @fakes["a"], a.bfd.client
    assert_equal "94030000cc", circuit.build_hello.tlvs.find { |t| t.is_a?(ISIS::Tlv::BfdEnabled) }.to_shex
  end

  def test_no_bfd_no_mechanism
    a = router("a", {})
    assert_nil a.bfd
    assert_nil a.interfaces.first.circuits[1].bfd
  end

  def test_bfd_tlv_reaches_the_circuit
    a = router("a", { bfd_tlv: true })
    assert_equal true, a.interfaces.first.circuits[1].bfd_tlv
  end

  # The view: waiting, then up; on a failure, the adjacency event says
  # reason bfd. On both kinds of circuit.
  %w[point-to-point broadcast].each do |network|
    define_method("test_view_and_reason_#{network.tr('-', '_')}") do
      a = router("a", { bfd: true }, network: network)
      b = router("b", { bfd: true }, network: network)
      [a, b].each(&:start)
      run_for(3)
      assert_equal "waiting", view("a")[:bfd]
      assert_equal "initializing", view("a")[:state]
      @fakes.each_value { |f| f.tell_all(:up) }
      run_for(2)
      assert_equal "up", view("a")[:state]
      assert_equal "up", view("a")[:bfd]
      @fakes.each_value { |f| f.tell_all(:down) }
      run_for(0.25)
      down = @logs["a"].events.find { |e| e.kind == :adjacency && e.data[:to] == :down }
      assert_equal :bfd, down.data[:reason]
    end
  end

  # Without BFD on the interface the view has no bfd key: additive.
  def test_view_without_bfd_has_no_bfd_key
    a = router("a", {})
    b = router("b", {})
    [a, b].each(&:start)
    run_for(3)
    refute view("a").key?(:bfd)
  end
end
