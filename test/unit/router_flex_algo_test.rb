# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/sim_host"

# Flex-algo between two routers on a simulated wire (docs/design/
# flex-algo.md, step 4): A advertises the FAD for 128, B takes part
# without advertising. Each sends SR-Algorithm 0 and 128, and a Prefix-SID
# for 128 beside its algorithm 0 one, only while it takes part.
class TestRouterFlexAlgo < Minitest::Test
  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    TestLogs.heading(name)
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    @routers = []
  end

  def router(config, mac)
    r = ISIS::Router.new(config, clock: @clock, scheduler: @scheduler, log: @log, host: SimHost.new(@wires, { "ab" => mac }))
    @routers << r
    r
  end

  def run_for(seconds, step: 0.5)
    (seconds / step).ceil.times do
      @scheduler.advance(step)
      @routers.each { |r| r.step(wait: 0) }
    end
  end

  def conf(n, flex)
    { system_id: "0000.0000.000#{n}", hostname: n, minimum_lsp_interval: 1, segment_routing: {},
      interfaces: [{ name: "ab", ip_addresses: ["10.0.12.#{n == 'a' ? 1 : 2}"], hello_interval: 1, hello_multiplier: 3 }],
      prefixes: [{ prefix: "10.255.0.#{n == 'a' ? 1 : 2}/32", metric: 0, sid: n == "a" ? 1 : 2,
                   algorithm_sids: { "128" => n == "a" ? 101 : 102 } }],
      flex_algo: [flex] }
  end

  def pair(a_flex = { algorithm: 128, priority: 100 }, b_flex = { algorithm: 128, advertise: false })
    a = router(conf("a", a_flex), "00:00:00:00:00:0a")
    b = router(conf("b", b_flex), "00:00:00:00:00:0b")
    @routers.each(&:start)
    run_for(15)
    [a, b]
  end

  # What +r+'s own Level 1 LSP says, as B's database holds it.
  def sent(r, by)
    lsp = by.databases[1][r.originators[1].lsp_id].lsp
    caps = lsp.tlvs.to_a.grep(ISIS::Tlv::RouterCapability)
    sids = lsp.tlvs.to_a.grep(ISIS::Tlv::ExtendedIpReachability).flat_map(&:entries)
              .flat_map { _1.subtlvs.to_a }.grep(ISIS::SubTlv::PrefixSid)
    { algorithms: caps.flat_map { _1.subtlvs.to_a }.grep(ISIS::SubTlv::SrAlgorithm).first.algorithms,
      fads: caps.flat_map { _1.subtlvs.to_a }.grep(ISIS::SubTlv::Fad).map(&:to_hash),
      sids: sids.map { [_1.algorithm, _1.to_hash[:index]] } }
  end

  def test_both_take_part_in_a_fad
    a, b = pair
    assert_equal [128], b.flex_algos[1].participating
    assert_equal({ algorithms: [0, 128], fads: [{ algorithm: 128, metric_type: "igp", calc_type: 0, priority: 100 }],
                   sids: [[0, 1], [128, 101]] }, sent(a, b))
    assert_equal({ algorithms: [0, 128], fads: [], sids: [[0, 2], [128, 102]] }, sent(b, a))
    assert_equal "0000.0000.000a", b.flex_algos[1].statuses[128].origin
  end

  # B alone, before A's LSP: no FAD, so it does not take part: no 128 in
  # SR-Algorithm, no Prefix-SID for 128.
  def test_without_a_fad_no_part
    b = router(conf("b", { algorithm: 128, advertise: false }), "00:00:00:00:00:0b")
    b.start
    run_for(3)
    lsp = b.databases[1][b.originators[1].lsp_id].lsp
    algos = lsp.tlvs.to_a.grep(ISIS::Tlv::RouterCapability).first.subtlvs.to_a.grep(ISIS::SubTlv::SrAlgorithm).first
    assert_equal [0], algos.algorithms
    sids = lsp.tlvs.to_a.grep(ISIS::Tlv::ExtendedIpReachability).flat_map(&:entries).flat_map { _1.subtlvs.to_a }
    assert_equal [0], sids.map(&:algorithm)
  end

  # policy.flex_algo: B's FAD at a higher priority, then advertised,
  # wins; A sees it and follows it.
  def test_policy_moves_the_winner
    a, b = pair
    b.set_flex_algo(128, { "advertise" => true, "priority" => 200, "metric_type" => "te" })
    run_for(10)
    assert_equal "0000.0000.000b", a.flex_algos[1].statuses[128].origin
    assert_equal "te", a.flex_algos[1].statuses[128].winner.metric_name
    assert_equal [128], a.flex_algos[1].participating
  end

  # Step 5: A computes 128's tree and its label table. B's Prefix-SID for
  # 128, index 102, is A's label 16102, popped toward B, its owner
  # (implicit null, P clear), beside algorithm 0's 16002. show.labels
  # names each one's algorithm, and show.flex_algo gives 128's routes,
  # its own local.
  def test_label_table_per_algorithm
    a, = pair
    views = ISIS::Daemon::Views.new(a)
    rows = views.labels(level: 1).select { _1[:kind] == "prefix_sid" }
    assert_equal [[16_002, "10.255.0.2/32", "php", 0], [16_102, "10.255.0.2/32", "php", 128]],
                 rows.map { _1.values_at(:label, :fec, :op, :algorithm) }
    assert_equal [3], rows.last[:next_hops].map { _1[:label] }
    algo = views.flex_algo[:levels][1][:algorithms].first
    assert_equal [{ prefix: "10.255.0.1/32", metric: 0, next_hops: [] },
                  { prefix: "10.255.0.2/32", metric: 10, next_hops: [{ address: "10.0.12.2", interface: "ab" }] }],
                 algo[:routes]
    assert_equal [128], a.decisions[1].flex_labels.keys
  end

  # A stops advertising the only FAD: B stops taking part, and each of
  # 128's routes goes, as an event of kind :flex_algo_route, with its
  # label routes.
  def test_leaving_an_algorithm_removes_its_routes
    a, b = pair
    a.set_flex_algo(128, { "advertise" => false })
    run_for(10)
    refute b.flex_algos[1].participating?(128)
    assert_empty b.decisions[1].flex_labels
    gone = @log.events.select { _1.kind == :flex_algo_route && _1.message.start_with?("Level 1 algorithm 128 route") &&
                                _1.message.include?("removed") }
    assert_equal 4, gone.size, "both prefixes, at A and at B: #{gone.map(&:message)}"
  end

  # Step 6, TI-LFA per algorithm: a, b and c in a triangle, a protecting
  # its link to b with ti_lfa. b's loopback in 128 gets a backup through
  # c, as in algorithm 0: show.ti_lfa has a row for each algorithm, and
  # b's 128 label row its backup, b's 128 index (102) in c's SRGB, since
  # c, the neighbour, is Q (RFC 9855 section 8).
  def test_ti_lfa_per_algorithm
    ifaces = { "a" => %w[ab ac], "b" => %w[ab bc], "c" => %w[ac bc] }
    address = ->(n, i) { "10.0.#{%w[ab ac bc].index(i) + 1}.#{i.index(n) + 1}" }
    rs = %w[a b c].map do |n|
      idx = n.ord - 96
      config = { system_id: "0000.0000.000#{n}", hostname: n, minimum_lsp_interval: 1,
                 segment_routing: { srgb: [{ start: 16_000 + (1_000 * idx), size: 1_000 }] },
                 interfaces: ifaces[n].map do |i|
                   h = { name: i, ip_addresses: [address.(n, i)], hello_interval: 1, hello_multiplier: 3 }
                   n == "a" && i == "ab" ? h.merge(ti_lfa: "link") : h
                 end,
                 prefixes: [{ prefix: "10.255.0.#{idx}/32", metric: 0, sid: idx, algorithm_sids: { "128" => 100 + idx } }],
                 flex_algo: [{ algorithm: 128, advertise: n == "a", priority: 100 }] }
      host = SimHost.new(@wires, ifaces[n].to_h { [_1, "00:00:00:00:#{idx}0:#{_1}"] })
      r = ISIS::Router.new(config, clock: @clock, scheduler: @scheduler, log: @log, host: host)
      @routers << r
      r
    end
    @routers.each(&:start)
    run_for(20)
    a = rs.first
    views = ISIS::Daemon::Views.new(a)
    rows = views.ti_lfa[:levels][1][:protecting]
    assert_equal [[0, "ab", "b"], [128, "ab", "b"]], rows.map { _1.values_at(:algorithm, :interface, :neighbor) }
    assert_equal [1, 1], rows.map { _1[:protected] }
    row = views.labels(level: 1).find { _1[:label] == 17_102 }
    assert_equal 128, row[:algorithm]
    assert_equal [19_102], row.dig(:backup, :labels), row.inspect
  end

  # link.attributes: A's link to B made red while running. B's view of A's
  # link gains the group and the delay. With a FAD that excludes red, A's
  # tree for 128 loses B: a link is pruned as its originator advertises it
  # (RFC 9350 section 13), so B's own tree, over B's side, keeps A.
  # Removed again, A reaches B in 128 once more.
  def test_link_attributes_while_running
    flex = { algorithm: 128, priority: 100, exclude_any: ["red"] }
    a = router(conf("a", flex).merge(affinity_map: { red: 1 }), "00:00:00:00:00:0a")
    b = router(conf("b", flex.merge(advertise: false)).merge(affinity_map: { red: 1 }), "00:00:00:00:00:0b")
    @routers.each(&:start)
    run_for(15)
    route = -> { a.decisions[1].flex_routes[128]&.key?("10.255.0.2/32") }
    assert route.call, "before: A reaches B in 128"
    assert_equal({ interface: "ab", affinity: ["red"], delay: 5000 },
                 a.set_link_attributes("ab", { "affinity" => ["red"], "delay" => 5000 }))
    run_for(5)
    link = ISIS::Daemon::Views.new(b).topology(level: 1)[:nodes].find { _1[:id] == "0000.0000.000a.00" }[:neighbors].first
    assert_equal [[1], 5000], [link[:affinity], link.dig(:delay, :min)]
    refute route.call, "red: A's link is pruned from 128"
    assert b.decisions[1].flex_routes[128].key?("10.255.0.1/32"), "B's side is not red"
    assert_equal({ interface: "ab", delay: 5000 }, a.set_link_attributes("ab", { "affinity" => nil }))
    run_for(5)
    assert route.call, "after: 128 is back"
  end

  def test_link_attributes_refusals
    a, = pair
    refuse = ->(name, changes) { assert_raises(ArgumentError) { a.set_link_attributes(name, changes) }.message }
    assert_equal "no interface ef; the interfaces are ab", refuse.("ef", { "delay" => 1 })
    assert_equal "link.attributes takes affinity, delay, te_metric, srlg, not metric", refuse.("ab", { "metric" => 1 })
    assert_equal "link.attributes needs one of affinity, delay, te_metric, srlg", refuse.("ab", {})
    assert_equal "interface ab: delay is 0 to 16777215, not 16777216", refuse.("ab", { "delay" => 1 << 24 })
    assert_match(/\Ainterface ab: affinity red is not in affinity_map/, refuse.("ab", { "affinity" => ["red"] }))
    assert_nil a.config[:interfaces].first[:delay], "a refused change leaves the interface as it was"
    call = ISIS::Daemon::Api::METHODS.fetch("link.attributes")
    api = Struct.new(:router).new(a)
    assert_equal({ interface: "ab", te_metric: 7 }, call.(api, { "interface" => "ab", "te_metric" => 7 }))
    assert_equal "link.attributes needs interface", assert_raises(ArgumentError) { call.(api, { "delay" => 1 }) }.message
  end

  # participate: false while running (docs/design/flex-algo.md,
  # "Participation while isisd runs"): B leaves 128. Its SR-Algorithm and
  # Prefix-SIDs drop 128, its 128 labels go, A prunes it from 128, and B
  # ignores A's FAD. Turned on again, all of it comes back.
  def test_participate_while_running
    a, b = pair
    answer = b.set_flex_algo(128, { "participate" => false })
    assert_equal false, answer[:participate]
    run_for(10)
    refute b.flex_algos[1].participating?(128)
    assert_equal({ algorithm: 128, participating: false, reason: "not configured to participate" },
                 b.flex_algos[1].statuses[128].to_hash)
    assert_equal({ algorithms: [0], fads: [], sids: [[0, 2]] }, sent(b, a))
    assert_empty b.decisions[1].flex_labels
    refute a.decisions[1].flex_routes[128].key?("10.255.0.2/32"), "A prunes B from 128 (RFC 9350 section 13)"
    assert_equal [128], a.flex_algos[1].participating, "A still takes part, on its own FAD"
    b.set_flex_algo(128, { "participate" => true })
    run_for(10)
    assert_equal({ algorithms: [0, 128], fads: [], sids: [[0, 2], [128, 102]] }, sent(b, a))
    assert a.decisions[1].flex_routes[128].key?("10.255.0.2/32")
    refute_empty b.decisions[1].flex_labels
  end

  # show.flex_algo of a system with participate false: the algorithm with
  # its reason, no winner and no candidates. The view read candidates of
  # every algorithm, and failed on this one (found on routescope's
  # fa-teach lab, isis 38ace3a).
  def test_show_flex_algo_while_not_taking_part
    _, b = pair
    b.set_flex_algo(128, { "participate" => false })
    run_for(10)
    algo = ISIS::Daemon::Views.new(b).flex_algo[:levels][1][:algorithms].first
    assert_equal({ algorithm: 128, participating: false, reason: "not configured to participate", routes: [] }, algo)
  end

  # A system that does not take part may still send its FAD (RFC 9350
  # section 5.3, "MAY"), and the others select it.
  def test_a_fad_from_a_system_not_taking_part
    a, b = pair({ algorithm: 128, priority: 100, participate: false }, { algorithm: 128, advertise: false })
    assert_equal({ algorithms: [0], fads: [{ algorithm: 128, metric_type: "igp", calc_type: 0, priority: 100 }],
                   sids: [[0, 1]] }, sent(a, b))
    assert_equal [128], b.flex_algos[1].participating
    assert_equal "0000.0000.000a", b.flex_algos[1].statuses[128].origin
  end

  def test_refusals
    refuse = ->(c) { assert_raises(ArgumentError) { ISIS::Router.normalize(c) }.message }
    base = { segment_routing: {}, interfaces: [] }
    assert_equal "flex_algo needs segment_routing or srv6", refuse.({ flex_algo: [{ algorithm: 128 }] })
    assert_equal "flex_algo: algorithm 127 is not in 128 to 255", refuse.(base.merge(flex_algo: [{ algorithm: 127 }]))
    assert_equal "flex_algo: algorithm 128 more than once",
                 refuse.(base.merge(flex_algo: [{ algorithm: 128 }, { algorithm: 128 }]))
    assert_equal "flex_algo 128: color red is not in affinity_map",
                 refuse.(base.merge(flex_algo: [{ algorithm: 128, exclude_any: ["red"] }]))
    assert_equal "flex_algo 128: metric_type is igp, delay, te, not bandwidth",
                 refuse.(base.merge(flex_algo: [{ algorithm: 128, metric_type: "bandwidth" }]))
    assert_match(/\Aflex_algo: unknown key m_flag;/, refuse.(base.merge(flex_algo: [{ algorithm: 128, m_flag: true }])))
    assert_equal "prefix 10.255.0.1/32: algorithm_sids names 129, not in flex_algo",
                 refuse.(base.merge(flex_algo: [{ algorithm: 128 }],
                                    prefixes: [{ prefix: "10.255.0.1/32", sid: 1, algorithm_sids: { 129 => 5 } }]))
    e = assert_raises(ArgumentError) { pair.last.set_flex_algo(129, {}) }
    assert_equal "flex_algo has no algorithm 129; it has 128", e.message
  end
end
