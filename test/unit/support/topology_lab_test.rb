# frozen_string_literal: true

require_relative "../../test_helper"
require_relative "../../support/topology_lab"

# TopologyLab reads a PLR's repair back as segments from what FRR and
# isisd show. These hold what it does with an answer read mid-change,
# with FRR and isisd stubbed, so they run without root or a lab.
class TestTopologyLabReading < Minitest::Test
  # R1's Adj-SID to R2, and R2's to R3, as isisd would allocate them.
  ADJ = { "R1" => ["R2", 15_002], "R2" => ["R3", 15_000] }.freeze

  def setup
    @lab = TopologyLab.new("tlu", :ti_lfa_figure_1, plr: :frr)
  end

  def teardown
    FileUtils.rm_rf(@lab.instance_variable_get(:@dir))
  end

  # isisd's show.segment_routing at each router, its Adj-SID neighbour
  # named by +name+ (a hostname, or a System ID before the LSP is held).
  def stub_isisd(name)
    @lab.define_singleton_method(:isisd) do |router, _method|
      to, label = ADJ[router]
      { "adj_sids" => to ? [{ "neighbor" => name.(to), "label" => label, "family" => "ipv4" }] : [] }
    end
  end

  def stub_frr_backup(interface)
    labels = [@lab.srgb("N2") + @lab.number("R1"), 15_002, 15_000].join("/")
    @lab.define_singleton_method(:plr_route) do
      { "route" => { "interface" => "toN1" }, "backup" => { "interface" => interface, "label(s)" => labels } }
    end
  end

  EXPECTED = { first_hop: "N2", segments: [[:node, "R1"], [:adj, "R1", "R2"], [:adj, "R2", "R3"]] }.freeze

  def test_a_repair_read_by_hostname
    stub_isisd(->(n) { n })
    stub_frr_backup("toN2")
    assert_equal EXPECTED, @lab.plr_repair
  end

  # Fails with NoMethodError, undefined method `+' for nil, in srgb,
  # without system_named: master's CI, 2026-12-06.
  def test_an_adj_sid_neighbour_named_by_its_system_id
    stub_isisd(->(n) { @lab.system_id(n) })
    stub_frr_backup("toN2")
    assert_equal EXPECTED, @lab.plr_repair
  end

  def test_a_neighbour_of_no_system_reads_what_follows_as_unknown
    @lab.define_singleton_method(:isisd) do |router, _method|
      router == "R1" ? { "adj_sids" => [{ "neighbor" => "elsewhere", "label" => 15_002, "family" => "ipv4" }] } : {}
    end
    got = @lab.segments_of([15_002, 15_000], "R1")
    assert_equal [[:adj, "R1", "elsewhere"], [:unknown, 15_000]], got
  end

  # The same NoMethodError, from a first hop of nil.
  def test_a_backup_through_no_systems_link_is_unsettled
    stub_isisd(->(n) { n })
    stub_frr_backup("eth9")
    assert_equal({ unsettled: 'backup through "eth9", no system\'s link' }, @lab.plr_repair)
    assert @lab.unsettled?(@lab.plr_repair)
  end

  def test_settled_repair_does_not_take_an_unsettled_reading
    stub_isisd(->(n) { n })
    stub_frr_backup("eth9")
    @lab.define_singleton_method(:flooded?) { true }
    @lab.define_singleton_method(:unflooded) { {} }
    @lab.define_singleton_method(:plr_prefixes) { @systems.map { "10.255.0.#{number(_1)}/32" } }
    @lab.define_singleton_method(:report) { "" }
    @lab.define_singleton_method(:sleep) { |_s| nil }
    e = assert_raises(RuntimeError) { @lab.settled_repair(0.2) }
    assert_match(/did not settle/, e.message)
  end
end
