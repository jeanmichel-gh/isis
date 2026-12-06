# frozen_string_literal: true

require_relative "../../test_helper"
require_relative "../../support/flex_topology_lab"

# FlexTopologyLab reads S's algorithm 128 repair back as segments from
# what FRR and isisd show. These hold what it does with an answer read
# mid-change, as test/unit/support/topology_lab_test.rb does for
# TopologyLab, with FRR and isisd stubbed, so they run without root or a
# lab. fa_ti_lfa_constraint: S, A, B, F and D, S protecting its link to F.
class TestFlexTopologyLabReading < Minitest::Test
  def setup
    @lab = FlexTopologyLab.new("flu", :fa_ti_lfa_constraint, plr: :isisd)
  end

  def teardown
    FileUtils.rm_rf(@lab.instance_variable_get(:@dir))
  end

  # A's Adj-SID to D, its neighbour named by +name+ (a hostname, or a
  # System ID before A holds D's LSP).
  def stub_isisd_adj(name)
    @lab.define_singleton_method(:isisd) do |router, *|
      sids = router == "A" ? [{ "neighbor" => name, "label" => 15_000, "family" => "ipv4" }] : []
      { "adj_sids" => sids }
    end
  end

  # A's Adj-SID to D, then B's 128 Node-SID in D's SRGB.
  def labels = [15_000, @lab.k_label("D", "B")]

  def test_a_repair_read_by_hostname
    stub_isisd_adj("D")
    assert_equal [[:adj, "A", "D"], [:node, "B"]], @lab.segments_of(labels, "A")
  end

  # Fails with NoMethodError, undefined method `+' for nil, in srgb,
  # without system_named, as TopologyLab's did on master's CI.
  def test_an_adj_sid_neighbour_named_by_its_system_id
    stub_isisd_adj(@lab.system_id("D"))
    assert_equal [[:adj, "A", "D"], [:node, "B"]], @lab.segments_of(labels, "A")
  end

  def test_a_neighbour_of_no_system_reads_what_follows_as_unknown
    stub_isisd_adj("elsewhere")
    assert_equal [[:adj, "A", "elsewhere"], [:unknown, labels[1]]], @lab.segments_of(labels, "A")
  end

  def test_no_first_hop_reads_every_label_as_unknown
    assert_equal [[:unknown, 15_000]], @lab.segments_of([15_000], nil)
  end

  UNSETTLED = { unsettled: 'backup through "eth9", no system\'s link' }.freeze

  def test_isisds_backup_through_no_systems_link_is_unsettled
    label = @lab.k_label("S", "D")
    @lab.define_singleton_method(:isisd) do |*|
      [{ "label" => label, "backup" => { "interface" => "eth9", "case" => "neighbor", "labels" => [15_000] } }]
    end
    assert_equal UNSETTLED, @lab.isisd_flex_repair
  end

  def test_frrs_backup_through_no_systems_link_is_unsettled
    label = @lab.k_label("S", "D")
    @lab.define_singleton_method(:vtysh) do |_cmd|
      JSON.generate(label.to_s => { "backupNexthops" => [{ "interface" => "eth9", "outLabelStack" => [15_000] }] })
    end
    assert_equal UNSETTLED, @lab.frr_flex_repair
  end

  def test_settled_flex_does_not_take_an_unsettled_repair
    reading = { winner: "S", first_hops: ["F"], metric: 2, repair: UNSETTLED }
    @lab.define_singleton_method(:flex_reading) { reading }
    %i[flooded? frr_attributes_sent? whole?].each { |m| @lab.define_singleton_method(m) { true } }
    @lab.define_singleton_method(:plr_prefixes) { @systems.map { "10.255.0.#{number(_1)}/32" } }
    @lab.define_singleton_method(:report) { "" }
    @lab.define_singleton_method(:sleep) { |_s| nil }
    e = assert_raises(RuntimeError) { @lab.settled_flex(0.2) }
    assert_match(/did not settle/, e.message)
  end
end
