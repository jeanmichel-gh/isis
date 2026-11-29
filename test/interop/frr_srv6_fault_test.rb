# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/sr_fault_lab"
require_relative "../support/fault_matrix"

# The fault catalog's SRv6 entries (ISIS::Fault::SRV6_CATALOG) to isisd
# and to FRR's isisd at once, as frr_sr_fault_test.rb does the SR
# entries: each goes in s1's own LSP (test/support/sr_fault_lab.rb, with
# srv6), on a locator of its own, fc00:f:N::/48, in TLV 27 and TLV 236,
# with an End.X SID toward r (Sim::Simulator#fault). docs/design/srv6.md,
# "Work", step 6b.
#
# isisd is held to the RFC (FaultMatrix::SRV6_OUTCOME) and must name the
# entry's finding. FRR is held to what FRR 10.5.1 did here, recorded
# below; on another version its half is skipped. With ISIS_MATRIX_OUT,
# both are recorded for docs/fault-matrix.md.
#
# Runs only as root with FRR installed and ISIS_FRR=1.
class TestFrrSrv6Fault < Minitest::Test
  FRR_VERSION = "10.5.1"
  S1 = "0000.0000.0009"
  OWN = "fc00:0:9:"

  # What FRR 10.5.1 did, measured 2026-11-29. It discards the whole LSP
  # that carries a Loc-Size of 129, keeping s1's previous one, so the
  # locator goes unrouted although TLV 236 carries it. It takes every
  # other entry, routes the locator, and prints each SID it decodes,
  # those RFC 9352 has a receiver ignore included: a second TLV 27 at
  # another algorithm, an End SID outside its locator or with two SID
  # Structures, behaviour End.X in an End SID, and 125 as "Unspec".
  # "End L::" is the End SID at the locator's function 0.
  FRR = {
    locator_size_invalid: { taken: false, route: false, locators: 0, end_sids: [], end_x: [] },
    locator_algorithm_conflict: { taken: true, route: true, locators: 2, end_sids: ["End L::", "End L::"],
                                  end_x: ["L:1::"] },
    end_sid_outside_locator: { taken: true, route: true, locators: 1, end_sids: ["End fc00:0:99::"], end_x: ["L:1::"] },
    end_x_sid_no_locator: { taken: true, route: true, locators: 1, end_sids: ["End L::"], end_x: ["fc00:0:99:1::"] },
    sid_structure_twice: { taken: true, route: true, locators: 1, end_sids: ["End L::"], end_x: ["L:1::"] },
    sid_structure_too_long: { taken: true, route: true, locators: 1, end_sids: ["End L::"], end_x: ["L:1::"] },
    behavior_not_allowed: { taken: true, route: true, locators: 1, end_sids: ["End.X L::"], end_x: ["L:1::"] },
    behavior_unknown: { taken: true, route: true, locators: 1, end_sids: ["Unspec L::"], end_x: ["L:1::"] },
    anycast_and_node: { taken: true, route: true, locators: 1, end_sids: ["End L::"], end_x: ["L:1::"] },
    x_flag_mismatch: { taken: true, route: true, locators: 1, end_sids: ["End L::"], end_x: ["L:1::"] },
    fapm_in_locator: { taken: true, route: true, locators: 1, end_sids: ["End L::"], end_x: ["L:1::"] }
  }.freeze

  def setup
    ok, why = FrrLab.available?
    flunk "FRR interop asked for and cannot run: #{why}" if !ok && ENV["ISIS_FRR"] == "1"
    skip why unless ok
  end

  def teardown
    @lab&.stop
  end

  def frr_version = `#{FrrLab::FRR}/isisd --version`[/version (\S+)/, 1]

  def sequences
    own = ->(rows) { rows.find { _1["lsp_id"] == "#{S1}.00-00" }&.fetch("sequence") }
    frr = @lab.vtysh("show isis database").lines.filter_map { _1[/^s1\.00-00\s+\*?\s+\d+\s+0x(\h{8})/, 1]&.hex }.first
    [own.call(@lab.api("sim", "show.database", "level" => 1)), own.call(@lab.isisd("show.database", "level" => 1)), frr]
  end

  # isisd holds s1's latest LSP and has run on it; then 6 s for FRR.
  # Answers whether FRR took it too.
  def isisd_learned_and_frr_taken?
    s, i, = sequences
    return nil unless s && s == i

    sleep 6
    s2, i2, f = sequences
    return nil unless s2 == s && i2 == s

    f == s
  end

  def srv6_level = @lab.isisd("show.srv6")["levels"]["1"]
  def s1_node = srv6_level["nodes"].find { _1["system_id"] == S1 }
  def isisd_findings = srv6_level["findings"].map { _1["name"] }

  # A SID with the fault's locator written L: fc00:f:3:1:: as L:1::.
  def rel(sid, locator) = sid.sub(locator.delete_suffix("::/48") + ":", "L:")

  def isisd_route?(locator) = @lab.isisd("show.routes").any? { _1["prefix"] == locator }

  def isisd_reading(name, locator)
    node = s1_node
    loc = node["locators"].find { _1["prefix"] == locator }
    { taken: true, route: isisd_route?(locator), locator: !loc.nil?, flags: loc ? loc["flags"] : [],
      end_sids: loc ? loc["end_sids"].map { "#{_1['behavior']} #{rel(_1['sid'], locator)}" } : [],
      end_x: node["end_x_sids"].map { _1["sid"] }.reject { _1.start_with?(OWN) }.map { rel(_1, locator) },
      finding: (isisd_findings & [name.to_s]).first }
  end

  # FRR's: its route to the locator, and what it prints of s1's LSP: the
  # TLV 27 entries for the locator, their End SIDs, and the End.X SIDs
  # not of s1's own locator.
  def frr_reading(locator, taken)
    route = @lab.vtysh("show ipv6 route #{locator}").include?('Known via "isis"')
    detail = @lab.vtysh("show isis database detail s1.00-00")
    blocks = detail.scan(/^  SRv6 Locator: #{Regexp.escape(locator)} .*?\n((?:    .*\n)*)/)
    end_sids = blocks.flatten.flat_map { _1.scan(/End SID Endpoint Behavior: (\S+), SID value: (\S+)/) }
    end_x = detail.scan(/SRv6 End\.X SID: (\S+),/).flatten.reject { _1.start_with?(OWN) }
    { taken: taken, route: route, locators: blocks.size,
      end_sids: end_sids.map { |b, v| "#{b} #{rel(v, locator)}" }, end_x: end_x.map { rel(_1, locator) } }
  end

  def test_each_entry_to_isisd_and_frr
    @lab = SrFaultLab.new("s6f#{Process.pid % 1000}", srv6: true).start
    # Both read s1 and r as SRv6 nodes, and FRR holds s1's LSP.
    assert @lab.wait_for(90) {
      s = sequences
      ids = srv6_level["nodes"].map { _1["system_id"] }
      s[0] && s.uniq.size == 1 && ([S1, "0000.0000.0005"] - ids).empty? &&
        @lab.vtysh("show isis segment-routing srv6 node").include?(S1)
    }, "both receivers hold s1's LSP and read its SRv6\n#{@lab.report}"
    sleep 3
    check_frr = frr_version == FRR_VERSION
    ISIS::Fault.srv6_catalog.each do |e|
      name = e[:name]
      answer = @lab.sim("/api/fault", "case" => name.to_s, "router" => "s1")
      locator = answer.dig("context", "locator") or flunk "#{name}: #{answer}"
      taken = nil
      assert @lab.wait_for(40) { !(taken = isisd_learned_and_frr_taken?).nil? }, "#{name}: isisd learns s1's LSP\n#{@lab.report}"
      mine = isisd_reading(name, locator)
      cell = FaultMatrix.srv6_cell(name, mine)
      FaultMatrix.record(:srv6, name, :isisd, cell)
      assert cell[:agrees], "isisd, #{name}: #{cell[:text]}"
      assert_equal name.to_s, mine[:finding], "isisd names #{name}: #{cell[:text]}"
      theirs = frr_reading(locator, taken)
      FaultMatrix.record(:srv6, name, :frr, FaultMatrix.srv6_cell(name, theirs))
      assert_equal FRR.fetch(name), theirs, "FRR, #{name}, as recorded" if check_frr
      @lab.sim("/api/fault.clear", "router" => "s1")
      assert @lab.wait_for(30) { s = sequences; s[0] == s[1] && isisd_findings.empty? }, "#{name} cleared"
      sleep 6
    end
  end

  def test_every_entry_is_recorded_for_frr
    assert_equal ISIS::Fault.srv6_names, FRR.keys
  end
end
