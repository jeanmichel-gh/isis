# frozen_string_literal: true

require_relative "../test_helper"

# docs/protocol-testing.md lists every finding of ISIS::Validation, with
# its channel, every receive policy, and every entry of ISIS::Fault; the
# code is the measure.
class TestProtocolTestingDoc < Minitest::Test
  DOC = File.read(File.expand_path("../../docs/protocol-testing.md", __dir__))

  def test_every_finding_with_its_channel_and_no_other
    listed = DOC.scan(/^\| `(\w+)` \| (errors|gaps|inconclusive) \|/).to_h { |n, c| [n.to_sym, c.to_sym] }
    assert_equal ISIS::Validation::RULES.transform_values(&:channel), listed
  end

  def test_every_fault_with_its_finding_and_no_other
    listed = DOC.scan(/^\| `(\w+)` \| `(\w+)` \|/).to_h { |n, f| [n.to_sym, f.to_sym] }
    assert_equal (ISIS::Fault.catalog + ISIS::Fault.flex_algo_catalog + ISIS::Fault.srv6_catalog)
                   .to_h { [_1[:name], _1[:finding]] }, listed
  end

  def test_each_fault_built_as_described
    (ISIS::Fault.catalog + ISIS::Fault.flex_algo_catalog + ISIS::Fault.srv6_catalog).each do |e|
      assert_includes DOC, "| `#{e[:name]}` | `#{e[:finding]}` | #{e[:description]} |", e[:name]
    end
  end

  # The TI-LFA topologies: each with its section and the repair it
  # expects, written as the table writes it.
  def self.repair_text(expect)
    if expect[:unprotected] then "unprotected, `#{expect[:unprotected]}`"
    elsif expect[:ecmp] then "ECMP through #{expect[:ecmp].join(', ')}"
    else
      segs = expect[:segments].map { |k, *n| k == :node ? "Node-SID(#{n[0]})" : "Adj-SID(#{n.join('-')})" }
      "`#{expect[:case]}` via #{expect[:first_hop]}, P #{expect[:p]}, Q #{expect[:q]}: " \
        "#{segs.empty? ? 'no segment' : segs.join(', ')}"
    end
  end

  def self.topology_row(e)
    "| `#{e[:name]}` | #{e[:rfc]} | #{e[:failure][0]} #{e[:failure][1]} at #{e[:plr]}, to #{e[:destination]} | " \
      "#{repair_text(e[:expect])} |"
  end

  def test_every_topology_with_its_repair_and_no_other
    ISIS::Fault.topologies.each { |e| assert_includes DOC, self.class.topology_row(e), e[:name] }
    listed = section("TI-LFA's topologies").scan(/^\| `(ti_lfa_\w+)` \|/).flatten.map(&:to_sym)
    assert_equal ISIS::Fault.topology_names, listed
  end

  # The text of the section under +heading+.
  def section(heading) = DOC[/^### #{Regexp.escape(heading)}\n(.*?)(?=^##)/m, 1] || flunk("no section #{heading}")

  # TI-LFA's topologies over SRv6: each with its failure and the SIDs it
  # expects, written as the table writes them.
  def self.sid_text(sid)
    return "uSID[#{sid.drop(1).map { sid_text(_1) }.join(' ')}]" if sid[0] == :csid

    { end: "End(%s)", end_x: "End.X(%s-%s)", decap: "End.DT6(%s)" }.fetch(sid[0]) % sid[1..]
  end

  def self.srv6_repair_text(x)
    return "unprotected, `#{x[:unprotected]}`" if x[:unprotected]
    return "ECMP" if x[:ecmp]

    sids = x[:sids].map { sid_text(_1) }
    sids = [sids[0], "...", *sids.last(2), "#{sids.size} SIDs"] if sids.size > 6
    "`#{x[:case]}` via #{x[:first_hop]}: #{sids.join(', ')}"
  end

  def self.srv6_topology_row(e)
    "| `#{e[:name]}` | #{e[:failure][0]} #{e[:failure][1]} at #{e[:plr]}, to #{e[:destination]} | " \
      "#{srv6_repair_text(e[:srv6])} |"
  end

  def test_every_srv6_topology_and_no_other
    ISIS::Fault.srv6_topologies.each { |e| assert_includes DOC, self.class.srv6_topology_row(e), e[:name] }
    listed = section("TI-LFA's topologies over SRv6").scan(/^\| `(ti_lfa_\w+)` \|/).flatten.map(&:to_sym)
    assert_equal ISIS::Fault.srv6_topology_names, listed
  end

  # The flex-algo topologies: each with its section, what it builds and
  # the path it expects, written as the table writes it.
  def self.flex_expect_text(expect)
    return "S does not take part" if expect[:taking_part] == false

    path = expect[:unreachable] ? "D unreachable, no label route" : "via #{expect[:first_hops].join(', ')}, metric #{expect[:metric]}"
    repair = expect[:repair]
    path += "; link #{repair[:link]} repaired via #{repair[:first_hop]} (`#{repair[:case]}`), algorithm 0's via #{expect[:base_repair]}" if repair
    "#{expect[:winner]}'s FAD; #{path}"
  end

  def self.flex_topology_row(e)
    "| `#{e[:name]}` | #{e[:rfc]} | #{e[:description]} | #{flex_expect_text(e[:expect])} |"
  end

  def test_every_flex_algo_topology_and_no_other
    ISIS::Fault.flex_topologies.each { |e| assert_includes DOC, self.class.flex_topology_row(e), e[:name] }
    listed = section("Flex-algo's topologies").scan(/^\| `(fa_\w+)` \|/).flatten.map(&:to_sym)
    assert_equal ISIS::Fault.flex_topology_names, listed
  end

  # Flex-algo's topologies over SRv6: each with what S holds for D's
  # locator of 128, written as the table writes it.
  def self.srv6_flex_text(x)
    return "S does not take part" if x[:taking_part] == false

    path = x[:unreachable] ? "D unreachable, no route" : "via #{x[:first_hops].join(', ')}, metric #{x[:metric]}"
    path += "; repair #{srv6_repair_text(x[:repair])}; algorithm 0's #{srv6_repair_text(x[:base_repair])}" if x[:repair]
    "#{x[:winner]}'s FAD; #{path}"
  end

  def test_every_srv6_flex_algo_topology_and_no_other
    ISIS::Fault.srv6_flex_topologies.each do |e|
      assert_includes DOC, "| `#{e[:name]}` | #{self.class.srv6_flex_text(e[:srv6])} |", e[:name]
    end
    listed = section("Flex-algo's topologies over SRv6").scan(/^\| `(fa_\w+)` \|/).flatten.map(&:to_sym)
    assert_equal ISIS::Fault.srv6_flex_topology_names, listed
  end

  def self.packet_row(e)
    "| `#{e[:name]}` | #{e[:rfc]} | #{e[:description]} | #{e[:expect] == :repair ? 'the repair' : 'record'} |"
  end

  def test_every_packet_with_its_expect_and_no_other
    ISIS::Fault.packets.each { |e| assert_includes DOC, self.class.packet_row(e), e[:name] }
    listed = DOC.scan(/^\| `(packet_\w+)` \|/).flatten.map(&:to_sym)
    assert_equal ISIS::Fault.packet_names, listed
  end

  def self.behaviour_row(e)
    params = e[:params].map do |k, v|
      if e[:required].include?(k) then "`#{k}`"
      elsif v.nil? then "`#{k}`, optional"
      else "`#{k}` #{v}"
      end
    end
    "| `#{e[:name]}` | #{e[:rfc]} | #{params.join('; ')} | #{e[:description]} | #{e[:expect]} |"
  end

  def test_every_behaviour_and_no_other
    ISIS::Fault.behaviours.each { |e| assert_includes DOC, self.class.behaviour_row(e), e[:name] }
    section = DOC[/^### Behaviours\n(.*?)(?=\n## |\z)/m, 1]
    listed = section.scan(/^\| `(\w+)` \|/).flatten.map(&:to_sym)
    assert_equal ISIS::Fault.behaviour_names, listed
  end

  def test_every_policy
    listed = DOC.scan(/^\| `(rfc|strict|lenient)` \|/).flatten.map(&:to_sym)
    assert_equal ISIS::Validation::POLICIES, listed
  end
end
