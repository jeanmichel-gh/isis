# frozen_string_literal: true

require "json"
require "fileutils"

# The fault matrix (routescope docs/design/ti-lfa.md, step 6e1): what
# isisd and FRR's isisd do with each entry of the fault catalog, beside
# what the RFC expects, as bfd4r's and vtep4r's docs/fault-matrix.md.
#
# The interop tests measure; with ISIS_MATRIX_OUT set to a directory,
# each also records what it measured there, one JSON line per cell
# (FaultMatrix.record). `rake fault_matrix` runs them so and writes
# docs/fault-matrix.md from the lines (FaultMatrix.render). Nothing is
# measured twice: the matrix is what the interop tests found.
#
# Eight groups, as the catalog's: SR data (frr_sr_fault_test.rb), the
# topologies (frr_ti_lfa_test.rb), the packets at the PLR
# (kernel_ti_lfa_test.rb), flex-algo's data (frr_flex_fault_test.rb),
# flex-algo's topologies (frr_flex_algo_topology_test.rb), SRv6's
# data (frr_srv6_fault_test.rb), TI-LFA's topologies over SRv6
# (frr_srv6_ti_lfa_test.rb) and flex-algo's over SRv6
# (srv6_flex_algo_topology_test.rb), isisd alone. The behaviours act
# over time and are not in it.
module FaultMatrix
  RECEIVERS = { isisd: "isisd", frr: "FRR isisd" }.freeze
  GROUPS = %i[sr topology packet flex flex_topology srv6 srv6_topology srv6_flex_topology].freeze

  module_function

  # Writes one cell, when ISIS_MATRIX_OUT names a directory.
  def record(group, name, receiver, cell)
    dir = ENV.fetch("ISIS_MATRIX_OUT", nil) or return
    FileUtils.mkdir_p(dir)
    line = JSON.generate(group: group, name: name, receiver: receiver, text: cell[:text], agrees: cell[:agrees])
    File.open(File.join(dir, "cells.jsonl"), "a") { |f| f.puts(line) }
  end

  # The cells in +dir+: { [group, name, receiver] => { text:, agrees: } },
  # the last of each.
  def load(dir)
    File.readlines(File.join(dir, "cells.jsonl")).to_h do |l|
      c = JSON.parse(l, symbolize_names: true)
      [[c[:group].to_sym, c[:name].to_sym, c[:receiver].to_sym], { text: c[:text], agrees: c[:agrees] }]
    end
  end

  # A cell: its words, and whether it does what the RFC expects (true,
  # false, or nil where the RFC leaves it open or isis4r has a gap).
  def cell(text, agrees) = { text: text, agrees: agrees }

  def shown(cell)
    return "not run" unless cell

    cell[:agrees] == false ? "**#{cell[:text]}**" : cell[:text]
  end

  # --- The SR data group ---------------------------------------------

  # What the RFC expects a receiver to show, by entry: :no_label_to_next_hop
  # when the next hop's SRGB is ignored (RFC 8660 2.10.1); :first_srgb when
  # the first SR-Capabilities is used; :no_label when the Prefix-SID is
  # ignored; :record where the RFC leaves it open (8660 2.5's tie-break is
  # RECOMMENDED) or isis4r has no code (the gaps channel).
  SR_OUTCOME = {
    srgb_range_zero: :no_label_to_next_hop, srgb_overlap: :no_label_to_next_hop,
    srgb_reserved: :no_label_to_next_hop, sr_capabilities_twice: :first_srgb,
    prefix_sid_vl_invalid: :no_label, algorithm_not_advertised: :no_label,
    prefix_sid_label: :record, prefix_sid_duplicate: :record
  }.freeze

  # +got+: { route: the out label toward r through s1, or nil; added: the
  # in-labels the fault added; dropped: those it took away; finding: }.
  # +own+ is the label the fault's index takes in the receiver's SRGB,
  # +first+ the label r's route takes in s1's first block.
  # +taken+ false: the receiver discarded s1's new LSP and kept the
  # previous, where the RFC ignores only the faulty part.
  def sr_cell(name, got, own:, first:)
    if got[:taken] == false
      return cell("discards s1's LSP, keeps the one before; label #{got[:route] || 'none'} toward r", false)
    end

    route = got[:route] ? "label #{got[:route]} toward r" : "no label toward r"
    parts = [route]
    parts << "adds #{got[:added].join(', ')}" unless got[:added].empty?
    parts << "drops #{got[:dropped].join(', ')}" unless got[:dropped].empty?
    parts << "finding #{got[:finding]}" if got[:finding]
    agrees = case SR_OUTCOME.fetch(name)
             when :no_label_to_next_hop then got[:route].nil?
             when :first_srgb then got[:route] == first
             when :no_label then !got[:added].include?(own)
             end
    cell(parts.join("; "), agrees)
  end

  # --- The topologies --------------------------------------------------

  # A repair as TopologyLab#plr_repair reads it, in words.
  def repair_text(r)
    return "none" if r.nil?
    return "no backup" if r[:none]
    return "unprotected, #{r[:unprotected]}" if r[:unprotected]
    return "ECMP" if r[:ecmp]

    segs = r[:segments].map { |k, *n| k == :node ? "Node-SID(#{n[0]})" : k == :adj ? "Adj-SID(#{n.join('-')})" : "label #{n[0]}" }
    text = "via #{r[:first_hop]}: #{segs.empty? ? 'no label' : segs.join(', ')}"
    text += " (#{r[:segments].size} labels)" if r[:segments].size > 6
    text = "link fallback, #{text}" if r[:fallback]
    text
  end

  # Whether +got+ is +expected+, the RFC's repair with 7.1's last label:
  # for no repair or ECMP, no backup also agrees.
  # isisd's link fallback for a node repair too deep is its own choice
  # (docs/ti-lfa.md), not judged.
  def topology_cell(got, expected)
    agrees = if got&.dig(:fallback) then nil
             elsif expected[:unprotected] || expected[:ecmp]
               got == expected || got == { none: true }
             else
               got&.slice(:first_hop, :segments) == expected.slice(:first_hop, :segments)
             end
    cell(repair_text(got), agrees)
  end

  # --- The packets -----------------------------------------------------

  # +got+: { at_a: { segments:, ttl: } or nil, back: [[type, code], name] or nil }.
  def packet_text(got)
    a = got[:at_a]
    text = a ? "reaches A: #{repair_text(first_hop: 'A', segments: a[:segments]).delete_prefix('via A: ')}, TTL #{a[:ttl]}" : "dropped"
    got[:back] ? "#{text}; ICMP #{got[:back][0].join('/')} back" : text
  end

  def packet_cell(entry, got, repair)
    agrees = entry[:expect] == :repair ? got[:at_a] == { segments: repair, ttl: 63 } : nil
    cell(packet_text(got), agrees)
  end

  # --- Flex-algo's data -------------------------------------------------

  # What RFC 9350, RFC 9479 and RFC 7308 expect a receiver to read of each
  # flex-algo entry, by its rfc action: s1's link's attributes for
  # flex-algo, as Spf::LinkAttributes gives them; s1's FAD for 128, or
  # none; or the label routes the entry added. :record where isisd does
  # not read the entry yet: a FAPM waits for the M flag (docs/design/
  # flex-algo.md, decision 2).
  FLEX_OUTCOME = {
    asla_mask_too_long: { link: {} }, asla_l_flag_values: { link: { asla_legacy: true } },
    asla_l_flag_mixed: { link: { asla_legacy: true } }, asla_conflict: { link: { te_metric: 100 } },
    asla_srlg_no_link_id: { link: { te_metric: 100 } }, admin_group_mismatch: { link: { affinity: [1] } },
    fad_algorithm_range: { fad: nil }, fad_subtlv_twice: { fad: nil },
    fad_split_differs: { fad: { priority: 100, exclude: [], taking_part: true } },
    fad_split_subtlv_twice: { fad: { priority: 0, exclude: [1], taking_part: true } },
    fad_s_bit: { fad: nil }, fad_eag_length: { fad: nil },
    fad_unsupported: { fad: { priority: 0, exclude: [], taking_part: false } },
    fapm_algorithm_range: :record, fapm_twice: :record,
    prefix_sid_algorithm_twice: { labels: :first }
  }.freeze

  # A receiver's reading, in words.
  def flex_data_text(name, got)
    return "discards s1's LSP, keeps the one before" if got[:taken] == false

    parts = []
    case name.to_s
    when /\Aasla|admin_group/
      parts << (got[:link] ? "link #{link_text(got[:link])}" : "prints #{got[:printed] || 'nothing for the link'}")
    when /\Afad/
      parts << fad_text(got[:fad])
    when /\Afapm/
      parts << if got[:printed] then "prints #{got[:printed]}"
               elsif got.key?(:printed) then "prints no FAPM"
               else "no FAPM read"
               end
    else
      parts << (got[:added].empty? ? "no label added" : "adds #{got[:added].join(', ')}")
    end
    parts << "finding #{got[:finding]}" if got[:finding]
    parts.join("; ")
  end

  def link_text(link)
    return "with no attributes" if link.empty?

    link.map { |k, v| k == :asla_legacy ? "from the legacy sub-TLVs (L set)" : "#{k.to_s.tr('_', ' ')} #{Array(v).join(', ')}" }
        .join(", ")
  end

  def fad_text(fad)
    return "no FAD, not taking part" unless fad

    text = "s1's FAD, priority #{fad[:priority]}"
    text += ", exclude #{fad[:exclude].join(', ')}" unless fad[:exclude].empty?
    text + (fad[:taking_part] ? ", taking part" : ", not taking part")
  end

  # +got+: { taken:, link:, fad:, added:, finding:, printed: } as the
  # receiver showed it; +first+ the label the entry's first Prefix-SID
  # takes. Only what the receiver shows it uses is judged: FRR prints a
  # link's attributes without saying which it uses.
  def flex_data_cell(name, got, first: nil)
    want = FLEX_OUTCOME.fetch(name)
    agrees = if got[:taken] == false then false
             elsif want == :record then nil
             elsif want.key?(:link) then got.key?(:link) ? got[:link] == want[:link] : nil
             elsif want.key?(:fad) then got[:fad] == want[:fad]
             else got[:added] == [first]
             end
    cell(flex_data_text(name, got), agrees)
  end

  # --- Flex-algo's topologies ------------------------------------------

  # What RFC 9350 expects of S in a flex-algo topology entry, as
  # FlexTopologyLab#flex_reading reads S: not taking part; or the
  # winner, and D's route or none; and a repair, its first hop and
  # segments.
  def flex_expected(entry)
    e = entry[:expect]
    return { taking_part: false } if e[:taking_part] == false

    out = { winner: e[:winner] }
    if e[:unreachable] then out[:unreachable] = true
    else out.merge!(first_hops: e[:first_hops], metric: e[:metric])
    end
    if (r = e[:repair])
      q = r.fetch(:q, r[:first_hop])
      last = q == "D" ? [] : [[:node, "D"]]
      out[:repair] = { first_hop: r[:first_hop], segments: r[:segments] + last }
    end
    out
  end

  def flex_topology_text(r)
    return "none" if r.nil?
    return r[:frr_text] if r[:frr_text]
    if r[:taking_part] == false
      return r[:state] ? "not taking part: winner #{r[:winner]}, #{r[:state]}" : "not taking part"
    end

    parts = ["winner #{r[:winner]}"]
    parts << (r[:unreachable] ? "D unreachable" : "by #{r[:first_hops].join(' and ')}, metric #{r[:metric]}")
    parts << "repair #{repair_text(r[:repair])}" if r.key?(:repair)
    parts.join("; ")
  end

  def flex_cell(got, expected)
    seen = got && got[:repair] ? got.merge(repair: got[:repair].slice(:first_hop, :segments)) : got
    cell(flex_topology_text(got), seen == expected)
  end

  def flex_expect_text(entry)
    rfc = entry[:rfc][/RFC (\d+) section ([\d.]+)/] && "RFC #{$1} #{$2}"
    "#{entry[:expect]} (#{rfc})"
  end

  # --- SRv6's data ------------------------------------------------------

  # What RFC 9352 expects a receiver to make of each SRv6 entry, by the
  # :rfc action of docs/design/srv6.md's validation table. Every entry
  # carries its locator in TLV 236 too, which no rule touches, so every
  # one is routed (section 5). Then, of the TLV 27 entry: whether it is
  # read at all; its End SIDs, "L::" the locator's function 0; the
  # Prefix Attribute Flags kept; and the End.X SIDs read beyond the
  # system's own.
  SRV6_OUTCOME = {
    locator_size_invalid: { locator: false }, locator_algorithm_conflict: { locator: false },
    end_sid_outside_locator: { locator: true, end_sids: [] }, end_x_sid_no_locator: { locator: true, end_x: [] },
    sid_structure_twice: { locator: true, end_sids: [] }, sid_structure_too_long: { locator: true, end_sids: [] },
    behavior_not_allowed: { locator: true, end_sids: [] }, behavior_unknown: { locator: true, end_sids: [] },
    anycast_and_node: { locator: true, flags: %w[A] }, x_flag_mismatch: { locator: true, flags: [] },
    fapm_in_locator: { locator: true, end_sids: ["End L::"] }
  }.freeze

  # A receiver's reading, in words: isisd's of the locator it read
  # (+locator+ true or false), FRR's of what it prints (+locators+, the
  # count of TLV 27 entries).
  def srv6_text(got)
    return "discards s1's LSP, keeps the one before" if got[:taken] == false

    parts = [got[:route] ? "routes the locator" : "no route to the locator"]
    if got.key?(:locators)
      parts << "prints #{got[:locators]} TLV 27 #{got[:locators] == 1 ? 'entry' : 'entries'}"
      parts << "End SIDs #{got[:end_sids].join(', ')}" unless got[:end_sids].empty?
    elsif got[:locator]
      read = ["reads it"]
      read << "flags #{got[:flags].join}" unless got[:flags].empty?
      read << (got[:end_sids].empty? ? "no End SID" : "End SIDs #{got[:end_sids].join(', ')}")
      parts << read.join(", ")
    else
      parts << "ignores its TLV 27"
    end
    parts << "End.X #{got[:end_x].join(', ')}" unless got[:end_x].empty?
    parts << "finding #{got[:finding]}" if got[:finding]
    parts.join("; ")
  end

  # +got+ as srv6_text takes it. Judged on what the receiver shows it
  # uses: isisd's reading in full; FRR's route alone, since it prints
  # every SID it decodes and installs none of another system's.
  def srv6_cell(name, got)
    want = SRV6_OUTCOME.fetch(name)
    agrees = if got[:taken] == false then false
             elsif got.key?(:locators) then got[:route] == true
             else got[:route] == true && want.all? { |k, v| got[k] == v }
             end
    cell(srv6_text(got), agrees)
  end

  def srv6_expect_text(name)
    want = SRV6_OUTCOME.fetch(name)
    return "route it from TLV 236, ignore its TLV 27" unless want[:locator]

    more = want.except(:locator).map do |k, v|
      case k
      when :end_sids then v.empty? ? "no End SID" : "End SIDs #{v.join(', ')}"
      when :end_x then "no End.X"
      when :flags then v.empty? ? "no flag" : "flags #{v.join}"
      end
    end
    "route it, read it, #{more.join(', ')}"
  end

  # --- TI-LFA's topologies over SRv6 ------------------------------------

  # A SID as Fault::SRV6_TI_LFA writes it, in words.
  def sid_text(sid)
    kind, x, y = sid
    case kind
    when :end then "End(#{x})"
    when :end_x then "End.X(#{x}-#{y})"
    when :decap then "End.DT6(#{x})"
    when :csid then "uSID[#{sid.drop(1).map { sid_text(_1) }.join(' ')}]"
    else "SID #{x}"
    end
  end

  # A repair as Srv6TopologyLab#srv6_repair reads it, in words.
  def srv6_repair_text(r)
    return "none" if r.nil?
    return "no backup" if r[:none]
    return "unprotected, #{r[:unprotected]}" if r[:unprotected]
    return "ECMP" if r[:ecmp]

    sids = r[:sids].size > 6 ? "#{r[:sids].first(2).map { sid_text(_1) }.join(', ')}, ... " \
                               "#{sid_text(r[:sids].last)} (#{r[:sids].size} SIDs)" : r[:sids].map { sid_text(_1) }.join(", ")
    "via #{r[:first_hop]}: #{sids.empty? ? 'no SID' : sids}"
  end

  # Whether +got+ is the entry's repair over SRv6: its first hop and
  # SIDs; for no repair or ECMP, no backup also agrees. Where the
  # neighbour is P and Q, no SID through it agrees too: RFC 9855 5.1's
  # repair list is empty, and End.DT6 there is isisd's choice.
  def srv6_topology_cell(got, expected)
    agrees = if expected[:unprotected] || expected[:ecmp]
               got == expected || got == { none: true }
             elsif expected[:case] == :neighbor && got&.dig(:sids) == []
               got[:first_hop] == expected[:first_hop]
             else
               got&.slice(:first_hop, :sids) == expected.slice(:first_hop, :sids)
             end
    cell(srv6_repair_text(got), agrees)
  end

  # --- Flex-algo's topologies over SRv6 ---------------------------------

  # What S holds of D's locator of algorithm 128: as flex_topology_text,
  # with the repair over SRv6, and algorithm 0's beside it.
  def srv6_flex_text(r)
    return "none" if r.nil?
    return "not taking part" if r[:taking_part] == false

    parts = ["winner #{r[:winner]}"]
    parts << (r[:unreachable] ? "D unreachable" : "by #{r[:first_hops].join(' and ')}, metric #{r[:metric]}")
    parts << "repair #{srv6_repair_text(r[:repair])}" if r.key?(:repair)
    parts << "algorithm 0's #{srv6_repair_text(r[:base_repair])}" if r.key?(:base_repair)
    parts.join("; ")
  end

  def srv6_flex_cell(got, expected) = cell(srv6_flex_text(got), got == expected)

  # --- The document ----------------------------------------------------

  def expect_text(entry, group)
    case group
    when :sr
      rfc = entry[:rfc][/RFC (\d+) section ([\d.]+)/] && "RFC #{$1} #{$2}"
      entry[:channel] == :gaps ? "a gap of isis4r (#{rfc})" : "#{entry[:expect]} (#{rfc})"
    when :topology then repair_text(rfc_repair(entry))
    when :packet then entry[:expect] == :repair ? "the repair, then D's label in Q's SRGB" : "record"
    when :flex then flex_expect_text(entry)
    when :flex_topology then flex_topology_text(flex_expected(entry))
    when :srv6
      rfc = entry[:rfc][/RFC (\d+) section ([\d.]+)/] && "RFC #{$1} #{$2}"
      "#{srv6_expect_text(entry[:name])} (#{rfc})"
    when :srv6_topology then srv6_repair_text(entry[:srv6])
    when :srv6_flex_topology then srv6_flex_text(entry[:srv6])
    end
  end

  # The RFC's repair for a topology entry, with 7.1's last label.
  def rfc_repair(entry)
    e = entry[:expect]
    return { unprotected: e[:unprotected] } if e[:unprotected]
    return { ecmp: true } if e[:ecmp]

    last = e[:q] == entry[:destination] ? [] : [[:node, entry[:destination]]]
    { first_hop: e[:first_hop], segments: e[:segments] + last }
  end

  def render(cells, versions:, date:, kernel:)
    rows = lambda do |group, entries, what|
      entries.map do |e|
        mine = RECEIVERS.keys.map { |r| shown(cells[[group, e[:name], r]]) }
        "| `#{e[:name]}` | #{what.call(e)} | #{expect_text(e, group)} | #{mine.join(' | ')} |"
      end
    end
    head = "| Entry | What | RFC expects | #{RECEIVERS.values.join(' | ')} |\n| --- | --- | --- | --- | --- |"
    isisd_only = lambda do |group, entries|
      entries.map do |e|
        "| `#{e[:name]}` | #{e[:description]} | #{expect_text(e, group)} | #{shown(cells[[group, e[:name], :isisd]])} |"
      end
    end
    differ = cells.select { |_, c| c[:agrees] == false }.keys.map { |g, n, r| "`#{n}` (#{RECEIVERS[r]})" }
    <<~DOC
      # The fault matrix

      What isisd and FRR's isisd do with each entry of the fault catalog
      (`ISIS::Fault`, `docs/protocol-testing.md`), beside what the RFC
      expects. As bfd4r's and vtep4r's `docs/fault-matrix.md`.

      **Generated** by `rake fault_matrix` on #{date}, Linux #{kernel},
      #{versions}. Do not edit it by hand; run again, as root:

      ```sh
      sudo env "PATH=$PATH" ISIS_FRR=1 rake fault_matrix
      ```

      It runs the interop tests that measure each group, in network
      namespaces, and writes what they found. A cell in bold differs from
      what the RFC expects. isisd is held to the RFC by those tests, FRR
      to what it did on its recorded version.

      ## SR data

      `test/interop/frr_sr_fault_test.rb`. An isis4r-sim, s1, faces isisd
      and FRR at once, with one simulated system, r, behind it. Each entry
      goes in s1's own LSP, so s1 is the next hop whose SR data is at
      fault. A cell says the receiver's label toward r's loopback, the
      label routes the entry added or took away, and isisd's finding.

      #{head}
      #{rows.call(:sr, ISIS::Fault.catalog, ->(e) { e[:description] }).join("\n")}

      `prefix_sid_label` is a gap: isis4r has no code for a Prefix-SID
      carried as a label. `prefix_sid_duplicate` is recorded: RFC 8660 2.5
      recommends a tie-break that keeps one of the colliding prefixes,
      which isis4r does not build, so it leaves both out.

      ## Topologies

      `test/interop/frr_ti_lfa_test.rb`, on real routers in network
      namespaces: isisd at every system, the PLR isisd or FRR. A repair is
      read as the routers forward it, from the first hop. `ti_lfa_one_way`
      stays a unit test: two real routers report a link both ways or
      neither.

      #{head}
      #{rows.call(:topology, ISIS::Fault.topologies - [ISIS::Fault.topology(:ti_lfa_one_way)], ->(e) { e[:description] }).join("\n")}

      isisd's node repair on `ti_lfa_too_deep` falls back to the link's,
      as its node protection does (`docs/ti-lfa.md`). FRR shows no backup
      where there is no repair, or another primary next hop.

      ## Flex-algo data

      `test/interop/frr_flex_fault_test.rb`. The same s1 as for SR data,
      with isisd and FRR each taking part in algorithm #{ISIS::Fault::FLEX_ALGO} and advertising
      no FAD, so a FAD in s1's LSP is the only one. A link entry is a second
      link from s1 toward FRR, 10.0.0.1 to 10.0.0.2. A cell says what the
      receiver reads of it: isisd the attributes it uses, FRR what it
      prints, which does not say which it uses; s1's FAD as the receiver
      elects it; or the label routes it added.

      #{head}
      #{rows.call(:flex, ISIS::Fault.flex_algo_catalog, ->(e) { e[:description] }).join("\n")}

      isisd reads no FAPM: FAPMs wait for the M flag (`docs/design/flex-algo.md`,
      decision 2). It uses the first of two Prefix-SIDs for one algorithm.
      It names each finding on these three, from `Spf::PrefixMetrics`, in
      `show.flex_algo`.

      ## Flex-algo topologies

      `test/interop/frr_flex_algo_topology_test.rb`, on real routers in
      network namespaces, as the topologies above: isisd at every system,
      S isisd or FRR. Every system takes part in algorithm #{ISIS::Fault::FLEX_ALGO} but those
      the entry leaves out. A cell says the FAD S selects, and S's route
      to D in #{ISIS::Fault::FLEX_ALGO}: its first hops and metric.

      #{head}
      #{rows.call(:flex_topology, ISIS::Fault.flex_topologies, ->(e) { e[:description] }).join("\n")}

      ## SRv6 data

      `test/interop/frr_srv6_fault_test.rb`. The same s1 as for SR data,
      with IPv6 and SRv6 on every system. Each entry goes in s1's own LSP
      on a locator of its own, `fc00:f:N::/48`, beside s1's
      `fc00:0:9::/48`, in TLV 27 and TLV 236. `L::` is that locator's
      function 0. A cell says whether the receiver routes the locator,
      and what it makes of the TLV 27 entry: isisd what it reads, FRR what
      it prints, which does not say what it uses. FRR installs no SID of
      another system's, so only its route is judged.

      #{head}
      #{rows.call(:srv6, ISIS::Fault.srv6_catalog, ->(e) { e[:description] }).join("\n")}

      isisd reports `behavior_unknown` on the gaps channel: isis4r has no
      code for behaviour 125, and RFC 9352 7.2 and 8.1 have a receiver
      ignore a behaviour it does not know, as isisd does.

      ## SRv6 topologies

      `test/interop/frr_srv6_ti_lfa_test.rb`, the topologies above on real
      routers in network namespaces with SRv6 and no SR-MPLS: isisd at
      every system with the locator `fc00:0:N::/48`, the PLR isisd or FRR
      with the same. A cell says the PLR's backup to D's IPv6 loopback,
      each SID named by the system that owns it. The expected lists were
      written by hand (`ISIS::Fault::SRV6_TI_LFA`) from RFC 9855 7.2,
      which leaves out P's End SID before P's End.X SID, and two rules
      measured in the kernel, which the RFC does not give: the list ends
      in Q's End.DT6, and the kernel routes the packet by its first SID,
      so the PLR's own route to that SID must avoid the failure.
      `ti_lfa_srv6_no_decap_sid` is SRv6's own: its Q sends no End.DT6.
      The two `ti_lfa_srv6_usid` entries run with every locator uSID, and
      the repair compressed by RFC 9800 6.2: `uSID[...]` is one container.
      On `ti_lfa_neighbor` a backup through N with no SID agrees too, as
      5.1's repair list is empty; isisd sends N's End.DT6 there all the
      same, as on every list.

      #{head}
      #{rows.call(:srv6_topology, ISIS::Fault.srv6_topologies, ->(e) { e[:description] }).join("\n")}

      On `ti_lfa_figure_2`, R2's route to R7's locator, and to every SID
      of R7's, crosses R3, the node that failed, so no first SID can carry
      the repair. On `ti_lfa_too_deep` the 31 SIDs fit the kernel's
      H.Encaps depth of 127.

      ## SRv6 flex-algo topologies

      `test/interop/srv6_flex_algo_topology_test.rb`, the flex-algo
      topologies above on real routers in network namespaces with SRv6
      and no SR-MPLS: isisd at every system, each with `fc00:0:N::/48` of
      algorithm 0 and, while it takes part, `fc00:80:N::/48` of
      #{ISIS::Fault::FLEX_ALGO} (`docs/design/srv6.md`, "Flex-algo locators"). A cell says
      the FAD S selects and S's route to D's locator of #{ISIS::Fault::FLEX_ALGO}, from #{ISIS::Fault::FLEX_ALGO}'s
      tree (RFC 9350 14.2); with a repair, S's backup to it, every SID of
      #{ISIS::Fault::FLEX_ALGO}'s, and algorithm 0's backup to D's other locator. The
      expected values were written by hand (`ISIS::Fault::SRV6_FLEX_ALGO`).
      `fa_srv6_ti_lfa_end_x` is SRv6 flex-algo's own: its repair needs an
      End.X SID of #{ISIS::Fault::FLEX_ALGO}. There is no FRR column: FRR 10.7.1 refuses SRv6
      flex-algo ("SRv6 Flex-algo dataplane is not yet supported",
      measured by routescope, `docs/design/srv6-views.md` there).

      | Entry | What | RFC expects | isisd |
      | --- | --- | --- | --- |
      #{isisd_only.call(:srv6_flex_topology, ISIS::Fault.srv6_flex_topologies).join("\n")}

      ## Packets at the PLR

      `test/interop/kernel_ti_lfa_test.rb`, on `ti_lfa_pq_node`. The PLR's
      daemons are stopped before the link to F loses carrier, so what
      follows is the kernel's alone, under the routes each PLR installed.
      H sends each packet; A and H capture. `packet_prefix_sid` is a
      known gap of isisd: a label route has no backup in the kernel
      (routescope `docs/design/ti-lfa.md`, step 2c).

      #{head}
      #{rows.call(:packet, ISIS::Fault.packets, ->(e) { e[:description] }).join("\n")}

      ## Behaviours

      The catalog's behaviours act over time and are not in the matrix.
      `test/unit/sim/behaviour_test.rb` runs each against a PLR.

      #{differ.empty? ? 'Every receiver does what the RFC expects in every case it was given.' : "Differs from the RFC: #{differ.join(', ')}."}
    DOC
  end
end
