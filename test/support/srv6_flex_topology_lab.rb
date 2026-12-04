# frozen_string_literal: true

require_relative "flex_topology_lab"

# Flex-algo's topologies over SRv6 (ISIS::Fault.srv6_flex_topologies,
# docs/design/srv6.md step 8) on real routers, as FlexTopologyLab runs
# them over SR-MPLS: a network namespace per system, a veth pair per
# link, exe/isisd in each, with SRv6 alone and no SR-MPLS. System N has
# fc00:0:N::/48 of algorithm 0 and, while it takes part, fc00:80:N::/48
# of 128 (32, 16, 16), and 2001:db8:ff::N/128. S is always isisd: FRR
# 10.7.1 refuses SRv6 flex-algo ("SRv6 Flex-algo dataplane is not yet
# supported", routescope docs/design/srv6-views.md), so there is no FRR
# half. As Srv6TopologyLab, no isisd installs anything: the matrix reads
# what each computes and shows.
#
#   lab = Srv6FlexTopologyLab.new("sf1", :fa_exclude_any).start
#   lab.settled_srv6_flex
#   lab.stop
class Srv6FlexTopologyLab < FlexTopologyLab
  def initialize(prefix, name)
    super(prefix, name, plr: :isisd)
    @srv6 = true
  end

  def flex_entry(name)
    e = ISIS::Fault.srv6_flex_topologies.find { _1[:name] == name } or raise ArgumentError, "unknown SRv6 flex topology #{name}"
    repair = e[:expect][:repair]
    e.merge(plr: "S", destination: "D", overloaded: [], no_decap: [], failure: repair && [:link, repair[:link]])
  end

  def flex6(name) = format("fc00:80:%x::/48", number(name))
  def base6(name) = format("fc00:0:%x::/48", number(name))

  # Waits until S holds every LSP as its system made it, so does every
  # other isisd, each system's LSP says whether it takes part (#whole?),
  # and S has a route to every IPv6 loopback, then reads what S holds
  # twice, 3 s apart, until both agree.
  def settled_srv6_flex(timeout = 120)
    loopbacks = (@systems - [plr]).map { "#{loopback6(_1)}/128" }
    deadline = Time.now + timeout
    readings = []
    while Time.now < deadline
      if wait_for(deadline - Time.now) {
        flooded? && (loopbacks - isisd(plr, "show.routes").map { _1["prefix"] }).empty? && whole?
      }
        first = srv6_flex_reading
        sleep 3
        second = srv6_flex_reading
        return second if first == second && flooded? && whole?

        readings = [first, second]
      end
    end
    raise "S's SRv6 flex-algo did not settle in #{timeout} s: #{readings.inspect}\n#{report}"
  end

  # What S holds, as Fault::SRV6_FLEX_ALGO writes it.
  def srv6_flex_reading
    algo = isisd(plr, "show.flex_algo")["levels"]["1"]["algorithms"].find { _1["algorithm"] == K }
    return { taking_part: false } unless algo && algo["participating"]

    routes = isisd(plr, "show.routes")
    out = { winner: name_of(algo.dig("winner", "origin")) }
    route = routes.find { _1["prefix"] == flex6("D") }
    if route
      raise "S's route to #{flex6('D')} is not algorithm #{K}'s: #{route.inspect}" unless route["algorithm"] == K

      out[:first_hops] = route["next_hops"].map { peer_of(_1["interface"]) }.sort
      out[:metric] = route["metric"]
    else
      out[:unreachable] = true
    end
    return out unless @entry[:failure]

    out.merge(repair: repair_of(routes.find { _1["prefix"] == flex6("D") }, K),
              base_repair: repair_of(routes.find { _1["prefix"] == base6("D") }, 0))
  end

  # A route's backup, its SIDs named by the isisd that owns them, only
  # among those of +algorithm+: a SID of another reads [:unknown, SID].
  def repair_of(row, algorithm)
    return nil unless row
    return { unprotected: row["unprotected"].to_sym } if row["unprotected"]

    b = row["backup"] or return { none: true }
    return { ecmp: true } if b["ecmp"]

    names = sid_names(algorithm)
    { case: b["case"]&.to_sym, first_hop: peer_of(b["interface"]),
      sids: Array(b["sids"]).map { names.fetch(_1, [:unknown, _1]) } }
  end

  def sid_names(algorithm)
    @systems.flat_map do |n|
      isisd(n, "show.srv6")["sids"].select { _1["algorithm"] == algorithm }.map do |s|
        [s["sid"], s["kind"] == "end_x" ? [:end_x, n, s["neighbor"]] : [s["kind"].to_sym, n]]
      end
    end.to_h
  end

  private

  # FlexTopologyLab's file over TopologyLab's SRv6 one: no Prefix-SIDs,
  # the locator of 128 beside the main one where the system takes part,
  # and nothing installed. TopologyLab#srv6_config builds the IPv4 file
  # through this method, which then has no srv6 yet.
  def isisd_config(name)
    c = super
    c["prefixes"].each { _1.delete("algorithm_sids") }
    return c unless c["srv6"]

    c["forwarding"] = false
    if c["flex_algo"] && !c["srv6"]["locators"].any? { _1["algorithm"] == K }
      c["srv6"] = c["srv6"].merge("locators" => c["srv6"]["locators"] +
        [{ "name" => "flex", "prefix" => flex6(name), "algorithm" => K,
           "structure" => { "block" => 32, "node" => 16, "function" => 16 } }])
    end
    c
  end
end
