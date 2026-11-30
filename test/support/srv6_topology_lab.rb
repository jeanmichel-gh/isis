# frozen_string_literal: true

require_relative "topology_lab"

# TI-LFA's topologies over SRv6 (ISIS::Fault.srv6_topologies) on real
# routers, as TopologyLab runs them with +srv6+ but with no forwarding: a
# network namespace per system, isisd at each with SRv6 and no SR-MPLS,
# installing nothing in the kernel, the locator
# fc00:0:N::/48 and 2001:db8:ff::N/128, and the PLR either isisd or
# FRR's isisd. A system the entry names in no_decap sends no End.DT6.
#
# FRR as the PLR has the same locator, from zebra, and SRv6 in its
# isisd, with TI-LFA on the failure's interface as TopologyLab gives it.
#
#   lab = Srv6TopologyLab.new("s6t", :ti_lfa_pq_node, plr: :frr).start
#   lab.settled_srv6
#   lab.stop
class Srv6TopologyLab < TopologyLab
  def initialize(prefix, name, plr: :isisd)
    super(prefix, name, plr: plr, srv6: true)
    @entry = ISIS::Fault.srv6_topologies.find { _1[:name] == name } or raise ArgumentError, "unknown SRv6 topology #{name}"
  end

  def locator(name) = format("fc00:0:%x::/48", number(name))
  def destination6 = "#{loopback6(@entry[:destination])}/128"

  # Waits until the PLR holds every LSP as its system made it, and a
  # route to every IPv6 loopback, then reads its repair to D's twice, 3 s
  # apart, until both agree.
  def settled_srv6(timeout = 120)
    loopbacks = (@systems - [plr]).map { "#{loopback6(_1)}/128" }
    deadline = Time.now + timeout
    readings = []
    while Time.now < deadline
      if wait_for(deadline - Time.now) { flooded? && (loopbacks - plr_prefixes6).empty? }
        first = srv6_repair
        sleep 3
        second = srv6_repair
        return second if first == second && flooded?

        readings = [first, second]
      end
    end
    why = begin
      { unflooded: unflooded, missing_routes: loopbacks - plr_prefixes6, last_readings: readings }
    rescue StandardError => e
      e.message
    end
    raise "#{plr}'s SRv6 repair did not settle in #{timeout} s: #{why.inspect}\n#{report}"
  end

  # The IPv6 prefixes the PLR has a route to.
  def plr_prefixes6
    if @plr_kind == :frr then frr_routes6("show isis route json").map { _1["prefix"] }
    else isisd(plr, "show.routes").map { _1["prefix"] }
    end
  end

  # Every isisd's own SIDs, symbolically as Fault::SRV6_TI_LFA writes
  # them: { sid => [:end, X] or [:end_x, X, Y] or [:decap, X] }.
  def sid_names
    (@systems - (@plr_kind == :frr ? [plr] : [])).flat_map do |n|
      isisd(n, "show.srv6")["sids"].map do |s|
        [s["sid"], s["kind"] == "end_x" ? [:end_x, n, s["neighbor"]] : [s["kind"].to_sym, n]]
      end
    end.to_h
  end

  # The PLR's repair to D's IPv6 loopback, as Fault::SRV6_TI_LFA writes
  # it; { none: true } when the PLR shows no backup.
  def srv6_repair
    @plr_kind == :frr ? frr_srv6_repair : isisd_srv6_repair
  end

  def isisd_srv6_repair
    r = isisd(plr, "show.routes").find { _1["prefix"] == destination6 } or return nil
    if (b = r["backup"])
      return { ecmp: true } if b["ecmp"]

      names = sid_names
      { case: b["case"]&.to_sym, first_hop: peer_of(b["interface"]),
        sids: Array(b["sids"]).map { names.fetch(_1, [:unknown, _1]) } }
    elsif r["unprotected"]
      { unprotected: r["unprotected"].to_sym }
    else
      { none: true }
    end
  end

  # FRR's backup to D's IPv6 loopback, from "show isis route backup
  # json": its first hop and the SIDs it shows, read as isisd's; or
  # { none: true }.
  def frr_srv6_repair
    return nil unless frr_routes6("show isis route json").any? { _1["prefix"] == destination6 }

    b = frr_routes6("show isis route backup json").find { _1["prefix"] == destination6 } or return { none: true }
    names = sid_names
    sids = b.values_at("SID(s)", "segs", "sids").compact.first.to_s.split(/[\s,\/]+/).reject(&:empty?)
    { first_hop: peer_of(b["interface"]), sids: sids.map { names.fetch(_1, [:unknown, _1]) } }
  end

  def peer_of(interface) = interfaces(plr).find { _1[0] == interface }&.last

  private

  def frr_routes6(cmd)
    Array(JSON.parse(vtysh(cmd))).flat_map { |area| Array(area.dig("level-1", "ipv6")) }
  end

  # isisd computes and shows its SIDs and backups without forwarding, and
  # the matrix reads only those, so none installs anything here; the
  # kernel's half is test/interop/kernel_srv6_test.rb's. On CI's two CPUs,
  # 33 isisd each putting a hundred routes and SIDs through netlink after
  # every SPF run, beside FRR, left F, with 33 links, too little CPU to
  # keep its adjacencies through the first flood (#169, 2026-11-30).
  def srv6_config(name)
    c = super.merge("forwarding" => false)
    return c unless @entry[:no_decap].include?(name)

    c.merge("srv6" => c["srv6"].merge("decap" => false))
  end

  # FRR's locator is zebra's, given before its isisd starts.
  def frr_zebra_lines(name)
    ["segment-routing", "srv6", "locators", "locator MAIN",
     "prefix #{locator(name)} block-len 32 node-len 16 func-bits 16", "exit", "exit", "exit", "exit"]
  end

  def frr_global_lines(_name) = ["interface lo", " ipv6 router isis LAB", "exit"]

  def frr_interface_lines(name, iface, metric, peer)
    super.insert(2, " ipv6 router isis LAB")
  end

  def frr_router_lines(_name) = ["segment-routing srv6", " locator MAIN", " exit"]
end
