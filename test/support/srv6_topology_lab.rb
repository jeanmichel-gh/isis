# frozen_string_literal: true

require "timeout"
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
    sampler = start_sampler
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
    dump_diagnostics(why)
    raise "#{plr}'s SRv6 repair did not settle in #{timeout} s: #{why.inspect}\n#{report}"
  ensure
    sampler&.kill
  end

  # --- Diagnostics, when ISIS_DIAG_DIR names a directory (#169) ----------
  #
  # ti_lfa_too_deep's 33 isisd settle here, and in CI all their logs once
  # stopped at the same moment while each still answered its API, F with
  # no adjacency left. So a lab that settles writes, every 5 s, how the
  # runner and each isisd fare; one that does not also writes what each
  # process waits on, its Ruby threads (isisd's SIGUSR1), and every log.

  def diag_dir
    dir = ENV.fetch("ISIS_DIAG_DIR", nil) or return nil
    File.join(dir, "#{@entry[:name]}-#{@plr_kind}").tap { FileUtils.mkdir_p(_1) }
  end

  def isisd_pids = @pids.reject { |name, _| name == plr && @plr_kind == :frr }

  def start_sampler
    dir = diag_dir or return nil
    t0 = Time.now
    Thread.new do
      File.open(File.join(dir, "samples.txt"), "a") do |f|
        f.sync = true
        f.puts "nproc #{`nproc`.strip}; #{File.read('/proc/meminfo').lines.first(3).map(&:strip).join('; ')}"
        loop do
          f.puts "t=#{(Time.now - t0).round(1)} load #{File.read('/proc/loadavg').strip} " \
                 "#{File.read('/proc/meminfo')[/MemAvailable:.*/]}"
          isisd_pids.each { |name, pid| f.puts "  #{name} #{process_line(name, pid)}" }
          sleep 5
        end
      end
    rescue StandardError => e
      warn "sampler: #{e.class}: #{e.message}"
    end
  end

  # One isisd: its state, CPU and threads, its main thread's wait channel,
  # its API's latency, and its log's size and last line's time.
  def process_line(name, pid)
    ps = `ps -o stat=,pcpu=,nlwp=,rss= -p #{pid}`.split.join(" ")
    wchan = (File.read("/proc/#{pid}/wchan") rescue "?")
    a = Time.now
    api = begin
      api_with_timeout(name, "show.adjacencies", 2).count { _1["state"] == "up" }.to_s + " up"
    rescue StandardError => e
      e.class.name
    end
    lat = (Time.now - a).round(2)
    log = File.join(@dir, "#{name}.log")
    lines = File.exist?(log) ? File.foreach(log).count : 0
    last = File.exist?(log) ? File.foreach(log).to_a.last.to_s[0, 24] : ""
    "ps[#{ps}] wchan=#{wchan} api=#{api} in #{lat}s log=#{lines} last=#{last}"
  end

  # An isisd API call that gives up after +seconds+, so a stuck daemon
  # does not stop the sampler.
  def api_with_timeout(name, method, seconds)
    s = UNIXSocket.new(socket(name))
    s.write(JSON.generate(id: 1, method: method, params: {}) + "\n")
    raise Timeout::Error, "no answer in #{seconds} s" unless IO.select([s], nil, nil, seconds)

    r = JSON.parse(s.gets)
    raise r["error"] if r["error"]

    r["result"]
  ensure
    s&.close
  end

  def dump_diagnostics(why)
    dir = diag_dir or return
    File.open(File.join(dir, "failure.txt"), "w") do |f|
      f.puts "why: #{why.inspect}"
      f.puts "nproc: #{`nproc`.strip}", "uptime: #{`uptime`.strip}", `free -m`, `df -h / /tmp`
      f.puts `ps -eo pid,stat,pcpu,rss,nlwp,etime,wchan:24,cmd --sort=-pcpu | head -60`
      isisd_pids.each do |name, pid|
        f.puts "=== #{name} pid #{pid}: #{process_line(name, pid)}"
        Dir["/proc/#{pid}/task/*"].each do |t|
          f.puts "  task #{File.basename(t)} stat: #{(File.read("#{t}/stat").split[2] rescue '?')} " \
                 "wchan: #{(File.read("#{t}/wchan") rescue '?')} syscall: #{(File.read("#{t}/syscall").strip rescue '?')}"
          f.puts((File.read("#{t}/stack") rescue "  (no stack)").lines.map { "    #{_1}" }.join)
        end
        f.puts `ip netns exec #{ns(name)} ss -0 -a 2>/dev/null`.lines.map { "  #{_1}" }.join
        Process.kill("USR1", pid) rescue nil
      end
    end
    sleep 3
    FileUtils.cp(Dir[File.join(@dir, "*.log")], dir)
  rescue StandardError => e
    warn "diagnostics: #{e.class}: #{e.message}"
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
        sids: ISIS::Fault.sid_symbols(Array(b["sids"]), b["segments"]) { names.fetch(_1, [:unknown, _1]) } }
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
    c = c.merge("srv6" => c["srv6"].merge("locators" => c["srv6"]["locators"].map { _1.merge("usid" => true) })) if @entry[:usid]
    return c unless @entry[:no_decap].include?(name)

    c.merge("srv6" => c["srv6"].merge("decap" => false))
  end

  # FRR's locator is zebra's, given before its isisd starts.
  def frr_zebra_lines(name)
    ["segment-routing", "srv6", "locators", "locator MAIN",
     "prefix #{locator(name)} block-len 32 node-len 16 func-bits 16", *(@entry[:usid] ? ["behavior usid"] : []),
     "exit", "exit", "exit", "exit"]
  end

  def frr_global_lines(_name) = ["interface lo", " ipv6 router isis LAB", "exit"]

  def frr_interface_lines(name, iface, metric, peer)
    super.insert(2, " ipv6 router isis LAB")
  end

  def frr_router_lines(_name) = ["segment-routing srv6", " locator MAIN", " exit"]
end
