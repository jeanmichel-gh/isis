# frozen_string_literal: true

# How long IP and labelled traffic is lost at a TI-LFA PLR today, for a
# failure the link shows (carrier loss) and for one it does not (BFD,
# the hold timer): the measurement routescope's docs/design/ti-lfa.md
# asks for before step 2c is built. docs/ti-lfa.md, "Convergence", has
# the results and how to run this.
#
# The fault catalog's ti_lfa_pq_node in network namespaces
# (test/support/topology_lab.rb), every router forwarding, S the PLR
# with ti_lfa: link toward F, and a host H behind S. D advertises
# +extra+ more /32s, each with a Prefix-SID, so S has that many more IP
# routes, label routes and backups. H sends UDP to D every millisecond
# in four flows: to D's loopback and to D's last extra prefix, each as
# IP and on S's label for it. D counts what arrives.
#
#   S -1- F -1- D        S-F fails; the repair is S-A-B-D on B's Node-SID
#   |           |
#   1           3
#   |           |
#   A ----1---- B
#
# Root, iproute2, tc, the MPLS modules, bfd4r beside isis:
#
#   sudo env "PATH=$PATH" RUBYLIB=$HOME/datalink-socket/lib:$HOME/bfd4r \
#     ruby -Ilib -Itest test/bench/ti_lfa_convergence.rb [extra] [runs] [kinds]
#
# kinds is a comma list of carrier, hold, bfd, bfd-carrier. Prints one
# JSON line per run, then a summary.

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
require "isis4r"
require "time"
require_relative "../support/topology_lab"

class ConvergenceLab < TopologyLab
  SRGB_SIZE = 20_000
  PORT = 9_999
  FLOW_INTERVAL = Float(ENV.fetch("FLOW_INTERVAL", "0.001"))

  attr_reader :extra

  def initialize(prefix, extra: 0, bfd: false)
    super(prefix, :ti_lfa_pq_node, sender: true, forwarding: true)
    @extra = extra
    @bfd = bfd
    @bfd_pids = {}
  end

  # bfdd4r, from the bfd4r on the load path (RUBYLIB).
  def self.bfdd4r
    dir = $LOAD_PATH.find { File.exist?(File.join(_1, "exe/bfdd4r")) } or raise "no bfd4r on the load path"
    File.join(dir, "exe/bfdd4r")
  end

  # SRGBs far enough apart for 10 000 Prefix-SIDs each.
  def srgb(name) = 100_000 * number(name)

  def extra_prefix(i) = "10.200.#{i / 256}.#{i % 256}"
  def extra_index(i) = 1_000 + i
  def destination = "10.255.0.#{number("D")}"

  # Each flow: [name, source on H, destination, label or nil].
  def flows
    f = [["ip", "10.9.0.2", destination, nil], ["mpls", "10.9.0.3", destination, srgb("S") + number("D")]]
    return f if @extra.zero?

    last = @extra - 1
    f + [["ip-last", "10.9.0.4", extra_prefix(last), nil],
         ["mpls-last", "10.9.0.5", extra_prefix(last), srgb("S") + extra_index(last)]]
  end

  def isisd_config(name)
    c = super
    c["forwarding"] = true
    c["segment_routing"] = { "srgb" => [{ "start" => srgb(name), "size" => SRGB_SIZE }] }
    if name == "D"
      c["prefixes"] += (0...@extra).map { { "prefix" => "#{extra_prefix(_1)}/32", "metric" => 0, "sid" => extra_index(_1) } }
    end
    if @bfd && %w[S F].include?(name)
      peer = name == "S" ? "F" : "S"
      c["interfaces"].each { _1["bfd"] = true if _1["name"] == "to#{peer}" }
    end
    c
  end

  def start_isisd(name)
    if @bfd && %w[S F].include?(name)
      log = File.join(@dir, "#{name}-bfdd4r.log")
      @bfd_pids[name] = Process.spawn("ip", "netns", "exec", ns(name), RbConfig.ruby,
                                      self.class.bfdd4r, "--log", log,
                                      %i[out err] => File.join(@dir, "#{name}-bfdd4r.out"))
      sleep 0.5
    end
    super
  end

  def cleanup
    @bfd_pids&.each_value do |pid|
      Process.kill("TERM", pid)
      Process.wait(pid)
    rescue Errno::ESRCH, Errno::ECHILD
      nil
    end
    @bfd_pids&.clear
    @aux&.each { stop_pid(_1) }
    @aux = []
    super
  end

  # KEEP=1 keeps the logs, and says where.
  def stop
    return super unless ENV["KEEP"]

    cleanup
    warn "logs kept in #{@dir}"
  end

  def stop_pid(pid)
    Process.kill("TERM", pid)
    Process.wait(pid)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  # Every router forwards IPv4 and labels on every interface; D takes
  # traffic from H's addresses, which nobody routes back to.
  def prepare_forwarding
    @systems.each do |s|
      n = ns(s)
      sh "ip netns exec #{n} sysctl -qw net.mpls.platform_labels=#{100_000 * (@systems.size + 1)}"
      sh "ip netns exec #{n} sysctl -qw net.ipv4.ip_forward=1"
      sh "ip netns exec #{n} sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"
      ifaces = interfaces(s).map(&:first) + (s == plr ? ["toH"] : [])
      ifaces.each do |i|
        sh "ip netns exec #{n} sysctl -qw net.mpls.conf.#{i}.input=1 net.ipv4.conf.#{i}.rp_filter=0"
      end
    end
    sh "ip -n #{ns("D")} addr add #{extra_prefix(@extra - 1)}/32 dev lo" unless @extra.zero?
    h = sender_ns
    flows.each_with_index do |(_, src, dst, label), k|
      sh "ip -n #{h} addr add #{src}/24 dev toS" unless src == "10.9.0.2"
      sh "ip -n #{h} rule add from #{src} table #{100 + k} pref #{100 + k}"
      encap = label ? "encap mpls #{label} " : ""
      sh "ip -n #{h} route add #{dst}/32 #{encap}via 10.9.0.1 table #{100 + k}"
    end
  end

  # D's receiver and H's sender, until stop. D writes one line per
  # datagram: flow, sequence, sent and received monotonic nanoseconds.
  def start_traffic
    @received = File.join(@dir, "received.txt")
    @aux << ruby_in(ns("D"), <<~RUBY, out: @received)
      require "socket"
      $stdout.sync = true
      s = UDPSocket.new
      s.bind("0.0.0.0", #{PORT})
      at_exit { $stdout.flush }
      trap("TERM") { $stdout.flush; exit! 0 }
      loop do
        data = s.recv(64)
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        flow, seq, sent = data.unpack("CQ>Q>")
        $stdout.write("\#{flow} \#{seq} \#{sent} \#{now}\\n")
      end
    RUBY
    sources = flows.map { |_, src, dst, _| [src, dst] }
    @aux << ruby_in(sender_ns, <<~RUBY, out: File.join(@dir, "sender.log"))
      require "socket"
      socks = #{sources.inspect}.map { |src, dst| s = UDPSocket.new; s.bind(src, 0); s.connect(dst, #{PORT}); s }
      seq = 0
      step = #{(FLOW_INTERVAL * 1e9).to_i}
      t = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
      loop do
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        socks.each_with_index do |s, k|
          s.send([k, seq, now].pack("CQ>Q>"), 0)
        rescue SystemCallError
          nil
        end
        seq += 1
        t += step
        d = t - Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
        sleep(d / 1e9) if d.positive?
      end
    RUBY
    @aux << Process.spawn("ip", "-n", ns(plr), "-ts", "monitor", "route", %i[out err] => File.join(@dir, "routes.txt"))
    @aux << Process.spawn("ip", "-n", ns(plr), "-ts", "-f", "mpls", "monitor", "route",
                          %i[out err] => File.join(@dir, "labels.txt"))
  end

  # What D received so far, read on from where the last call stopped.
  def received_lines
    @lines ||= []
    @offset ||= 0
    File.open(@received) do |f|
      f.seek(@offset)
      data = f.read
      cut = data.rindex("\n") or return @lines
      data[0..cut].each_line do |l|
        v = l.split.map { Integer(_1, exception: false) }
        @lines << v if v.size == 4 && v.all?
      end
      @offset += cut + 1
    end
    @lines
  end

  # Drops what D received before +time+ (monotonic ns): a run reads only
  # its own, and 4000 a second kept for the whole run filled 9 GB at
  # N = 10000 with the other work on the host (2026-12-03).
  def forget_before(time)
    received_lines.reject! { _1[2] < time }
  end

  # Whether every flow reached D in the last +span+ ns with no datagram
  # missing.
  def flowing?(span)
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
    recent = received_lines.reverse_each.take_while { _1[3] > now - span - 100_000_000 }
    flows.each_index.all? do |k|
      seqs = recent.select { _1[0] == k }.map { _1[1] }.sort
      seqs.size > 2 && seqs.last - seqs.first + 1 == seqs.size &&
        seqs.size > span / 1e9 / FLOW_INTERVAL * 0.8
    end
  end

  # Fails the link S-F as +kind+ says, and returns how to restore it.
  def fail_link(kind)
    case kind
    when "carrier", "bfd-carrier"
      far_end_down("S", "F")
      -> { sh "ip -n #{ns("F")} link set toS up" }
    when "hold", "bfd"
      sh "tc -n #{ns("S")} qdisc add dev toF root netem loss 100%"
      sh "tc -n #{ns("F")} qdisc add dev toS root netem loss 100%"
      lambda do
        sh "tc -n #{ns("S")} qdisc del dev toF root"
        sh "tc -n #{ns("F")} qdisc del dev toS root"
      end
    else raise ArgumentError, kind
    end
  end

  # isisd's route to D on S: through which interface.
  def primary_interface
    r = isisd("S", "show.routes").find { _1["prefix"] == "#{destination}/32" } or return nil
    Array(r["next_hops"]).map { _1["interface"] }.first
  end

  # Whether S has every route, label route and backup, and its route to
  # D goes by F.
  def settled?
    routes = isisd("S", "show.routes")
    labels = isisd("S", "show.labels")
    want = @systems.size - 1 + @extra
    routes.size >= want && labels.size >= want && primary_interface == "toF" &&
      routes.count { _1["backup"] && !_1["backup"]["ecmp"] } >= @extra + 1 &&
      kernel_count >= want
  end

  def kernel_count
    `ip -n #{ns("S")} -f mpls route show`.lines.size
  end

  # The wall times of +name+'s isisd log lines that match +pattern+,
  # after +since+ (a Time).
  def log_times(name, pattern, since)
    File.readlines(File.join(@dir, "#{name}.log")).filter_map do |l|
      next unless l =~ pattern

      t = Time.iso8601(l.split.first) rescue next
      t if t >= since
    end
  end

  # Wall times of route changes in S's kernel after +since+: [first, last, count].
  def monitor_times(file, since)
    times = File.readlines(File.join(@dir, file)).filter_map do |l|
      m = l.match(/^\[(\S+)\]/) or next
      t = Time.iso8601(m[1]) rescue next
      t if t >= since
    end
    times.empty? ? [nil, nil, 0] : [times.min, times.max, times.size]
  end
end

# Every gap of a flow among datagrams sent from half a second before
# +from+, the failure, to +to+ (monotonic ns), where two or more in a row
# were lost: [start ms after the failure, length ms], the length from the
# last datagram before to the first after, less one interval.
def gaps(lines, flow, from, to)
  got = lines.select { |f, _, sent, _| f == flow && sent >= from - 500_000_000 && sent <= to }.sort_by { _1[1] }
  got.each_cons(2).filter_map do |a, b|
    next if b[1] - a[1] < 3

    [((a[2] - from) / 1e6).round, ((b[2] - a[2]) / 1e6 - ConvergenceLab::FLOW_INTERVAL * 1e3).round(1)]
  end
end

def mono = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)

return unless $PROGRAM_NAME == __FILE__

extra = Integer(ARGV[0] || 0)
runs = Integer(ARGV[1] || 5)
kinds = (ARGV[2] || "carrier,hold,bfd,bfd-carrier").split(",")
$stdout.sync = true
summary = Hash.new { |h, k| h[k] = Hash.new { |hh, kk| hh[kk] = [] } }

kinds.group_by { _1.start_with?("bfd") }.each do |bfd, group|
  lab = ConvergenceLab.new("cv#{Process.pid % 1000}", extra: extra, bfd: bfd)
  begin
    t0 = Time.now
    lab.start
    raise "S did not settle\n#{lab.report}" unless lab.wait_for(900) { lab.settled? }

    warn "lab up, extra #{extra}, bfd #{bfd}, #{(Time.now - t0).round(1)} s"
    lab.start_traffic
    sleep 3
    group.each do |kind|
      runs.times do |run|
        sleep 2
        lab.forget_before(mono - 1_000_000_000)
        wall = Time.now
        from = mono
        restore = lab.fail_link(kind)
        moved = lab.wait_for(60) { lab.primary_interface == "toA" }
        # Every flow back, and a second with no loss.
        lab.wait_for(30) { lab.flowing?(1_000_000_000) }
        to = mono
        restore.call
        lines = lab.received_lines
        rel = ->(t) { t && ((t - wall) * 1e3).round }
        down = lab.log_times("S", /toF adjacency with \S+ up -> down/, wall).first
        a_moved = lab.log_times("A", %r{route #{lab.destination}/32 .*changed}, wall).first
        _, r_last, r_count = lab.monitor_times("routes.txt", wall)
        _, l_last, l_count = lab.monitor_times("labels.txt", wall)
        flaps = lab.systems.sum { |n| lab.log_times(n, /adjacency with \S+ up -> down/, wall).size } - 2
        row = { kind: kind, extra: extra, run: run + 1, isisd_moved: moved, other_flaps: flaps, detected_ms: rel.call(down),
                a_moved_ms: rel.call(a_moved), last_ip_route_ms: rel.call(r_last), ip_route_changes: r_count,
                last_label_route_ms: rel.call(l_last), label_route_changes: l_count }
        lab.flows.each_with_index do |(name, *), k|
          g = gaps(lines, k, from, to)
          row[name] = g
          summary[kind][name] << g.sum { _1[1] }.round(1)
        end
        summary[kind]["detected"] << row[:detected_ms]
        summary[kind]["last_label_route"] << row[:last_label_route_ms]
        summary[kind]["a_moved"] << row[:a_moved_ms]
        puts JSON.generate(row)
        raise "S did not come back\n#{lab.report}" unless lab.wait_for(120 + (extra / 20)) { lab.settled? && lab.flooded? }
      end
    end
  ensure
    lab.stop
  end
end

puts "summary, extra #{extra}, ms (min..max over #{runs} runs); a flow's figure is all it lost"
summary.each do |kind, h|
  h.each do |name, v|
    n = v.compact
    puts format("  %-12s %-17s %-15s %s", kind, name, n.empty? ? "-" : "#{n.min}..#{n.max}", v.inspect)
  end
end
