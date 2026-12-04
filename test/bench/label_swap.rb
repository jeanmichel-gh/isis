# frozen_string_literal: true

# What step 2c of TI-LFA would take in the kernel (routescope
# docs/design/ti-lfa.md): N label routes moved from the primary next hop
# to their repair, one request at a time as isisd sends them today
# (Forwarding::Netlink#request, each waiting for its acknowledgement),
# and in one batch; and N IP routes moved, one replace at a time, against
# one nexthop object deleted so that each falls to its backup.
# docs/ti-lfa.md, "Convergence", has the results.
#
# A network namespace with two links, prim (the primary) and rep (the
# repair), each a veth to a second namespace so it has carrier. Root,
# iproute2, the MPLS modules:
#
#   sudo env "PATH=$PATH" ruby -Ilib test/bench/label_swap.rb [counts] [runs]
#
# counts is a comma list, 10,1000,10000 by default; runs 5.

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
require "isis4r"
require "socket"
require "tmpdir"
require "rbconfig"

NS = ENV.fetch("LSB_NS", "lsb#{Process.pid % 1000}")
PEER = "#{NS}-p"
RTM_DELNEXTHOP = 105
NHA_ID = 1

def sh(cmd) = system(cmd) || raise("failed: #{cmd}")
def mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)
def ms(t) = (t * 1e3).round(1)

def setup
  [NS, PEER].each { sh "ip netns add #{_1}" }
  { "prim" => 1, "rep" => 2 }.each do |dev, k|
    sh "ip link add #{dev} netns #{NS} type veth peer name #{dev} netns #{PEER}"
    sh "ip -n #{NS} addr add 10.2.#{k}.1/24 dev #{dev}"
    sh "ip -n #{PEER} addr add 10.2.#{k}.2/24 dev #{dev}"
    sh "ip -n #{NS} link set #{dev} up"
    sh "ip -n #{PEER} link set #{dev} up"
  end
  sh "ip netns exec #{NS} sysctl -qw net.mpls.platform_labels=200000"
end

def teardown = [NS, PEER].each { system("ip netns del #{_1} 2>/dev/null") }

LOG = Struct.new(:x) { def debug(*) = nil; def warn(m) = Kernel.warn(m); def info(*) = nil }.new

def ifindex(dev) = Integer(`ip -n #{NS} -j link show #{dev}`[/"ifindex":(\d+)/, 1])

# The label route of index +i+ toward a, swapping, or toward b, pushing a
# repair of two labels.
def label_hops(i, side, ifs)
  side == :a ? [[ifs["prim"], :ipv4, "10.2.1.2", 200_000 + i]] : [[ifs["rep"], :ipv4, "10.2.2.2", [30_005, 400_000 + i]]]
end

def prefix(i) = "10.100.#{i / 256}.#{i % 256}/32"

# Today: one message, one acknowledgement, N times.
def one_by_one(nl, messages)
  t = mono
  messages.each { |m| nl.send(:request, m, "bench") || raise("refused") }
  mono - t
end

# A batch: every message without NLM_F_ACK but the last, written in as
# few sends as fit 64 KB each; then the last one's acknowledgement. The
# kernel reports an error for any message that fails, ack or not.
def batched(nl, messages)
  msgs = messages.map(&:dup)
  msgs[0..-2].each { |m| m[6, 2] = [m.unpack1("@6S") & ~ISIS::Forwarding::Netlink::NLM_F_ACK].pack("S") }
  t = mono
  buf = +"".b
  msgs.each do |m|
    if buf.bytesize + m.bytesize > 65_536
      nl.send(:socket).send(buf, 0)
      buf = +"".b
    end
    buf << m
  end
  last = msgs.last
  buf = buf.byteslice(0, buf.bytesize - last.bytesize)
  nl.send(:socket).send(buf, 0) unless buf.empty?
  nl.send(:request, last, "bench") || raise("refused")
  mono - t
end

def delete_nexthop(nl, id)
  body = [0, 0, 0, 0, 0].pack("CCCCL") + [8, NHA_ID, id].pack("SSL")
  m = [16 + body.bytesize, RTM_DELNEXTHOP, 0x5, 900_000 + id, 0].pack("LSSLL").b + body
  t = mono
  nl.send(:request, m, "nexthop del") || raise("refused")
  mono - t
end

counts = (ARGV[0] || "10,1000,10000").split(",").map { Integer(_1) }
runs = Integer(ARGV[1] || 5)
$stdout.sync = true

# Outside: make the namespaces and run this again inside the first.
unless ENV["LSB_NS"]
  teardown
  setup
  begin
    system({ "LSB_NS" => NS }, "ip", "netns", "exec", NS, RbConfig.ruby, *$LOAD_PATH.flat_map { ["-I", _1] }, __FILE__,
           *ARGV, exception: true)
  ensure
    teardown
  end
  exit
end

def labels_on_b = `ip -n #{NS} -M route show`.lines.count { _1.include?("dev rep") }

ifs = { "prim" => ifindex("prim"), "rep" => ifindex("rep") }
results = Hash.new { |h, k| h[k] = [] }
dir = Dir.mktmpdir("lsb")
nl = ISIS::Forwarding::Netlink.new(log: LOG)
nl.send(:socket).setsockopt(Socket::SOL_SOCKET, 33, 8 << 20) # SO_RCVBUFFORCE
nl.send(:socket).setsockopt(Socket::SOL_SOCKET, 32, 8 << 20) # SO_SNDBUFFORCE
counts.each do |n|
  to = ->(side) { (0...n).map { |i| nl.label_message(100_000 + i, label_hops(i, side, ifs)) } }
  one_by_one(nl, to.(:a))
  runs.times do
    results[[n, "labels, one by one"]] << ms(one_by_one(nl, to.(:b)))
    one_by_one(nl, to.(:a))
    results[[n, "labels, batched"]] << ms(batched(nl, to.(:b)))
    raise "batched: #{labels_on_b} of #{n} label routes on rep" unless labels_on_b == n

    one_by_one(nl, to.(:a))
  end

  # IP routes: primary at 21 toward prim, backup at 121 toward rep.
  ip = lambda do |side, priority|
    (0...n).map do |i|
      hop = side == :a ? [ifs["prim"], "10.2.1.2", 200_000 + i] : [ifs["rep"], "10.2.2.2", [30_005, 400_000 + i]]
      nl.new_message(:ipv4, prefix(i), [hop], priority: priority)
    end
  end
  batched(nl, ip.(:b, 121))
  runs.times do
    batched(nl, ip.(:a, 21))
    results[[n, "IP, one by one"]] << ms(one_by_one(nl, ip.(:b, 21)))
    # On a nexthop object: each primary route names it, and deleting it
    # takes them all out, leaving each backup.
    file = File.join(dir, "batch")
    File.write(file, "nexthop replace id 1 via 10.2.1.2 dev prim\n" +
                     (0...n).map { "route replace #{prefix(_1)} nhid 1 proto 187 metric 21\n" }.join)
    sh "ip -n #{NS} -batch #{file}"
    results[[n, "IP, nexthop object deleted"]] << ms(delete_nexthop(nl, 1))
    got = `ip -n #{NS} route get #{prefix(n - 1).split("/").first}`
    raise "no backup after the delete: #{got}" unless got.include?("dev rep")
  end
  batched(nl, (0...n).map { nl.delete_message(:ipv4, prefix(_1), priority: 121) })
  batched(nl, (0...n).map { nl.label_delete_message(100_000 + _1) })
end
puts "ms, min..max of #{runs} runs, Linux #{`uname -r`.strip}"
results.each { |(n, what), v| puts format("  %6d  %-28s %s  %s", n, what, "#{v.min}..#{v.max}", v.inspect) }
