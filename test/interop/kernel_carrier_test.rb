# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/topology_lab"
require "time"

# Carrier loss in the Linux kernel, as isisd sees it (Link::Carrier,
# docs/ti-lfa.md, "Convergence"), in network namespaces:
#
# - what a raw socket says when a link goes: nothing when the far end
#   goes, ENETDOWN only when this end does, which is why the transport's
#   errors cannot be what tells isisd;
# - the fault catalog's ti_lfa_pq_node with isisd everywhere and S
#   installing its routes, hellos held 10 s: F's end of S-F goes down,
#   and S's adjacency to F must go Down on carrier, well inside the hold
#   time, and S's label route to D move to A with it, then come back
#   when carrier does.
#
#   sudo env "PATH=$PATH" ISIS_FRR=1 rake interop
#
# Root, iproute2, FRR's paths as FrrLab checks them (TopologyLab needs
# them), and the MPLS modules. Runs only with ISIS_FRR=1.
class TestKernelCarrier < Minitest::Test
  # S's isisd drops F on the next turn of its loop, at most 50 ms after
  # the kernel's event, and rewrites its routes in 2 to 55 ms
  # (docs/ti-lfa.md); a loaded host is slower. A second against a hold
  # time of 10.
  DETECTED_WITHIN = 1.0
  MOVED_WITHIN = 2.0

  def setup
    ok, why = FrrLab.available?
    unless ok && File.read("/proc/modules").include?("mpls_iptunnel")
      why ||= "needs the MPLS modules: sudo modprobe mpls_router mpls_iptunnel"
      flunk "FRR interop asked for and cannot run: #{why}" if ENV["ISIS_FRR"] == "1"
      skip why
    end
  end

  def teardown
    @lab&.stop
    @ns&.each { system("ip netns del #{_1} 2>/dev/null") }
  end

  def sh(cmd)
    out, err, status = Open3.capture3(cmd)
    raise "#{cmd}: #{err}" unless status.success?

    out
  end

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # A frame sent on a raw socket (datalink-socket, as isisd sends) in a,
  # with b's end of the veth down, then a's own: what each answers.
  def test_a_raw_socket_says_enetdown_only_for_its_own_end
    @ns = %W[ikc#{Process.pid}a ikc#{Process.pid}b]
    a, b = @ns
    @ns.each { sh("ip netns add #{_1}") }
    sh("ip link add v netns #{a} type veth peer name v netns #{b}")
    @ns.each { sh("ip -n #{_1} link set v up") }
    script = <<~RUBY
      require "isis4r"
      def try(s)
        f = Datalink::Frame.ieee_802_3(dst: Datalink::MAC.new("09:00:2b:00:00:05"), src: Datalink::MAC.new("02:00:00:00:00:01"), payload: "x" * 46)
        s.send(f)
        "sent"
      rescue SystemCallError => e
        e.class.name
      end
      s = Datalink::Socket.new("v", recv_timeout: 0.01).open
      puts try(s)
      system("ip -n #{b} link set v down") or raise
      sleep 0.2
      puts `ip link show v`[/NO-CARRIER/].to_s, try(s)
      system("ip link set v down") or raise
      puts try(s)
    RUBY
    out, err, status = Open3.capture3({ "RUBYLIB" => $LOAD_PATH.join(":") }, "ip", "netns", "exec", a,
                                      RbConfig.ruby, "-e", script)
    assert status.success?, err
    assert_equal ["sent", "NO-CARRIER", "sent", "Errno::ENETDOWN"], out.lines.map(&:chomp)
  end

  def label_route(lab, label) = sh("ip -n #{lab.ns("S")} -f mpls route show #{label}")

  def log_line(lab, pattern) = File.readlines(File.join(lab.dir, "S.log")).find { _1.match?(pattern) }

  def test_carrier_loss_takes_the_adjacency_down_and_moves_the_label_route
    @lab = TopologyLab.new("ikc#{Process.pid % 1000}", :ti_lfa_pq_node, forwarding: true).start
    @lab.settled_repair
    label = @lab.srgb("S") + @lab.number("D")
    assert @lab.wait_for(30) { label_route(@lab, label).include?("dev toF") }, label_route(@lab, label)

    wall = Time.now
    from = now
    @lab.far_end_down("S", "F")
    moved = nil
    until now - from > 15
      route = label_route(@lab, label)
      break moved = now - from if route.include?("dev toA")

      sleep 0.005
    end
    down = log_line(@lab, /toF adjacency with \S+ up -> down: carrier lost on toF/)
    assert down, "S's adjacency to F did not go down on carrier\n#{@lab.report}"
    detected = Time.iso8601(down.split.first) - wall
    warn format("carrier: S's adjacency down %.0f ms after the failure, label route on toA at %.0f ms",
                detected * 1e3, moved.to_f * 1e3)
    assert_operator detected, :<, DETECTED_WITHIN, "detected #{detected} s after the failure; the hold time is 10 s"
    assert moved, "S's label route to D never moved to A: #{label_route(@lab, label)}"
    assert_operator moved, :<, MOVED_WITHIN

    sh("ip -n #{@lab.ns("F")} link set toS up")
    assert @lab.wait_for(30) { label_route(@lab, label).include?("dev toF") },
           "S's label route to D did not come back to F: #{label_route(@lab, label)}"
    assert log_line(@lab, /toF carrier back/)
  end
end
