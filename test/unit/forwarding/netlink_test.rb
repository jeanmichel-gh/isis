# frozen_string_literal: true

require_relative "../../test_helper"

# The netlink messages, against hex worked out by hand from the layouts in
# linux/netlink.h and linux/rtnetlink.h, in little-endian order: our own
# arithmetic, not a capture. The socket is a fake that answers as the
# kernel does, so these run without privilege.
class TestForwardingNetlink < Minitest::Test
  # A socket that keeps what it is sent and replies from a queue.
  class FakeSocket
    attr_reader :sent

    def initialize
      @sent = []
      @replies = []
    end

    def queue(*messages)
      @replies << messages.join.b
    end

    def send(message, _flags)
      @sent << message
      yield message if block_given?
      message.bytesize
    end

    def recv(_max)
      @replies.shift || raise("nothing queued")
    end

    def close; end
  end

  def setup
    skip "netlink is host byte order; these expectations are little-endian" unless [1].pack("S") == "\x01\x00"
    @clock = ISIS::Runtime::ManualClock.new
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock))
    @socket = FakeSocket.new
    @nl = ISIS::Forwarding::Netlink.new(log: @log, socket: @socket, interfaces: { "eth0-l1" => "eth0" })
    @nl.define_singleton_method(:ifindex) { |name| { "eth0" => 3, "eth1" => 4 }.fetch(name) }
  end

  def hex(octets) = octets.unpack1("H*")

  def adjacency(circuit, address, address6 = nil)
    ISIS::Spf::Adjacency.new(circuit: circuit, neighbor: "\x00\x00\x00\x00\x00\x02".b, circuit_id: 1,
                             address: address, address6: address6)
  end

  # An acknowledgement: nlmsghdr type NLMSG_ERROR, then the s32 error, then
  # the header of the request. 16 + 4 + 16 = 36.
  def ack(sequence, code = 0)
    [36, 2, 0, sequence, 0].pack("LSSLL") + [code].pack("l") + [0, 0, 0, sequence, 0].pack("LSSLL")
  end

  # nlmsghdr: 44000000 length 68, 1800 RTM_NEWROUTE, 0505 REQUEST | ACK |
  # REPLACE | CREATE, 01000000 sequence 1, 00000000 port.
  # rtmsg: 02 AF_INET, 20 /32, 00 00, fe main, bb RTPROT_ISIS 187, 00
  # universe, 01 unicast, 00000000 flags.
  # Then RTA_TABLE 254, RTA_DST 192.0.2.2, RTA_PRIORITY 20, RTA_OIF 3,
  # RTA_GATEWAY 10.0.12.2, each 0800 type value.
  def test_one_next_hop
    m = @nl.new_message(:ipv4, "192.0.2.2/32", [[3, "10.0.12.2"]])
    assert_equal "44000000" "1800" "0505" "01000000" "00000000" \
                 "022000" "00" "fe" "bb" "00" "01" "00000000" \
                 "08000f00fe000000" "08000100c0000202" "0800060014000000" \
                 "0800040003000000" "080005000a000c02", hex(m)
  end

  # With a source, RTA_PREFSRC (type 7) after RTA_PRIORITY: 0800 0700
  # 0aff000c, 10.255.0.12, as `ip route add ... src 10.255.0.12` sends
  # it. Length 76, eight more than without.
  def test_one_next_hop_with_a_source
    nl = ISIS::Forwarding::Netlink.new(log: @log, socket: nil, source: "10.255.0.12")
    m = nl.new_message(:ipv4, "192.0.2.2/32", [[3, "10.0.12.2"]])
    assert_equal "4c000000" "1800" "0505" "01000000" "00000000" \
                 "022000" "00" "fe" "bb" "00" "01" "00000000" \
                 "08000f00fe000000" "08000100c0000202" "0800060014000000" "080007000aff000c" \
                 "0800040003000000" "080005000a000c02", hex(m)
  end

  # An IPv4 source says nothing of an IPv6 route, which goes as before.
  def test_a_source_is_for_its_own_family
    nl = ISIS::Forwarding::Netlink.new(log: @log, socket: nil, source: "10.255.0.12")
    plain = ISIS::Forwarding::Netlink.new(log: @log, socket: nil)
    assert_equal hex(plain.new_message(:ipv6, "2001:db8::2/128", [[3, "fe80::2"]])),
                 hex(nl.new_message(:ipv6, "2001:db8::2/128", [[3, "fe80::2"]]))
    v6 = ISIS::Forwarding::Netlink.new(log: @log, socket: nil, source: "2001:db8::c")
    assert_includes hex(v6.new_message(:ipv6, "2001:db8::2/128", [[3, "fe80::2"]])),
                    "1400" "0700" "20010db800000000000000000000000c"
  end

  # RTA_MULTIPATH, 2400 0900: 36 octets, two rtnexthops of 16 each, 1000
  # length, 00 flags, 00 hops, ifindex, then RTA_GATEWAY. Length 88.
  def test_several_next_hops
    m = @nl.new_message(:ipv4, "192.0.2.0/24", [[3, "10.0.12.2"], [4, "10.0.13.3"]])
    assert_equal "58000000" "1800" "0505" "01000000" "00000000" \
                 "021800" "00" "fe" "bb" "00" "01" "00000000" \
                 "08000f00fe000000" "08000100c0000200" "0800060014000000" \
                 "24000900" "1000" "00" "00" "03000000" "080005000a000c02" \
                 "1000" "00" "00" "04000000" "080005000a000d03", hex(m)
  end

  # RTM_DELROUTE, 1900, flags 0500 REQUEST | ACK. rtmsg 0a AF_INET6, 80
  # /128, scope ff RT_SCOPE_NOWHERE and type 00, which match any. RTA_DST
  # is 1400 0100 and sixteen octets. Length 64.
  def test_a_withdrawal
    m = @nl.delete_message(:ipv6, "2001:db8::2/128")
    assert_equal "40000000" "1900" "0500" "01000000" "00000000" \
                 "0a8000" "00" "fe" "bb" "ff" "00" "00000000" \
                 "08000f00fe000000" "1400010020010db8000000000000000000000002" "0800060014000000", hex(m)
  end

  # Each message takes the next sequence number, so an ack matches it.
  def test_sequence_numbers_advance
    @nl.delete_message(:ipv4, "192.0.2.2/32")
    assert_equal 2, @nl.delete_message(:ipv4, "192.0.2.2/32").unpack1("@8L")
  end

  def test_apply_installs_through_the_mapped_interface_and_reads_the_ack
    @socket.queue(ack(1))
    route = ISIS::Spf::Route.new("192.0.2.2/32", 11, [adjacency("eth0-l1", "10.0.12.2")])
    assert @nl.apply(ISIS::Forwarding::Operation.new(kind: :install, route: route))
    assert_equal hex(@nl.dup.tap { |n| n.instance_variable_set(:@sequence, 0) }
                        .new_message(:ipv4, "192.0.2.2/32", [[3, "10.0.12.2"]])), hex(@socket.sent.first)
  end

  # An IPv6 route goes through the neighbour's link-local address, and an
  # adjacency with none for the family is left out. RTA_GATEWAY is 1400
  # 0500: twenty octets.
  def test_apply_uses_the_familys_next_hop
    @socket.queue(ack(1))
    route = ISIS::Spf::Route.new("2001:db8::2/128", 11,
                                 [adjacency("eth0", "10.0.12.2", "fe80::2"), adjacency("eth1", "10.0.13.3")])
    assert @nl.apply(ISIS::Forwarding::Operation.new(kind: :replace, route: route))
    gateway = IPAddr.new("fe80::2").hton.unpack1("H*")
    assert_match(/0800040003000000 1400 0500 #{gateway}\z/x, hex(@socket.sent.first))
    refute_match(/24000900/, hex(@socket.sent.first))
  end

  def test_no_next_hop_in_the_family_installs_nothing
    route = ISIS::Spf::Route.new("2001:db8::2/128", 11, [adjacency("eth0", "10.0.12.2")])
    refute @nl.apply(ISIS::Forwarding::Operation.new(kind: :install, route: route))
    assert_empty @socket.sent
  end

  # A refusal is logged with its errno and returns false; nothing raises.
  def test_a_refusal_is_logged_and_counted
    @socket.queue(ack(1, -3))
    route = ISIS::Spf::Route.new("192.0.2.2/32", 11, [adjacency("eth0", "10.0.12.2")])
    refute @nl.apply(ISIS::Forwarding::Operation.new(kind: :withdraw, route: route))
    assert_equal 1, @nl.errors
    assert_match(/ESRCH \(3\)/, @log.events.last.message)
  end

  # A reply for another sequence is not this request's answer.
  def test_an_ack_for_another_request_is_skipped
    @socket.queue(ack(7, -1), ack(1))
    route = ISIS::Spf::Route.new("192.0.2.2/32", 11, [adjacency("eth0", "10.0.12.2")])
    assert @nl.apply(ISIS::Forwarding::Operation.new(kind: :withdraw, route: route))
    assert_equal ISIS::Forwarding::Netlink::RTM_DELROUTE, @socket.sent.first.unpack1("@4S")
  end

  # A dumped route: nlmsghdr type RTM_NEWROUTE, an rtmsg, then attributes.
  def dumped(sequence, prefix, len, protocol, priority, scope: 0, type: 1)
    addr = IPAddr.new(prefix).hton
    body = [2, len, 0, 0, 254, protocol, scope, type, 0].pack("C8L") +
           [8, 1].pack("SS") + addr + [8, 6, priority].pack("SSL")
    [16 + body.bytesize, 24, 2, sequence, 0].pack("LSSLL") + body
  end

  # Flush removes this adapter's routes, its protocol and its priority,
  # and leaves the rest: another protocol, or the other level's priority.
  def test_flush_removes_only_its_own_routes
    done = [20, 3, 2, 1, 0].pack("LSSLL") + [0].pack("l")
    @socket.queue(dumped(1, "192.0.2.2", 32, 187, 20), dumped(1, "192.0.2.3", 32, 186, 20),
                  dumped(1, "192.0.2.4", 32, 187, 21))
    @socket.queue(done)
    @socket.queue(ack(2))
    assert_equal 1, @nl.flush
    assert_equal 2, @socket.sent.size
    assert_equal hex(ISIS::Forwarding::Netlink.new(log: @log, socket: nil).tap { |n| n.instance_variable_set(:@sequence, 1) }
                        .delete_message(:ipv4, "192.0.2.2/32")), hex(@socket.sent.last)
  end

  # The kernel's routes for Redistribution, scope and type included: here a
  # connected subnet, protocol kernel 2, scope link 253.
  def test_routes_reads_the_table
    done = [20, 3, 2, 1, 0].pack("LSSLL") + [0].pack("l")
    @socket.queue(dumped(1, "10.0.12.0", 24, 2, 0, scope: 253), dumped(1, "198.18.7.0", 24, 3, 0, type: 6))
    @socket.queue(done)
    assert_equal [{ family: :ipv4, prefix: "10.0.12.0/24", table: 254, protocol: 2, scope: 253, type: 1, priority: 0 },
                  { family: :ipv4, prefix: "198.18.7.0/24", table: 254, protocol: 3, scope: 0, type: 6, priority: 0 }],
                 @nl.routes
  end

  # --- MPLS. The message bodies (after the 16 octet nlmsghdr) are the ones
  # iproute2 6.19 sent, captured with strace in a network namespace on the
  # lab VM, 2026-11-16, for ifindex 2 and 3 (d0, d1) and 1 (lo):
  #
  #   ip -M route add 100 as 200 via inet 10.0.0.2 dev d0 proto 187
  #
  # Only the header differs: iproute2 asks NLM_F_EXCL, isisd NLM_F_REPLACE.
  # rtmsg: 1c AF_MPLS 28, 14 a 20 bit destination, fe main, bb protocol 187,
  # 00 universe, 01 unicast. RTA_DST 0800 0100 00064100, 100 << 12 with
  # the bottom-of-stack bit 0x100; RTA_NEWDST 0800 1300; RTA_VIA 0a00 1200,
  # the family 0200 (AF_INET, host order) and the address, padded; RTA_OIF.
  RTMSG_MPLS = "1c140000febb000100000000"

  def body(m) = hex(m.byteslice(16..))

  def test_a_label_swap_is_iproute2s
    m = @nl.label_message(100, [[2, :ipv4, "10.0.0.2", 200]])
    assert_equal "1800" "0505", hex(m.byteslice(4, 4))
    assert_equal RTMSG_MPLS + "0800010000064100" "08001300000c8100" "0a00120002000a0000020000" "0800040002000000", body(m)
  end

  # ip -M route add 101 via inet 10.0.0.2 dev d0: a pop, no RTA_NEWDST.
  def test_a_pop_is_iproute2s
    m = @nl.label_message(101, [[2, :ipv4, "10.0.0.2", nil]])
    assert_equal RTMSG_MPLS + "0800010000065100" "0a00120002000a0000020000" "0800040002000000", body(m)
  end

  # ip -M route add 102 dev lo: pop and look the packet up again.
  def test_a_pop_to_lookup_is_iproute2s
    m = @nl.label_message(102, [[1, nil, nil, nil]])
    assert_equal RTMSG_MPLS + "0800010000066100" "0800040001000000", body(m)
  end

  # ip -M route add 103 nexthop as 300 via inet 10.0.0.2 dev d0 nexthop as
  # 301 via inet 10.0.1.2 dev d1: RTA_MULTIPATH 3c00 0900, two rtnexthops
  # of 1c00 each, then their RTA_NEWDST and RTA_VIA.
  def test_a_multipath_label_is_iproute2s
    m = @nl.label_message(103, [[2, :ipv4, "10.0.0.2", 300], [3, :ipv4, "10.0.1.2", 301]])
    assert_equal RTMSG_MPLS + "0800010000067100" "3c000900"                "1c000000" "02000000" "080013000012c100" "0a00120002000a0000020000"                "1c000000" "03000000" "080013000012d100" "0a00120002000a0001020000", body(m)
  end

  # ip -M route del 100 proto 187, the whole message: 2400 length 36,
  # 1900 RTM_DELROUTE, 0500 REQUEST | ACK.
  def test_a_label_withdrawal_is_iproute2s
    assert_equal "24000000" "1900" "0500" "01000000" "00000000" + RTMSG_MPLS + "0800010000064100",
                 hex(@nl.label_delete_message(100))
  end

  # ip route add 192.0.2.4/32 encap mpls 18004 via 10.0.0.2 dev d0: RTA_ENCAP
  # 0c00 1680, type 22 with NLA_F_NESTED, holding MPLS_IPTUNNEL_DST 0800
  # 0100 04654100 (18004 << 12 | 0x100); then RTA_ENCAP_TYPE 0600 1500,
  # 0100 LWTUNNEL_ENCAP_MPLS, padded. iproute2 sends them in that order.
  ENCAP_18004 = "0c001680080001000465410006001500" "01000000"

  def test_an_ip_route_pushes_a_label
    m = @nl.new_message(:ipv4, "192.0.2.4/32", [[3, "10.0.12.2", 18_004]])
    assert_includes body(m), "0800040003000000" "080005000a000c02" + ENCAP_18004
    refute_includes hex(@nl.new_message(:ipv4, "192.0.2.4/32", [[3, "10.0.12.2"]])), "1680"
  end

  # In a multipath route each next hop carries its own, as iproute2 writes
  # nexthop encap mpls 400 via ... nexthop via ...
  def test_a_multipath_ip_route_pushes_per_next_hop
    m = @nl.new_message(:ipv4, "192.0.2.5/32", [[3, "10.0.12.2", 400], [4, "10.0.13.3", nil]])
    assert_includes body(m), "2400" "0000" "03000000" "080005000a000c02" "0c00168008000100" "00190100" "0600150001000000"
    assert_includes body(m), "1000" "0000" "04000000" "080005000a000d03"
  end

  # Two labels, top first: 20004 is 0x4e24, so 04e24000 without S; 22002 is
  # 0x55f2, so 055f2100 with S (0x100). MPLS_IPTUNNEL_DST 0c00 0100 and the
  # eight octets; RTA_ENCAP 1000 1680 around it. As iproute2 writes
  # encap mpls 20004/22002.
  ENCAP_TWO = "10001680" "0c000100" "04e24000" "055f2100" "0600150001000000"

  def test_an_ip_route_pushes_two_labels
    m = @nl.new_message(:ipv4, "192.0.2.2/32", [[3, "10.0.12.2", [20_004, 22_002]]])
    assert_includes body(m), "0800040003000000" "080005000a000c02" + ENCAP_TWO
  end

  # A backup goes at the backup priority, 20 + 100 = 120 (7800 0000), and
  # is withdrawn there, leaving the route at 20 alone.
  def test_a_backup_at_its_own_priority
    @socket.queue(ack(1))
    a = adjacency("eth0-l1", "10.0.12.2")
    op = ISIS::Forwarding::BackupOperation.new(kind: :install, prefix: "192.0.2.2/32", family: :ipv4, adjacency: a,
                                               labels: [20_004, 22_002])
    assert @nl.apply(op)
    sent = hex(@socket.sent.first)
    assert_includes sent, "0800060078000000"
    assert_includes sent, ENCAP_TWO
    @socket.queue(ack(2))
    assert @nl.apply(ISIS::Forwarding::BackupOperation.new(kind: :withdraw, prefix: "192.0.2.2/32", family: :ipv4))
    assert_equal "1900", hex(@socket.sent.last.byteslice(4, 2))
    assert_includes hex(@socket.sent.last), "0800060078000000"
  end

  # A backup with no labels, the neighbour's own prefix past it, is a plain
  # route.
  def test_a_backup_with_no_labels
    m = @nl.new_message(:ipv4, "192.0.2.3/32", [[3, "10.0.12.2", []]], priority: 120)
    refute_includes hex(m), "1680"
  end

  def entry(label, op, hops) = ISIS::Spf::Labels::Entry.new(label, op, :prefix_sid, "192.0.2.4/32", hops)

  # A label operation goes by the next hop's IPv4 address, through the
  # mapped interface; implicit null is a pop.
  def test_apply_installs_a_label
    @socket.queue(ack(1))
    op = ISIS::Forwarding::LabelOperation.new(kind: :install, entry: entry(17_004, :swap, [[adjacency("eth0-l1", "10.0.12.2"), 18_004]]))
    assert @nl.apply(op)
    expected = ISIS::Forwarding::Netlink.new(log: @log, socket: nil).label_message(17_004, [[3, :ipv4, "10.0.12.2", 18_004]])
    assert_equal body(expected), body(@socket.sent.first)
    @socket.queue(ack(2))
    pop = ISIS::Forwarding::LabelOperation.new(kind: :install, entry: entry(17_002, :php, [[adjacency("eth1", "10.0.13.3"), 3]]))
    assert @nl.apply(pop)
    refute_includes hex(@socket.sent.last), "1300", "no RTA_NEWDST"
  end

  # An IP route operation pushes the label its labels map gives the hop.
  def test_apply_pushes_the_routes_label
    @socket.queue(ack(1))
    a = adjacency("eth0-l1", "10.0.12.2")
    route = ISIS::Spf::Route.new("192.0.2.4/32", 30, [a])
    labels = { ["eth0-l1", a.neighbor.b] => 18_004 }
    assert @nl.apply(ISIS::Forwarding::Operation.new(kind: :install, route: route, labels: labels))
    assert_includes hex(@socket.sent.first), ENCAP_18004
  end

  def mpls_dumped(sequence, label, protocol)
    body = [28, 20, 0, 0, 254, protocol, 0, 1, 0].pack("C8L") + [8, 1].pack("SS") + [(label << 12) | 0x100].pack("N")
    [16 + body.bytesize, 24, 2, sequence, 0].pack("LSSLL") + body
  end

  # The kernel's label routes are not IP routes for Redistribution, and
  # flush_labels removes this protocol's, and only them.
  def test_label_routes_in_a_dump
    done = [20, 3, 2, 1, 0].pack("LSSLL") + [0].pack("l")
    @socket.queue(dumped(1, "10.0.12.0", 24, 2, 0, scope: 253), mpls_dumped(1, 17_004, 187))
    @socket.queue(done)
    assert_equal ["10.0.12.0/24"], @nl.routes.map { _1[:prefix] }
    @socket.queue(mpls_dumped(2, 17_004, 187), mpls_dumped(2, 16_003, 186))
    @socket.queue([20, 3, 2, 2, 0].pack("LSSLL") + [0].pack("l"))
    @socket.queue(ack(3))
    assert_equal 1, @nl.flush_labels
    assert_equal "080001000426c100", hex(@socket.sent.last)[-16..], "17004 is 0x426c"
  end

  # --- SRv6 SIDs. The attributes after RTA_TABLE are the ones iproute2
  # 6.19 sent, captured with strace in a network namespace on the lab VM,
  # Linux 7.0, 2026-11-28, with sr0 ifindex 3 and ab ifindex 2:
  #
  #   ip -6 route add fc00:0:1::/128 encap seg6local action End dev sr0 proto 187 metric 21
  #   ip -6 route add fc00:0:1:2::/128 encap seg6local action End.X nh6 fe80::48aa:8eff:fecb:5986 oif ab dev ab proto 187 metric 21
  #   ip -6 route add fc00:0:1:1::/128 encap seg6local action End.DT6 table 254 dev sr0 proto 187 metric 21
  #
  # rtmsg: 0a AF_INET6, 80 /128, fe main, bb 187, 00 universe, 01 unicast.
  # iproute2 sends no RTA_TABLE; isisd sends it first, as for every route.
  # RTA_ENCAP 1680 nests SEG6_LOCAL_ACTION 0100 (End 1, End.X 2, End.DT6
  # 7), then End.DT6's SEG6_LOCAL_TABLE 0300 fe, or End.X's
  # SEG6_LOCAL_NH6 0500 and SEG6_LOCAL_OIF 0700; RTA_ENCAP_TYPE 1500 holds
  # 0700, LWTUNNEL_ENCAP_SEG6_LOCAL; RTA_PRIORITY 21; RTA_OIF.
  RTMSG_SID = "0a800000febb000100000000" "08000f00fe000000"

  def own(sid, behavior, kind, adjacency = nil)
    ISIS::Spf::Srv6::Own.new(sid: sid, behavior: behavior, kind: kind, locator: "main", adjacency: adjacency)
  end

  def sid_netlink
    nl = ISIS::Forwarding::Netlink.new(log: @log, socket: @socket, priority: 21)
    nl.define_singleton_method(:ifindex) { |name| { "sr0" => 3, "ab" => 2 }.fetch(name) }
    nl
  end

  def test_an_end_sid_is_iproute2s
    m = sid_netlink.seg6local_message("fc00:0:1::", "End", 3)
    assert_equal "1800" "0505", hex(m.byteslice(4, 4))
    assert_equal RTMSG_SID + "14000100fc000000000100000000000000000000" "0c001680" "0800010001000000" \
                 "060015000700" "0000" "0800060015000000" "0800040003000000", body(m)
  end

  def test_an_end_dt6_sid_is_iproute2s
    m = sid_netlink.seg6local_message("fc00:0:1:1::", "End.DT6", 3)
    assert_equal RTMSG_SID + "14000100fc000000000100010000000000000000" "14001680" "0800010007000000" "08000300fe000000" \
                 "060015000700" "0000" "0800060015000000" "0800040003000000", body(m)
  end

  def test_an_end_x_sid_is_iproute2s
    m = sid_netlink.seg6local_message("fc00:0:1:2::", "End.X", 2, nh6: "fe80::48aa:8eff:fecb:5986")
    assert_equal RTMSG_SID + "14000100fc000000000100020000000000000000" "28001680" "0800010002000000" \
                 "14000500fe8000000000000048aa8efffecb5986" "0800070002000000" \
                 "060015000700" "0000" "0800060015000000" "0800040002000000", body(m)
  end

  # uSID (docs/design/srv6.md, "Step 9's design"): a uN on its locator's
  # /48 and a uA on its /64, with SEG6_LOCAL_FLAVORS 0b80, nested, after
  # the rest: SEG6_LOCAL_FLV_OPERATION 0100 holding 0x10, NEXT-CSID's bit
  # (1 << 4), then LCBLOCK_BITS 0200 and LCNODE_FN_BITS 0300, a u8 each.
  # iproute2 6.19 sent these encaps, captured with strace on Linux 7.0,
  # 2026-12-01:
  #
  #   ip -6 route add fc00:0:2::/48 encap seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0 proto 187 metric 21
  #   ip -6 route add fc00:0:2:2::/64 encap seg6local action End.X nh6 fe80::1 oif v0 flavors next-csid lblen 32 nflen 32 dev v0 proto 187 metric 21
  #
  # The rtmsg's length octet is 30, /48, and 40, /64.
  def test_a_un_sid_is_iproute2s
    m = sid_netlink.seg6local_message("fc00:0:2::", "End with NEXT-CSID", 3, length: 48, flavor: { lblen: 32, nflen: 16 })
    assert_equal "0a300000febb000100000000" "08000f00fe000000" "14000100fc000000000200000000000000000000" \
                 "28001680" "0800010001000000" "1c000b80" "0800010010000000" "0500020020000000" "0500030010000000" \
                 "060015000700" "0000" "0800060015000000" "0800040003000000", body(m)
  end

  def test_a_ua_sid_is_iproute2s
    m = sid_netlink.seg6local_message("fc00:0:2:2::", "End.X with NEXT-CSID", 2, nh6: "fe80::1", length: 64,
                                                                                flavor: { lblen: 32, nflen: 32 })
    assert_equal "0a400000febb000100000000" "08000f00fe000000" "14000100fc000000000200020000000000000000" \
                 "44001680" "0800010002000000" "14000500fe800000000000000000000000000001" "0800070002000000" \
                 "1c000b80" "0800010010000000" "0500020020000000" "0500030020000000" \
                 "060015000700" "0000" "0800060015000000" "0800040002000000", body(m)
  end

  # apply: End and End.DT6 on the device the operation names, End.X on its
  # adjacency's interface to the neighbour's link-local address; a
  # withdrawal is the /128 at the adapter's priority.
  def test_apply_a_sid
    nl = sid_netlink
    @socket.queue(ack(1))
    assert nl.apply(ISIS::Forwarding::SidOperation.new(kind: :install, sid: own("fc00:0:1::", "End", :end), device: "sr0"))
    assert_equal "0800040003000000", hex(@socket.sent.last)[-16..]
    a = ISIS::Spf::Adjacency.new(circuit: "ab", neighbor: "\x00\x00\x00\x00\x00\x02".b, circuit_id: 1,
                                 address6: "fe80::48aa:8eff:fecb:5986")
    @socket.queue(ack(2))
    assert nl.apply(ISIS::Forwarding::SidOperation.new(kind: :install, sid: own("fc00:0:1:2::", "End.X", :end_x, a),
                                                       device: "sr0"))
    assert_includes hex(@socket.sent.last), "14000500fe8000000000000048aa8efffecb5986"
    @socket.queue(ack(3))
    assert nl.apply(ISIS::Forwarding::SidOperation.new(kind: :withdraw, sid: own("fc00:0:1::", "End", :end), device: "sr0"))
    assert_equal hex(nl.delete_message(:ipv6, "fc00:0:1::/128").byteslice(16..)), hex(@socket.sent.last.byteslice(16..))
  end

  def test_an_end_x_without_an_address_is_not_installed
    a = ISIS::Spf::Adjacency.new(circuit: "ab", neighbor: "\x00\x00\x00\x00\x00\x02".b, circuit_id: 1)
    refute sid_netlink.apply(ISIS::Forwarding::SidOperation.new(kind: :install, sid: own("fc00:0:1:2::", "End.X", :end_x, a),
                                                                device: "sr0"))
    assert_empty @socket.sent
  end

  # --- SRv6 backups and local routes. As above, captured from iproute2
  # 6.19 with strace on Linux 7.0, 2026-11-28, with ac ifindex 3:
  #
  #   ip -6 route add 2001:db8:e::1/128 encap seg6 mode encap.red segs fc00:0:9::1,fc00:0:9::2 dev ac proto 187 metric 121
  #
  # RTA_ENCAP 3400 1680 holds SEG6_IPTUNNEL_SRH 3000 0100: mode 03000000
  # encap.red, then the SRH, 00 next header, 04 Hdr Ext Len (two SIDs),
  # 04 type, 01 Segments Left, 01 Last Entry, 00 flags, 0000 tag, then
  # the SIDs last first. RTA_ENCAP_TYPE 0500, LWTUNNEL_ENCAP_SEG6.
  def test_an_srv6_backup_is_iproute2s
    m = sid_netlink.seg6_message("2001:db8:e::1/128", %w[fc00:0:9::1 fc00:0:9::2], 3, priority: 121)
    assert_equal RTMSG_SID + "1400010020010db8000e00000000000000000001" "34001680" "300001000300000000040401010000" "00" \
                 "fc000000000900000000000000000002" "fc000000000900000000000000000001" \
                 "060015000500" "0000" "0800060079000000" "0800040003000000", body(m)
  end

  #   ip -6 route add local 2001:db8:b::1/128 dev lo table main proto 187 metric 21
  #
  # rtmsg type 02, RTN_LOCAL; RTA_DST, RTA_PRIORITY, RTA_OIF lo (1).
  def test_a_local_route_is_iproute2s
    m = sid_netlink.local_message("2001:db8:b::1", 1)
    assert_equal "0a800000febb000200000000" "08000f00fe000000" "1400010020010db8000b00000000000000000001" \
                 "0800060015000000" "0800040001000000", body(m)
  end

  # An SRv6 backup operation goes out of its adjacency's interface at the
  # backup priority, 21 + 100.
  def test_apply_an_srv6_backup
    nl = sid_netlink
    a = ISIS::Spf::Adjacency.new(circuit: "ab", neighbor: "\x00\x00\x00\x00\x00\x02".b, circuit_id: 1, address6: "fe80::2")
    @socket.queue(ack(1))
    assert nl.apply(ISIS::Forwarding::BackupOperation.new(kind: :install, prefix: "2001:db8:ff::3/128", family: :ipv6,
                                                          adjacency: a, sids: %w[fc00:0:5:2:: fc00:0:3:1::]))
    sent = hex(@socket.sent.last)
    assert_includes sent, "0800060079000000", "priority 121"
    assert_includes sent, "0800040002000000", "out of ab"
    assert_includes sent, "fc000000000300010000000000000000fc000000000500020000000000000000", "the SIDs, last first"
  end
end
