# frozen_string_literal: true

require_relative "../../test_helper"
require "socket"

# Link::Carrier reads the kernel's link messages. Here they come from a
# datagram socket pair, packed as linux/rtnetlink.h lays them out, so the
# parsing and the change tracking run with no kernel.
class TestLinkCarrier < Minitest::Test
  UP_RUNNING = 0x1 | 0x40 | 0x10000 # IFF_UP, IFF_RUNNING, IFF_LOWER_UP
  UP_ONLY = 0x1                     # up, NO-CARRIER as iproute2 prints it

  def setup
    @ours, @kernel = UNIXSocket.pair(:DGRAM)
    @carrier = ISIS::Link::Carrier.new(socket: @ours)
  end

  def teardown
    @ours.close unless @ours.closed?
    @kernel.close
  end

  # nlmsghdr, ifinfomsg and an IFLA_IFNAME attribute (type 3), NUL
  # terminated and padded to four octets.
  def link(name, flags, type: ISIS::Link::Carrier::RTM_NEWLINK, index: 2)
    value = "#{name}\0".b
    attr = [4 + value.bytesize, 3].pack("SS") + value
    attr += "\0" * (-attr.bytesize % 4)
    body = [0, 0, 1, index, flags, 0].pack("CCSlLL") + attr
    [16 + body.bytesize, type, 0, 0, 0].pack("LSSLL") + body
  end

  def done = [20, ISIS::Link::Carrier::NLMSG_DONE, 2, 1, 0, 0].pack("LSSLLl")

  def test_parse_reads_name_and_state
    data = link("eth1", UP_RUNNING) + link("eth2", UP_ONLY) + link("eth3", UP_RUNNING, type: 17) + done
    assert_equal [["eth1", true], ["eth2", false], ["eth3", false], [:done]], ISIS::Link::Carrier.parse(data)
  end

  # The 16 octet nlmsghdr and the 16 octet ifinfomsg of a RTM_GETLINK
  # dump request: type 18, flags NLM_F_REQUEST | NLM_F_DUMP, 0x301.
  def test_watch_asks_for_a_dump_and_answers_each_state
    @kernel.send(link("eth1", UP_RUNNING) + link("eth2", UP_ONLY) + link("lo", UP_RUNNING) + done, 0)
    assert_equal({ "eth1" => true, "eth2" => false, "eth9" => nil }, @carrier.watch(%w[eth1 eth2 eth9]))
    request = @kernel.recv(100)
    assert_equal "20000000" "1200" "0103", request.unpack1("H*")[0, 16]
    assert_equal 32, request.bytesize
  end

  def test_poll_answers_changes_only
    @kernel.send(link("eth1", UP_RUNNING) + link("eth2", UP_RUNNING) + done, 0)
    @carrier.watch(%w[eth1 eth2])
    assert_empty @carrier.poll
    @kernel.send(link("eth1", UP_ONLY), 0)
    @kernel.send(link("eth1", UP_ONLY) + link("eth2", UP_RUNNING) + link("eth5", UP_ONLY), 0)
    assert_equal [["eth1", false]], @carrier.poll
    refute @carrier.up?("eth1")
    @kernel.send(link("eth1", UP_RUNNING), 0)
    @kernel.send(link("eth2", 0, type: ISIS::Link::Carrier::RTM_DELLINK), 0)
    assert_equal [["eth1", true], ["eth2", false]], @carrier.poll
  end
end
