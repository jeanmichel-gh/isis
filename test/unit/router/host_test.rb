# frozen_string_literal: true

require_relative "../../test_helper"
require "tmpdir"

# The Linux host's reads that need no root: an interface's MAC from sysfs
# and its link-local addresses from /proc/net/if_inet6, here from files
# laid out as the kernel lays them out.
class TestRouterHost < Minitest::Test
  def setup
    @dir = Dir.mktmpdir
    FileUtils.mkdir_p(File.join(@dir, "net", "eth1"))
    File.write(File.join(@dir, "net", "eth1", "address"), "02:00:00:00:00:01\n")
    File.write(File.join(@dir, "net", "eth1", "mtu"), "1500\n")
    # address, index, prefix length, scope, flags, name; scope 20 is link.
    File.write(File.join(@dir, "if_inet6"), <<~INET6)
      fe800000000000000000000000000001 03 40 20 80     eth1
      20010db8000000000000000000000001 03 40 00 80     eth1
      fe800000000000000000000000000002 04 40 20 80     eth2
    INET6
    @host = ISIS::Router::Host.new(log: nil, sysfs: File.join(@dir, "net"), if_inet6: File.join(@dir, "if_inet6"))
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def test_mac
    assert_equal "02:00:00:00:00:01", @host.mac("eth1")
  end

  # The link's MTU, for the hellos' dataLinkBlocksize (RFC 1142 8.2.3 c,
  # 8.4.1); nil where sysfs has none.
  def test_mtu
    assert_equal 1500, @host.mtu("eth1")
    assert_nil @host.mtu("eth9")
  end

  def test_link_local_is_scope_20_on_that_interface
    assert_equal ["fe80::1"], @host.link_local("eth1")
  end

  def test_no_if_inet6_means_no_ipv6
    host = ISIS::Router::Host.new(log: nil, if_inet6: File.join(@dir, "none"))
    assert_equal [], host.link_local("eth1")
  end

  def test_forwarding_priority_by_level
    assert_equal [21, 22], [1, 2].map { |l| @host.forwarding(l).priority }
  end

  # MPLS: net.mpls.conf.IF.input set to 1 for each interface the kernel
  # has, when net.mpls.platform_labels reaches the highest label.
  def mpls_host
    root = File.join(@dir, "mpls")
    FileUtils.mkdir_p(File.join(root, "conf", "eth1"))
    File.write(File.join(root, "conf", "eth1", "input"), "0\n")
    File.write(File.join(root, "platform_labels"), "100000\n")
    [ISIS::Router::Host.new(log: nil, proc_mpls: root), root]
  end

  def test_mpls_input_is_set
    host, root = mpls_host
    assert_nil host.mpls(%w[eth1 eth9], highest: 24_999)
    assert_equal "1\n", File.read(File.join(root, "conf", "eth1", "input"))
  end

  def test_mpls_says_why_not
    host, root = mpls_host
    assert_match(/platform_labels is 100000, and labels go up to 100000/, host.mpls(%w[eth1], highest: 100_000))
    assert_equal "0\n", File.read(File.join(root, "conf", "eth1", "input")), "nothing set"
    none = ISIS::Router::Host.new(log: nil, proc_mpls: File.join(@dir, "none"))
    assert_match(/mpls_router module/, none.mpls(%w[eth1], highest: 10))
  end

  # The SRv6 dummy: there and up (IFF_UP, 0x1, in sysfs's flags; a dummy
  # read 0x83 on Linux 7.0), or why not.
  def test_srv6_dummy
    dir = File.join(@dir, "net", "sr0")
    assert_match(/sr0 does not exist; make it with `ip link add sr0 type dummy`/, @host.srv6("sr0"))
    FileUtils.mkdir_p(dir)
    File.write(File.join(dir, "flags"), "0x82\n")
    assert_equal "the SRv6 interface sr0 is down", @host.srv6("sr0")
    File.write(File.join(dir, "flags"), "0x83\n")
    assert_nil @host.srv6("sr0")
  end

  # The global addresses, scope 0, whatever the interface.
  def test_addresses6
    assert_equal ["2001:db8::1"], @host.addresses6
  end
end
