# frozen_string_literal: true

require_relative "../test_helper"
require "yaml"
require "ipaddr"

# The isis4r-srv6 lab (routescope/labs/isis4r-srv6), from its own files:
# each link's metric at each end, the locators, the start order, and the
# SID lists the hosts and the scenarios name. From them, the P and Q of
# the two repairs its scenarios read, by RFC 9855's P-space and Q-space,
# so a change to a file that moves one fails here before it fails in the
# lab. The SID functions come from the start order, which only the lab
# shows; ABOUT.md says what it measured.
class TestIsis4rSrv6Lab < Minitest::Test
  LAB = File.expand_path("../../routescope/labs/isis4r-srv6", __dir__)
  ISISD = %w[r1 r2 r3 r4 r5 r6].freeze
  FRR = %w[f1 f2].freeze
  NUMBER = { "f1" => 7, "f2" => 8, "s1" => 9 }.merge(ISISD.to_h { [_1, _1[1].to_i] }).freeze

  def self.clab = YAML.load_file(File.join(LAB, "isis4r-srv6.clab.yml"))
  def self.isisd(name) = YAML.load_file(File.join(LAB, name, "isisd.yml"))
  def self.sim = YAML.load_file(File.join(LAB, "s1", "sim.yml"))
  def self.frr(name) = File.read(File.join(LAB, name, "frr.conf"))

  # The metric node sends on its interface.
  def self.metric(node, iface)
    case node
    when "f1", "f2" then frr(node)[/^interface #{iface}\n(.*?)^exit/m, 1][/isis metric (\d+)/, 1].to_i
    when "s1" then sim.dig("simulator", "interfaces").find { _1["name"] == iface }.fetch("metric")
    else isisd(node).fetch("interfaces").find { _1["name"] == iface }.fetch("metric")
    end
  end

  # [a, b] => the metric a sends toward b, for every IS-IS link.
  def self.read_links
    clab.dig("topology", "links").map { |l| l.fetch("endpoints").map { _1.split(":") } }
        .reject { |ends| ends.any? { |n, _| n.start_with?("h") } }
        .flat_map { _1.permutation.to_a }
        .to_h { |(a, ifa), (b, _)| [[a, b], metric(a, ifa)] }
  end

  LINKS = read_links

  # Shortest distances from +from+, over the links less +down+, [a, b]
  # either way. Directed: a link costs what its sending end says.
  def distances(from, down: nil)
    dist = { from => 0 }
    todo = [from]
    until todo.empty?
      node = todo.min_by { dist[_1] }
      todo.delete(node)
      LINKS.each do |(a, b), m|
        next unless a == node
        next if down && [a, b].sort == down.sort
        next if dist.key?(b) && dist[b] <= dist[a] + m

        dist[b] = dist[a] + m
        todo << b
      end
    end
    dist
  end

  def nodes = LINKS.keys.flatten.uniq

  # RFC 9855 5.3: the PLR's P-space for the link [plr, n], those it reaches
  # as cheaply without the link; the destination's Q-space, those that
  # reach it as cheaply without the link.
  def p_space(plr, n) = nodes.select { |x| x != plr && distances(plr, down: [plr, n])[x] == distances(plr)[x] }

  def q_space(dest, plr, n)
    nodes.select { |x| x != dest && distances(x, down: [plr, n])[dest] == distances(x)[dest] }
  end

  def test_two_links_cost_1000_one_way_only
    one_way = LINKS.select { |_, m| m != 10 }
    assert_equal({ %w[f1 r6] => 1_000, %w[f2 r4] => 1_000 }, one_way)
    assert_equal 10, LINKS.fetch(%w[r6 f1])
    assert_equal 10, LINKS.fetch(%w[r4 f2])
  end

  # failover's and repairs' link cases: r1 without r2, P f1 and Q r6, the
  # two adjacent; r3 without r2, P f2 and Q r4.
  def test_frr_is_p_and_isisd_is_q
    assert_equal %w[f1], p_space("r1", "r2")
    assert_includes q_space("r3", "r1", "r2"), "r6"
    refute_includes q_space("r3", "r1", "r2"), "f1"
    assert_equal %w[f2], p_space("r3", "r2")
    assert_includes q_space("r2", "r3", "r2"), "r4"
    refute_includes q_space("r2", "r3", "r2"), "f2"
    # After the failure, r1 reaches r3 through f1 at 1040.
    assert_equal 1_040, distances("r1", down: %w[r1 r2])["r3"]
  end

  def test_the_locators
    ISISD.each do |n|
      c = self.class.isisd(n)
      assert_equal ["fc00:0:#{NUMBER[n]}::/48"], c.dig("srv6", "locators").map { _1["prefix"] }, n
      assert_equal ["2001:db8:ff::#{NUMBER[n]}/128"], c["ipv6_prefixes"].map { _1["prefix"] }.grep(/ff::/), n
      assert c.fetch("interfaces").all? { _1["ti_lfa"] == "node" }, n
    end
    FRR.each do |n|
      assert_includes self.class.frr(n), "prefix fc00:0:#{NUMBER[n]}::/48 block-len 32 node-len 16 func-bits 16"
    end
    assert_includes self.class.frr("f2"), "behavior usid"
    refute_includes self.class.frr("f1"), "behavior usid"
    assert_equal ["fc00:0:9::/48"], self.class.sim.dig("simulator", "srv6", "locators").map { _1["prefix"] }
  end

  # The End.X functions follow when each adjacency comes up, so the
  # nodes start in turn (ABOUT.md), and r6 has one End.X only.
  def test_the_start_order
    sleeps = self.class.clab.dig("topology", "nodes").to_h do |n, spec|
      [n, spec["cmd"].to_s[/sleep (\d+); exec/, 1].to_i]
    end
    assert_equal({ "r4" => 0, "r5" => 8, "r6" => 16, "s1" => 16, "r2" => 24, "r1" => 32, "r3" => 32 },
                 sleeps.slice("r4", "r5", "r6", "s1", "r2", "r1", "r3"))
    r6 = self.class.isisd("r6").fetch("interfaces")
    assert_equal [true, false], r6.map { _1.fetch("end_x", true) }
  end

  # Every SID the hosts send to, and every one a scenario names, is in a
  # locator of the lab.
  def test_every_sid_is_in_a_locator
    locators = NUMBER.values.map { IPAddr.new("fc00:0:#{_1.to_s(16)}::/48") } + [IPAddr.new("fc00:0:202::/48")]
    hosts = self.class.clab.dig("topology", "nodes").values_at("h1", "h2").flat_map { _1["exec"] }.grep(/segs/)
    assert_equal 2, hosts.size
    sids = hosts.flat_map { _1[/segs (\S+)/, 1].split(",") }
    sids += Dir[File.join(LAB, "scenarios", "*.yml")].flat_map { File.read(_1).scan(/'(fc00:[0-9a-f:]+::)'/).flatten }
    assert_operator sids.size, :>, 20
    sids.each { |s| assert(locators.any? { _1.include?(IPAddr.new(s)) }, s) }
  end

  def test_the_hosts_lists
    exec = ->(h) { self.class.clab.dig("topology", "nodes", h, "exec").grep(/segs/).first[/segs (\S+)/, 1].split(",") }
    assert_equal %w[fc00:0:7:: fc00:0:6:2:: fc00:0:3:1::], exec["h1"]
    assert_equal %w[fc00:0:4:: fc00:0:7:2:: fc00:0:1:1::], exec["h2"]
  end
end
