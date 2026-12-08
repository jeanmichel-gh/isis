# frozen_string_literal: true

require_relative "../../test_helper"

# ISIS::Srv6::Local, this system's SRv6 (docs/design/srv6.md, step 2):
# the srv6 block checked, the SIDs allocated from the locator, and a
# locator propagated between levels.
class TestSrv6Local < Minitest::Test
  STRUCTURE = { block: 32, node: 16, function: 16, argument: 0 }.freeze

  def config(locators: [{ name: "main", prefix: "fc00:0:1::/48", structure: STRUCTURE }], **more)
    { locators: locators }.merge(more)
  end

  def local(srv6 = config, ipv6: true, router_id: "10.255.0.1", ipv6_prefixes: [], no_end_x: [], algorithms: [])
    ISIS::Srv6::Local.from_config(srv6, ipv6: ipv6, router_id: router_id, prefixes: [], ipv6_prefixes: ipv6_prefixes,
                                        no_end_x: no_end_x, algorithms: algorithms)
  end

  def refused(pattern, srv6 = config, **opts)
    e = assert_raises(ArgumentError) { local(srv6, **opts) }
    assert_match pattern, e.message
  end

  def test_absent_is_off
    assert_nil local(nil)
  end

  # End is function 0, End.DT6 1, End.X from 2, each with the locator
  # in front: fc00:0:1:: , fc00:0:1:1:: , fc00:0:1:2:: .
  def test_functions
    s = local
    assert_equal ["sr0", true], [s.interface, s.decap]
    x = s.end_x_sids("eth1", "\x00\x00\x00\x00\x00\x02".b)
    assert_equal "fc00:0:1:2::", x.first[:end_x_sid][:sid]
    assert_equal "fc00:0:1:2::", s.end_x_sids("eth1", "\x00\x00\x00\x00\x00\x02".b).first[:end_x_sid][:sid], "the same"
    assert_equal "fc00:0:1:3::", s.end_x_sids("eth2", "\x00\x00\x00\x00\x00\x03".b).first[:end_x_sid][:sid]
    assert_equal [%w[fc00:0:1:: End], %w[fc00:0:1:1:: End.DT6], %w[fc00:0:1:2:: End.X], %w[fc00:0:1:3:: End.X]],
                 s.sids.map { _1.values_at(:sid, :behavior) }
  end

  # TLV 27's entry: metric 0, algorithm 0, Prefix Attribute Flags with
  # none set, the End SID and the End.DT6 SID, each with its structure.
  def test_locator_entry
    e = local.locator_entries.first
    assert_equal({ locator: "fc00:0:1::/48", metric: 0, algorithm: 0,
                   subtlvs: [{ prefix_attribute_flags: {} },
                             { end_sid: { behavior: "End", sid: "fc00:0:1::", subtlvs: [{ sid_structure: STRUCTURE }] } },
                             { end_sid: { behavior: "End.DT6", sid: "fc00:0:1:1::", subtlvs: [{ sid_structure: STRUCTURE }] } }] },
                 e.to_hash)
    assert_equal 1, local(config(decap: false)).locator_entries.first.subtlvs_of(ISIS::SubTlv::Srv6EndSid).size
    assert_equal [{ prefix: "fc00:0:1::/48", metric: 0, subtlvs: [{ prefix_attribute_flags: {} }] }], local.locator_prefixes
  end

  # Structure 40/24/8/0 on a /64: the function is the eight bits after
  # the locator.
  def test_another_structure
    s = local(config(locators: [{ prefix: "2001:db8:0:1::/64", structure: { block: 40, node: 24, function: 8 } }]))
    assert_equal "2001:db8:0:1:200::", s.end_x_sids("e", "x").first[:end_x_sid][:sid]
    assert_equal "locator0", s.locators.first.name
  end

  # docs/design/endx-numbering.md: a point to point link's function is
  # reserved in configured order, whatever order its adjacency comes Up.
  N2 = "\x00\x00\x00\x00\x00\x02".b
  N3 = "\x00\x00\x00\x00\x00\x03".b
  N4 = "\x00\x00\x00\x00\x00\x04".b

  def reserved(links, srv6 = config, log: nil)
    ISIS::Srv6::Local.from_config(srv6, ipv6: true, router_id: "10.255.0.1", prefixes: [], links: links, log: log)
  end

  def end_x(s, circuit, key) = s.end_x_sids(circuit, key).first[:end_x_sid]

  def test_reserved_in_configured_order
    s = reserved([["eth1", nil], ["eth2", nil]])
    assert_equal({ "eth1" => 2, "eth2" => 3 }, s.link_functions)
    assert_equal "fc00:0:1:3::", end_x(s, "eth2", N3)[:sid], "eth2 Up first still takes 3"
    assert_equal "fc00:0:1:2::", end_x(s, "eth1", N2)[:sid]
    assert_nil end_x(s, "eth1", N2)[:flags], "P clear on an automatic one"
    assert_equal [["fc00:0:1:2::", ["eth1", N2]], ["fc00:0:1:3::", ["eth2", N3]]],
                 s.sids.select { _1[:kind] == :end_x }.map { _1.values_at(:sid, :adjacency) }
  end

  # Every up order of three links, and a restart (a new Local), give the
  # same SIDs.
  def test_every_up_order_the_same
    links = [["a", nil], ["b", 7], ["c", nil]]
    keys = { "a" => N2, "b" => N3, "c" => N4 }
    want = { "a" => "fc00:0:1:2::", "b" => "fc00:0:1:7::", "c" => "fc00:0:1:3::" }
    keys.keys.permutation.each do |order|
      s = reserved(links)
      assert_equal want, order.to_h { [_1, end_x(s, _1, keys[_1])[:sid]] }, order.inspect
    end
  end

  # A pin is taken first, carries P (RFC 9352 section 8.1), and the others
  # fill from 2 around it.
  def test_a_pin
    s = reserved([["eth1", nil], ["eth2", 2], ["eth3", nil]])
    assert_equal({ "eth1" => 3, "eth2" => 2, "eth3" => 4 }, s.link_functions)
    assert_equal({ sid: "fc00:0:1:2::", flags: %w[P] }, end_x(s, "eth2", N3).slice(:sid, :flags))
    sub = ISIS::SubTlv::Srv6EndXSid.new(s.end_x_sids("eth2", N3).first[:end_x_sid])
    assert_equal %w[P], sub.flag_letters
  end

  def test_pins_refused
    e = assert_raises(ArgumentError) { reserved([["eth1", 5], ["eth2", 5]]) }
    assert_match(/interfaces eth1 and eth2 both pin End.X function 5/, e.message)
    assert_match(/end_x is 2 or more, not 1/, assert_raises(ArgumentError) { reserved([["eth1", 1]]) }.message)
  end

  # Every reserved function must fit every locator, since any may come to
  # give End.X SIDs; policy.srv6's advertise checks a new one the same way.
  def test_a_locator_too_narrow
    narrow = { name: "narrow", prefix: "fc00:0:2::/48", structure: STRUCTURE.merge(function: 2, argument: 0) }
    srv6 = config(locators: [{ name: "main", prefix: "fc00:0:1::/48", structure: STRUCTURE }, narrow])
    e = assert_raises(ArgumentError) { reserved([["eth1", nil], ["eth2", nil], ["eth3", nil]], srv6) }
    assert_match(/locator narrow has 2 function bits, too few for interface eth3's End.X function 4/, e.message)
    reserved([["eth1", nil], ["eth2", nil]], srv6)

    s = reserved([["eth1", 4]])
    e = assert_raises(ArgumentError) { s.advertise(narrow) }
    assert_match(/locator narrow has 2 function bits, too few for interface eth1's End.X function 4/, e.message)
    assert_equal %w[main], s.locators.map(&:name), "nothing changed"
  end

  # A LAN neighbour Up before any link cannot take a reserved function.
  def test_lan_takes_no_reserved_function
    s = reserved([["eth1", nil], ["eth2", nil]])
    lan = s.lan_end_x_sids("lan", [N4])
    assert_equal ["fc00:0:1:4::"], lan.map { _1[:lan_end_x_sid][:sid] }
    assert_nil lan.first[:lan_end_x_sid][:flags]
    assert_equal "fc00:0:1:2::", end_x(s, "eth1", N2)[:sid]
  end

  # With the LAN pool used up, the neighbour gets no SID, warned once, and
  # is listed until it goes.
  def test_lan_pool_used_up
    clock = ISIS::Runtime::ManualClock.new
    log = ISIS::Runtime::Log.new(clock: clock)
    srv6 = config(locators: [{ name: "main", prefix: "fc00:0:1::/48", structure: STRUCTURE.merge(function: 2, argument: 0) }])
    s = reserved([["eth1", nil]], srv6, log: log)
    # Two function bits after the /48: eth1 has 2, the LAN 3 (0b11, so
    # fc00:0:1:c000::), and 0 and 1 are End and End.DT6.
    2.times do
      lan = s.lan_end_x_sids("lan", [N3, N4])
      assert_equal [["0000.0000.0003", "fc00:0:1:c000::"]], lan.map { _1[:lan_end_x_sid].values_at(:neighbor, :sid) }
    end
    assert_equal [{ interface: "lan", neighbor: "0000.0000.0004", locator: "main" }], s.no_function
    warned = log.events.select { _1.kind == :srv6 && _1.data[:change] == :no_function }
    assert_equal 1, warned.size, "warned once"
    assert_match(/no End.X function left in locator main \(2 bits\) for lan's neighbour 0000.0000.0004/, warned.first.message)
    s.lan_end_x_sids("lan", [N3])
    assert_empty s.no_function, "gone with the neighbour"
  end

  # A new neighbour on a link keeps the link's function; #sids names it.
  def test_a_new_neighbour_keeps_the_function
    s = reserved([["eth1", nil]])
    assert_equal "fc00:0:1:2::", end_x(s, "eth1", N2)[:sid]
    assert_equal "fc00:0:1:2::", end_x(s, "eth1", N4)[:sid]
    assert_equal [["fc00:0:1:2::", ["eth1", N4]]],
                 s.sids.select { _1[:kind] == :end_x }.map { _1.values_at(:sid, :adjacency) }
  end

  def test_lan_end_x_and_no_end_x
    s = local(no_end_x: ["eth9"])
    lan = s.lan_end_x_sids("eth1", ["\x00\x00\x00\x00\x00\x02".b, "\x00\x00\x00\x00\x00\x03".b])
    assert_equal [["0000.0000.0002", "fc00:0:1:2::"], ["0000.0000.0003", "fc00:0:1:3::"]],
                 lan.map { _1[:lan_end_x_sid].values_at(:neighbor, :sid) }
    assert_empty s.end_x_sids("eth9", "x")
  end

  def test_refusals
    refused(/srv6 needs ipv6: true/, ipv6: false)
    refused(/srv6: unknown key locator; the keys are locators, interface, decap, receive_policy/, { locator: [] })
    refused(/srv6 needs at least one locator/, { locators: [] })
    refused(/needs a router_id/, router_id: nil)
    refused(/10.0.0.0\/8 is not an IPv6 prefix/, config(locators: [{ prefix: "10.0.0.0/8", structure: STRUCTURE }]))
    refused(/a structure is needed/, config(locators: [{ prefix: "fc00:0:1::/48" }]))
    refused(/block 32 and node 8 are 40 bits, the locator \/48/,
            config(locators: [{ prefix: "fc00:0:1::/48", structure: STRUCTURE.merge(node: 8) }]))
    refused(/the structure is 144 bits, past 128/,
            config(locators: [{ prefix: "fc00:0:1::/48", structure: STRUCTURE.merge(function: 64, argument: 32) }]))
    refused(/algorithm is 0 or one of flex_algo's, and flex_algo has none, not 128/,
            config(locators: [{ prefix: "fc00:0:1::/48", algorithm: 128, structure: STRUCTURE }]))
    refused(/algorithm is 0 or one of flex_algo's \(128\), not 129/,
            config(locators: [{ prefix: "fc00:0:1::/48", algorithm: 129, structure: STRUCTURE }]), algorithms: [128])
    refused(/not 1\z/, config(locators: [{ prefix: "fc00:0:1::/48", algorithm: 1, structure: STRUCTURE }]),
            algorithms: [128])
    refused(/overlap/, config(locators: [{ name: "a", prefix: "fc00:0:1::/48", structure: STRUCTURE },
                                         { name: "b", prefix: "fc00:0:1:8000::/64",
                                           structure: { block: 48, node: 16, function: 16 } }]))
    refused(/locator main is also in ipv6_prefixes/, ipv6_prefixes: [{ prefix: "fc00:0:1::/48", metric: 0 }])
    refused(/bits set past \/48/, config(locators: [{ prefix: "fc00:0:1:1::/48", structure: STRUCTURE }]))
    refused(/unknown key nodes/, config(locators: [{ prefix: "fc00:0:1::/48", structure: STRUCTURE.merge(nodes: 1) }]))
    refused(/decap is true or false/, config(decap: "yes"))
  end

  FLEX = [{ name: "main", prefix: "fc00:0:1::/48", structure: STRUCTURE },
          { name: "red", prefix: "fc00:80:1::/48", algorithm: 128, structure: STRUCTURE }].freeze

  # A locator of flex-algo 128 (docs/design/srv6.md, "Flex-algo
  # locators"): in TLV 27 only while 128 is taken part in, never in TLV
  # 236; its End and End.DT6 at functions 0 and 1 of its own locator; an
  # End.X of 128 on a link only when asked for, from function 2 of its
  # locator, with 128 in the SID (RFC 9352 section 8).
  def test_a_flex_algo_locator
    l = local(config(locators: FLEX), algorithms: [128])
    assert l.flex?
    assert_equal ["fc00:0:1::/48"], l.locator_entries.map(&:locator)
    assert_equal [["fc00:0:1::/48", 0], ["fc00:80:1::/48", 128]], l.locator_entries([128]).map { [_1.locator, _1.algorithm] }
    assert_equal ["fc00:0:1::/48"], l.locator_prefixes.map { _1[:prefix] }
    assert_equal [%w[fc00:80:1:: End], %w[fc00:80:1:1:: End.DT6]],
                 l.locator_entries([128]).last.subtlvs_of(ISIS::SubTlv::Srv6EndSid).map { [_1.sid, _1.behavior_name] }

    key = "\x00\x00\x00\x00\x00\x02".b
    assert_equal [["fc00:0:1:2::", 0]], l.end_x_sids("eth1", key).map { [_1[:end_x_sid][:sid], _1[:end_x_sid][:algorithm]] }
    assert_equal [["fc00:0:1:2::", 0], ["fc00:80:1:2::", 128]],
                 l.end_x_sids("eth1", key, algorithms: [128]).map { [_1[:end_x_sid][:sid], _1[:end_x_sid][:algorithm]] }
    lan = l.lan_end_x_sids("lan", [key], algorithms: [128]).map { [_1[:lan_end_x_sid][:sid], _1[:lan_end_x_sid][:algorithm]] }
    assert_equal [["fc00:0:1:3::", 0], ["fc00:80:1:3::", 128]], lan
    assert_equal [0, 0, 128, 128, 0, 0, 128, 128], l.sids.map { _1[:algorithm] }
    assert_equal ["fc00:80:1:2::", "End.X", "red", 128], l.sids.find { _1[:sid] == "fc00:80:1:2::" }.values_at(:sid, :behavior, :locator, :algorithm)
    # An algorithm without a locator gives no End.X SID.
    assert_equal 1, l.end_x_sids("eth1", key, algorithms: [129]).size
    e = assert_raises(ArgumentError) { l.advertise({ name: "x", prefix: "fc00:81:1::/48", algorithm: 130, structure: STRUCTURE }) }
    assert_match(/not 130/, e.message)
    assert_equal 128, l.advertise({ name: "x", prefix: "fc00:81:1::/48", algorithm: 128, structure: STRUCTURE }).algorithm
  end

  USID = [{ name: "main", prefix: "fc00:0:1::/48", usid: true, structure: STRUCTURE }].freeze

  # A uSID locator (docs/design/srv6.md, "Step 9's design"): its End SID
  # a uN, End with NEXT-CSID, 43, whose SID Structure has no function and
  # the argument the rest, 80 (RFC 9800 6.1); End.DT6 as before; End.X a
  # uA, End.X with NEXT-CSID, 52, argument 64. Each installed at its
  # length with the kernel's lengths, measured in step 9.
  #
  # The End SID sub-TLV by RFC 9352 7.2 and 9, this reader's arithmetic:
  # 05, length 1a (26: flags 1, behaviour 2, SID 16, sub-sub-TLV length 1,
  # SID Structure 6); flags 00; behaviour 002b; the SID; 06; then 01 04,
  # block 20, node 10, function 00, argument 50.
  def test_a_usid_locator
    l = local(config(locators: USID))
    e = l.locator_entries.first
    end_sid, decap = e.subtlvs_of(ISIS::SubTlv::Srv6EndSid)
    assert_equal "051a" "00" "002b" "fc000000000100000000000000000000" "06" "010420100050", end_sid.to_shex
    assert_equal [18, [32, 16, 16, 0]], [decap.behavior, decap.structure.to_hash.values]
    x = ISIS::SubTlv::Srv6EndXSid.new(l.end_x_sids("eth1", "\x00\x00\x00\x00\x00\x02".b).first[:end_x_sid])
    assert_equal [52, "fc00:0:1:2::", [32, 16, 16, 64]], [x.behavior, x.sid, x.structure.to_hash.values]
    by_kind = l.sids.to_h { [_1[:kind], _1.slice(:behavior, :length, :flavor)] }
    assert_equal({ behavior: "End with NEXT-CSID", length: 48, flavor: { lblen: 32, nflen: 16 } }, by_kind[:end])
    assert_equal({ behavior: "End.DT6", length: 128, flavor: nil }, by_kind[:decap])
    assert_equal({ behavior: "End.X with NEXT-CSID", length: 64, flavor: { lblen: 32, nflen: 32 } }, by_kind[:end_x])
    assert_equal true, l.locators.first.to_hash[:usid]
    refute local.locators.first.to_hash.key?(:usid)
  end

  def test_usid_refusals
    refused(/a usid locator's structure is block 32, node 16, function 16, argument 0 \(usid-f3216\), not 32, 16, 24, 0/,
            config(locators: [{ prefix: "fc00:0:1::/48", usid: true, structure: STRUCTURE.merge(function: 24) }]))
    refused(/usid is true or false, not "yes"/, config(locators: [{ prefix: "fc00:0:1::/48", usid: "yes", structure: STRUCTURE }]))
  end

  # Down from Level 2: D set, R added to the Prefix Attribute Flags, the
  # others kept, the SIDs kept. Up from Level 1: D as it came, R. With no
  # Prefix Attribute Flags, one is added: section 7.1's MUST.
  def test_propagated
    e = local.locator_entries.first.to_hash
    e[:subtlvs][0] = { prefix_attribute_flags: { flags: %w[A] } }
    down = ISIS::Srv6::Local.propagated(e, down: true, metric: 20)
    assert_equal [20, %w[D]], [down.metric, down.flag_letters]
    assert_equal %w[R A], down.subtlvs_of(ISIS::SubTlv::PrefixAttributeFlags).first.flag_letters
    assert_equal 2, down.subtlvs_of(ISIS::SubTlv::Srv6EndSid).size
    bare = ISIS::Tlv::Srv6Locator::Entry.new(locator: "fc00:0:9::/48", metric: 5)
    up = ISIS::Srv6::Local.propagated(bare, down: false)
    assert_equal [5, []], [up.metric, up.flag_letters]
    assert_equal [ISIS::SubTlv::PrefixAttributeFlags], up.subtlvs.map(&:class)
    assert_equal %w[R], up.subtlvs.first.flag_letters
  end
end
