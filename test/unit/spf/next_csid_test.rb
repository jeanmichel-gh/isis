# frozen_string_literal: true

require_relative "../../test_helper"

# RFC 9800 section 6.2's NEXT-CSID compression (Spf::NextCsid). Every
# expected container is our arithmetic from sections 4.1 and 6.2, written
# out field by field: the block fc00:0000, 32 bits, then each CSID's
# node and function. The first case is also the container the kernel
# forwarded in step 9's measurement, fc00:0:2:e000:3:1:: there.
class TestSpfNextCsid < Minitest::Test
  UN = [32, 16, 0, 80].freeze   # uN: node 16, function 0 (RFC 9800 6.1: AL = 128-LBL-LNL-FL)
  UA = [32, 16, 16, 64].freeze  # uA: node 16, function 16
  DT6 = [32, 16, 16, 0].freeze  # End.DT6, behaviour 18

  def seg(sid, behavior, structure) = ISIS::Spf::NextCsid::Segment.new(sid: sid, behavior: behavior, structure: structure)
  def un(node) = seg("fc00:0:#{node}::", 43, UN)
  def ua(node, function) = seg("fc00:0:#{node}:#{function}::", 52, UA)
  def dt6(node) = seg("fc00:0:#{node}:1::", 18, DT6)

  def compress(*segments) = ISIS::Spf::NextCsid.compress(segments)
  def sids(*segments) = compress(*segments).map(&:sid)

  # uA 5:e000, then End.DT6 3:1 taken in by S10 to S15: fc00:0000 |
  # 0005 e000 | 0003 0001 | zeros.
  def test_a_ua_then_the_end_dt6
    c = compress(ua(5, "e000"), dt6(3))
    assert_equal ["fc00:0:5:e000:3:1::"], c.map(&:sid)
    assert_equal ["fc00:0:5:e000::", "fc00:0:3:1::"], c.first.segments
  end

  # uN 2 (16 bits), uA 4:e000 and uA 5:e001 (32 each): 32 + 16 + 64 =
  # 112, so 16 left, and the End.DT6's 32 does not fit; it goes on its
  # own.
  def test_a_un_two_uas_and_the_end_dt6_that_does_not_fit
    assert_equal ["fc00:0:2:4:e000:5:e001:0", "fc00:0:6:1::"],
                 sids(un(2), ua(4, "e000"), ua(5, "e001"), dt6(6))
  end

  # Four uAs: the first container holds three (64 bits of argument, then
  # 32 and 32), full; the fourth starts the next (S05 to S08), which has
  # room for the End.DT6.
  def test_a_full_container_starts_another
    assert_equal ["fc00:0:1:e000:2:e001:3:e002", "fc00:0:4:e003:5:1::"],
                 sids(ua(1, "e000"), ua(2, "e001"), ua(3, "e002"), ua(4, "e003"), dt6(5))
  end

  # A uN alone is the container as it is.
  def test_one_sid_alone
    assert_equal ["fc00:0:2::"], sids(un(2))
  end

  # FRR 10.7.1's uA, structure 32, 16, 16, argument 0: section 6.1 calls
  # it invalid, so it is pushed as it is, and so is the End.DT6 after it.
  def test_an_invalid_structure_is_not_compressed
    frr = seg("fc00:0:5:e000::", 52, [32, 16, 16, 0])
    assert_equal ["fc00:0:5:e000::", "fc00:0:3:1::"], sids(frr, dt6(3))
    refute ISIS::Spf::NextCsid.valid?([0, 16, 16, 80])
    refute ISIS::Spf::NextCsid.valid?([32, 0, 0, 96])
    assert ISIS::Spf::NextCsid.valid?(UA)
  end

  # Not NEXT-CSID: End.X, behaviour 5, with a valid uSID structure.
  def test_no_flavor_no_compression
    plain = seg("fc00:0:5:e000::", 5, UA)
    assert_equal ["fc00:0:5:e000::", "fc00:0:3:1::"], sids(plain, dt6(3))
  end

  # Another block: fc00:1::/32 does not go in fc00:0::/32's container.
  def test_another_block_starts_another
    other = seg("fc00:1:4:e000::", 52, UA)
    assert_equal ["fc00:0:5:e000::", "fc00:1:4:e000:3:1::"], sids(ua(5, "e000"), other, seg("fc00:1:3:1::", 18, DT6))
  end

  # A SID whose argument is not 0 is not compressible.
  def test_an_argument_set
    busy = seg("fc00:0:5:e000:7::", 52, UA)
    assert_equal ["fc00:0:5:e000:7::", "fc00:0:3:1::"], sids(busy, dt6(3))
  end

  # A SID with no structure after a run is not taken in.
  def test_no_structure_after_a_run
    assert_equal ["fc00:0:5:e000::", "fc00:0:3:1::"], sids(ua(5, "e000"), seg("fc00:0:3:1::", 18, nil))
  end
end
