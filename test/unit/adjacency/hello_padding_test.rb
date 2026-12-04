# frozen_string_literal: true

require_relative "../../test_helper"

# RFC 1142 clauses 8.2.3 c and 8.4.1: padded to maxsize, or maxsize - 1
# when a single octet is missing, "The minimum length of PAD which may be
# added is 2 octets". Each expectation is our arithmetic: a Padding TLV of
# n value octets is n + 2 octets.
class TestHelloPadding < Minitest::Test
  def added(size, maxsize)
    ISIS::HelloPadding.tlvs(size, maxsize).sum { |t| t.encode.bytesize }
  end

  def test_nothing_when_full_or_one_short
    assert_empty ISIS::HelloPadding.tlvs(1492, 1492)
    assert_empty ISIS::HelloPadding.tlvs(1491, 1492)
    assert_empty ISIS::HelloPadding.tlvs(1500, 1492)
  end

  # Two octets missing: one empty TLV, 08 00.
  def test_two_octets_is_one_empty_tlv
    assert_equal ["0800"], ISIS::HelloPadding.tlvs(1490, 1492).map(&:to_shex)
  end

  # 258 missing: 255 octets of value would leave one, so 254 (256 octets)
  # and then an empty TLV (2).
  def test_never_leaves_a_single_octet
    assert_equal [254, 0], ISIS::HelloPadding.tlvs(0, 258).map { |t| t.pad.bytesize }
  end

  def test_to_maxsize_exactly
    (0..800).each do |size|
      assert_equal 800 - size - (800 - size == 1 ? 1 : 0), added(size, 800), "from #{size}"
    end
  end

  def test_the_modes
    assert_equal :during_adjacency_formation, ISIS::HelloPadding.mode("during-adjacency-formation")
    assert_equal :always, ISIS::HelloPadding.mode(nil)
    assert_equal :disabled, ISIS::HelloPadding.mode(:disabled)
    assert_raises(ArgumentError) { ISIS::HelloPadding.mode("sometimes") }
    assert ISIS::HelloPadding.pad?(:always, up: true)
    assert ISIS::HelloPadding.pad?(:during_adjacency_formation, up: false)
    refute ISIS::HelloPadding.pad?(:during_adjacency_formation, up: true)
    refute ISIS::HelloPadding.pad?(:disabled, up: false)
  end
end
