# frozen_string_literal: true

require_relative "../../test_helper"

class TestLinkLlc < Minitest::Test
  # The IS-IS LLC header is DSAP 0xFE, SSAP 0xFE, control 0x03 (UI).
  # Expected hex is our arithmetic from that, not a spec worked example.
  def test_llc_header_bytes
    assert_equal "fefe03", ISIS::Link.llc.wrap("".b).unpack1("H*")
  end

  def test_isis_llc_recognised
    assert ISIS::Link.isis_llc?("\xFE\xFE\x03\x83".b)
  end

  def test_other_sap_rejected
    refute ISIS::Link.isis_llc?("\xAA\xAA\x03".b)
  end

  # DSAP right, SSAP wrong: both octets must be the IS-IS SAP.
  def test_wrong_ssap_rejected
    refute ISIS::Link.isis_llc?("\xFE\xAA\x03".b)
  end

  def test_short_sdu_rejected
    refute ISIS::Link.isis_llc?("\xFE".b)
  end

  def test_all_iss_per_level
    assert_equal Datalink::MAC.new("01:80:c2:00:00:14"), ISIS::Link.all_iss(1)
    assert_equal Datalink::MAC.new("01:80:c2:00:00:15"), ISIS::Link.all_iss(2)
  end

  # LLC fefe03, then the IS-IS header: 83 discriminator, a Length
  # Indicator, 01 version, 00 ID Length, then the PDU Type, whose low five
  # bits are the type (RFC 1142 9.5 to 9.8): 0f and 10 the LAN hellos, 11
  # the point to point one, 12 an L1 LSP. Our arithmetic.
  def test_hello_by_its_pdu_type
    sdu = ->(type) { ["fefe03831401" "00#{type}010000"].pack("H*") }
    %w[0f 10 11].each { assert ISIS::Link.hello?(sdu.call(_1)), "type #{_1}" }
    %w[12 14 18 19].each { refute ISIS::Link.hello?(sdu.call(_1)), "type #{_1}" }
  end

  def test_hello_reads_the_low_five_bits_only
    assert ISIS::Link.hello?(["fefe0383140100f1010000"].pack("H*")), "0xf1 is type 17 with reserved bits set"
  end

  def test_hello_needs_isis_llc_and_a_type_octet
    refute ISIS::Link.hello?(["aaaa0383140100110100"].pack("H*")), "not the IS-IS SAP"
    refute ISIS::Link.hello?(["fefe0383140100"].pack("H*")), "cut before the PDU Type"
  end
end
