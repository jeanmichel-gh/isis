# frozen_string_literal: true
require_relative '../test_helper'
require 'isis/wire_capture/dissect'
require 'isis/wire_capture/cli'
require 'stringio'

class TestWireCapture < Minitest::Test
  PSNP = ['831101001a0100000013192168001001000900'].pack('H*').freeze
  def frame(pdu = PSNP)
    ['0180c2000014020000000001'].pack('H*') + [pdu.bytesize + 3].pack('n') + "\xfe\xfe\x03".b + pdu
  end

  def test_decodes_existing_pdu_and_keeps_frame_offsets
    bytes = frame + "\0\0".b
    result = ISIS::WireCapture::Dissect.frame(bytes)
    assert_match(/L1 PSNP/, result[:summary])
    assert_empty result[:errors]
    assert_equal bytes.bytesize, result[:length]
    assert_equal bytes.bytesize, result[:fields].sum { _1[:length] }
    isis = result[:fields].find { _1[:name] == 'IS-IS' }
    assert_equal 17, isis[:offset]
    assert_equal 'frame padding', result[:fields].last[:name]
    assert_equal 2, result[:fields].last[:length]
    tlv = isis[:children].find { _1[:offset] == 34 }
    assert_equal [34, 35], tlv[:children].map { _1[:offset] }
  end

  def test_truncation_retains_every_byte
    (0...frame.bytesize).each do |size|
      result = ISIS::WireCapture::Dissect.frame(frame[0, size])
      assert_equal size, result[:fields].sum { _1[:length] }, "size #{size}"
    end
  end

  def test_cli_reads_ethernet_pcap_and_reports_bad_link_types
    require 'tempfile'
    Tempfile.create do |file|
      file.binmode
      file.write([0xa1b2c3d4, 2, 4, 0, 0, 65535, 1].pack('VvvVVVV'))
      file.write([1, 123, frame.bytesize, frame.bytesize].pack('V4') + frame)
      file.flush
      output = StringIO.new
      assert_equal 0, ISIS::WireCapture::CLI.new(output).run(['capture', '-r', file.path])
      lines = output.string.lines.map { JSON.parse(_1) }
      assert_equal 'ethernet', lines.first['capture']['link']
      assert_equal frame.unpack1('H*'), lines.last['packet']['hex']
      assert_empty lines.last['packet']['errors']
    end
  end

  # A hello isisd padded to bfd-lab's 9500 octet MTU, recorded on r1's
  # eth1 (2026-12-06), the whole Ethernet frame. Its 802.3 length field
  # holds 9500, 0x251c, which libpcap reads as an EtherType, so the filter
  # `isis` drops it.
  JUMBO = [File.read(File.expand_path('../fixtures/isis4r-p2p-hello-mtu-9500-frame.hex', __dir__)).strip].pack('H*').freeze

  # A classic Ethernet PCAP of +frames+.
  def pcap(file, *frames)
    file.binmode
    file.write([0xa1b2c3d4, 2, 4, 0, 0, 65535, 1].pack('VvvVVVV'))
    frames.each { file.write([1, 0, _1.bytesize, _1.bytesize].pack('V4') + _1) }
    file.flush
  end

  def test_decodes_a_hello_padded_past_1500_octets
    require 'tempfile'
    output = StringIO.new
    Tempfile.create(['wire', '.pcap']) do |file|
      pcap(file, JUMBO)
      assert_equal 0, ISIS::WireCapture::CLI.new(output).run(['capture', '-r', file.path])
    end
    packet = JSON.parse(output.string.lines.last)['packet']
    assert_equal 9514, packet['length']
    assert_match(/P2P hello l1/, packet['summary'])
    assert_empty packet['errors']
    ethernet = packet['fields'].first
    assert_equal 9500, ethernet['children'].find { _1['name'] == 'length' }['value']
    assert_equal 9514, packet['fields'].sum { _1['length'] }
  end

  def test_filter_takes_frames_of_any_length_and_nothing_else
    skip 'needs tcpdump' unless system('command -v tcpdump >/dev/null 2>&1')
    require 'tempfile'
    ipv4 = ['0180c2000014020000000001', '0800', '4500001c', 'fefe0383' * 4].join
    Tempfile.create(['wire', '.pcap']) do |file|
      pcap(file, JUMBO, frame, [ipv4].pack('H*'))
      kept = IO.popen(['tcpdump', '-r', file.path, '-w', '-', ISIS::WireCapture::CLI::FILTER], 'rb', err: File::NULL) do |io|
        ISIS::WireCapture::Pcap::Reader.new(io).each.map(&:length)
      end
      assert_equal [9514, frame.bytesize], kept
    end
  end
  # +f+ under VLAN tags written in the frame: 0x8100 alone, or 0x88a8
  # then 0x8100 for QinQ.
  def tagged(f, *vids)
    tags = vids.each_with_index.map { |v, i| [i.zero? && vids.size > 1 ? 0x88a8 : 0x8100, v].pack('nn') }
    f[0, 12] + tags.join + f[12..]
  end

  # The filter read the LLC header at a fixed offset, so tcpdump dropped
  # IS-IS with a tag written in the frame (measured with tcpdump 4.99.5).
  def test_filter_takes_tagged_frames
    skip 'needs tcpdump' unless system('command -v tcpdump >/dev/null 2>&1')
    require 'tempfile'
    ipv4 = ['0180c2000014020000000001', '0800', '4500001c', 'fefe0383' * 4].join
    Tempfile.create(['wire', '.pcap']) do |file|
      pcap(file, frame, tagged(frame, 100), tagged(frame, 10, 200), tagged([ipv4].pack('H*'), 100))
      kept = IO.popen(['tcpdump', '-r', file.path, '-w', '-', ISIS::WireCapture::CLI::FILTER], 'rb', err: File::NULL) do |io|
        ISIS::WireCapture::Pcap::Reader.new(io).each.map(&:length)
      end
      assert_equal [frame.bytesize, frame.bytesize + 4, frame.bytesize + 8], kept
    end
  end

  # On any, tcpdump 4.99.5 writes Linux cooked v2, link type 276, which
  # the helper refused; it asks for v1, whose header is 16 octets.
  def test_any_takes_linux_cooked_v1
    assert_equal ['tcpdump', '-U', '-n', '-s', '0', '-y', 'LINUX_SLL', '-w', '-', '-i', 'any', ISIS::WireCapture::CLI::FILTER_ANY],
                 ISIS::WireCapture::CLI.tcpdump('any')
    assert_equal ['tcpdump', '-U', '-n', '-s', '0', '-w', '-', '-i', 'eth1', ISIS::WireCapture::CLI::FILTER],
                 ISIS::WireCapture::CLI.tcpdump('eth1')
  end

  # Linux cooked v1 as tcpdump wrote it on any (measured): the protocol
  # holds the 802.3 length, or 0x8100 and the tag tcpdump puts back.
  def cooked(f, vlan: nil)
    head = [4, 1, 6].pack('nnn') + f[6, 6] + "\0\0".b
    vlan ? head + [0x8100, vlan].pack('nn') + f[12..] : head + f[12..]
  end

  def test_decodes_linux_cooked_with_and_without_a_tag
    [cooked(frame), cooked(frame, vlan: 100)].each do |bytes|
      result = ISIS::WireCapture::Dissect.frame(bytes, link: :sll)
      assert_match(/L1 PSNP/, result[:summary])
      assert_empty result[:errors]
      assert_equal bytes.bytesize, result[:fields].sum { _1[:length] }
      assert_equal 'Linux cooked capture', result[:fields].first[:name]
    end
    vlan = ISIS::WireCapture::Dissect.frame(cooked(frame, vlan: 100), link: :sll)[:fields].find { _1[:name] == 'VLAN' }
    assert_equal [16, 4], [vlan[:offset], vlan[:length]]
  end

  def test_cli_reads_linux_cooked_pcap
    require 'tempfile'
    Tempfile.create do |file|
      file.binmode
      file.write([0xa1b2c3d4, 2, 4, 0, 0, 65535, 113].pack('VvvVVVV'))
      file.write([1, 0, cooked(frame).bytesize, cooked(frame).bytesize].pack('V4') + cooked(frame))
      file.flush
      output = StringIO.new
      assert_equal 0, ISIS::WireCapture::CLI.new(output).run(['capture', '-i', 'any', '-r', file.path])
      lines = output.string.lines.map { JSON.parse(_1) }
      assert_equal ['sll', ISIS::WireCapture::CLI::FILTER_ANY], lines.first['capture'].values_at('link', 'filter')
      assert_match(/L1 PSNP/, lines.last['packet']['summary'])
    end
  end
end
