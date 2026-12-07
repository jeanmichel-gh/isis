# frozen_string_literal: true
require 'json'
require 'time'
require 'optparse'
require_relative 'pcap'
require_relative 'dissect'

module ISIS
  module WireCapture
    class CLI
      # IS-IS frames: DSAP and SSAP 0xfe, then IS-IS's NLPID, 0x83, after
      # the LLC control octet. This is what libpcap's `isis` tests, but
      # without its first test, that the 802.3 length field is at most
      # 1500. isisd and FRR pad hellos to the link's MTU (RFC 1142 8.2.3 c
      # and 8.4.1), so on a 9500 octet link the field holds 9500, 0x251c,
      # which libpcap reads as an EtherType, and `isis` drops the frame.
      #
      # Under one VLAN tag or QinQ's two the LLC header moves by 4 or 8
      # octets. `vlan` does not move `ether[]`, which counts from the
      # frame's start, so the tagged tests name the moved offsets. A tag
      # the kernel took off, as on a VLAN subinterface, already passed the
      # first test; one written in the frame did not. Measured with
      # tcpdump 4.99.5 and libpcap 1.10.5.
      FILTER = 'ether[14:2] = 0xfefe and ether[17] = 0x83 or ' \
               '(vlan and (ether[18:2] = 0xfefe and ether[21] = 0x83 or ' \
               '(vlan and ether[22:2] = 0xfefe and ether[25] = 0x83)))'
      # On any, in Linux cooked v1: its header is 16 octets, and the LLC
      # header follows. It kept every IS-IS frame that `not (ip or ip6 or
      # arp)` kept there, tagged or not (measured).
      FILTER_ANY = 'link[16:2] = 0xfefe and link[19] = 0x83'
      # pcap link types: Ethernet, and Linux cooked v1 (tcpdump -i any).
      LINKS = { 1 => :ethernet, 113 => :sll }.freeze

      def self.filter(interface) = interface == 'any' ? FILTER_ANY : FILTER

      # tcpdump's command. On any, Linux cooked v1 (link type 113):
      # tcpdump 4.99.5 writes v2, 276, unless asked.
      def self.tcpdump(interface)
        link = interface == 'any' ? %w[-y LINUX_SLL] : []
        ['tcpdump', '-U', '-n', '-s', '0', *link, '-w', '-', '-i', interface, filter(interface)]
      end

      def initialize(out = $stdout)
        @out = out
      end

      def run(argv)
        argv = argv.dup
        argv.shift if argv.first == 'capture'
        options = { interface: 'eth0', file: nil, count: nil }
        OptionParser.new do |o|
          o.on('-i IFACE') { options[:interface] = _1 }
          o.on('-r FILE') { options[:file] = _1 }
          o.on('-c N', Integer) { options[:count] = _1 }
        end.parse!(argv)
        @out.sync = true if @out.respond_to?(:sync=)
        if options[:file]
          io = options[:file] == '-' ? $stdin.binmode : File.open(options[:file], 'rb')
        else
          io, writer = IO.pipe
          pid = Process.spawn(*CLI.tcpdump(options[:interface]), out: writer, err: $stderr)
          writer.close
        end
        reader = Pcap::Reader.new(io)
        link = LINKS.fetch(reader.link) { raise ArgumentError, "IS-IS capture requires Ethernet or Linux cooked v1, got link type #{reader.link}" }
        @out.puts JSON.generate(capture: { interface: options[:interface], filter: CLI.filter(options[:interface]), link: link.to_s, unit: 'frame' })
        seq = 0
        reader.each do |record|
          seq += 1
          packet = Dissect.frame(record.data, link: link).merge(seq: seq, time: record.time.utc.iso8601(6), hex: record.data.unpack1('H*'), length: record.length)
          @out.puts JSON.generate(packet: packet)
          break if options[:count] && seq >= options[:count]
        end
        0
      rescue StandardError => error
        @out.puts JSON.generate(error: "#{error.class}: #{error.message}")
        1
      ensure
        writer&.close unless writer&.closed?
        if pid
          Process.kill('TERM', pid) rescue nil
          Process.wait(pid) rescue nil
        end
        io&.close unless io == $stdin || io&.closed?
      end
    end
  end
end
