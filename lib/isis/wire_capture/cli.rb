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
      FILTER = 'ether[14:2] = 0xfefe and ether[17] = 0x83'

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
          pid = Process.spawn('tcpdump', '-U', '-n', '-s', '0', '-w', '-', '-i', options[:interface], FILTER, out: writer, err: $stderr)
          writer.close
        end
        reader = Pcap::Reader.new(io)
        raise ArgumentError, "IS-IS capture requires Ethernet, got link type #{reader.link}" unless reader.link == 1
        @out.puts JSON.generate(capture: { interface: options[:interface], filter: FILTER, link: 'ethernet', unit: 'frame' })
        seq = 0
        reader.each do |record|
          seq += 1
          packet = Dissect.frame(record.data).merge(seq: seq, time: record.time.utc.iso8601(6), hex: record.data.unpack1('H*'), length: record.length)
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
