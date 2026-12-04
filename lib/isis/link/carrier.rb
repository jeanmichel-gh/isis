# frozen_string_literal: true

require "socket"

module ISIS
  module Link
    # Whether each interface can carry frames, from the Linux kernel's own
    # link events: rtnetlink, RTNLGRP_LINK, over an AF_NETLINK socket
    # packed in Ruby as Forwarding::Netlink is.
    #
    # Why not the transport's errors. A raw socket's send fails with
    # ENETDOWN only when this end is administratively down (the kernel's
    # packet_snd checks IFF_UP); when the far end of a veth or a cable goes,
    # this end stays up without carrier and its sends succeed into nothing.
    # Measured on Linux 7.0 (test/interop/kernel_carrier_test.rb). So the
    # transport still answers a link that is down as a silent one, and this
    # is what tells a circuit that its neighbours are gone.
    #
    # An interface can carry frames when it is up and running: IFF_UP and
    # IFF_RUNNING in ifinfomsg's flags, which the kernel sets from the
    # operational state, so carrier, admin state and dormancy alike.
    # iproute2 prints NO-CARRIER for one that is up and not running.
    #
    # #watch reads every interface's state once, a RTM_GETLINK dump, and
    # #poll then answers what changed since, without blocking. A burst the
    # socket could not hold (ENOBUFS) is answered by another dump, so a
    # change is never lost, only reported late. Needs no privilege.
    #
    # The layouts are linux/netlink.h and linux/rtnetlink.h, host order:
    #
    #   nlmsghdr    u32 length, u16 type, u16 flags, u32 sequence, u32 port
    #   ifinfomsg   u8 family, u8 pad, u16 type, s32 index, u32 flags,
    #               u32 change
    #   rtattr      u16 length, u16 type, value, padded to four octets
    class Carrier
      NLMSG_DONE = 3
      RTM_NEWLINK = 16
      RTM_DELLINK = 17
      RTM_GETLINK = 18
      NLM_F_REQUEST = 0x001
      NLM_F_DUMP = 0x300
      IFLA_IFNAME = 3
      RTMGRP_LINK = 1
      IFF_UP = 0x1
      IFF_RUNNING = 0x40

      # How long #watch waits for the kernel's dump, in seconds.
      DUMP_WAIT = 1

      # +socket+ is for a test; by default one is opened by #watch.
      def initialize(log: nil, socket: nil)
        @log = log
        @socket = socket
        @names = []
        @state = {}
        @sequence = 0
      end

      # Watch +names+. Returns each one's state now, true when it can carry
      # frames, false when not, and nil when the kernel has no such
      # interface.
      def watch(names)
        @names = names.dup
        dump
        deadline = DUMP_WAIT
        until (done = read(wait: deadline)) == :done
          break if done == :none
        end
        @names.to_h { [_1, @state[_1]] }
      end

      # What changed since the last call, as [[name, up], ...] in the order
      # the kernel said it, for the names watched. An interface removed is
      # down. Never blocks.
      def poll
        @changes = []
        loop { break unless read(wait: 0) }
        @changes
      end

      # The state last read for +name+.
      def up?(name) = @state[name]

      def close
        @socket&.close
        @socket = nil
      end

      # Each message in +data+, a buffer of netlink messages, as the state
      # it says: [[name, up], ...], up nil for one that names no interface.
      # A dump's end is [:done].
      def self.parse(data)
        out = []
        until data.bytesize < 16
          len, type = data.unpack("LS")
          break if len < 16

          body = data.byteslice(16, len - 16) || "".b
          case type
          when NLMSG_DONE then out << [:done]
          when RTM_NEWLINK, RTM_DELLINK
            flags = body.unpack1("@8L")
            name = ifname(body.byteslice(16..) || "".b)
            up = type == RTM_NEWLINK && flags.anybits?(IFF_UP) && flags.anybits?(IFF_RUNNING)
            out << [name, up] if name
          end
          data = data.byteslice((len + 3) & ~3..) || "".b
        end
        out
      end

      def self.ifname(attrs)
        while attrs.bytesize >= 4
          len, kind = attrs.unpack("SS")
          break if len < 4
          return attrs.byteslice(4, len - 4).unpack1("Z*") if kind == IFLA_IFNAME

          attrs = attrs.byteslice((len + 3) & ~3..) || "".b
        end
        nil
      end

      private

      # Read what is waiting, for up to +wait+ seconds: :done at a dump's
      # end, true when something was read, :none or nil when nothing came.
      def read(wait:)
        if wait.zero?
          data = socket.recv_nonblock(65_536, exception: false)
          return nil if data == :wait_readable
        else
          return :none unless socket.wait_readable(wait)

          data = socket.recv(65_536)
        end
        return nil if data.nil? || data.empty?

        done = false
        self.class.parse(data).each do |name, up|
          next done = true if name == :done

          note(name, up)
        end
        done ? :done : true
      rescue Errno::ENOBUFS
        @log&.info("link events overran the netlink socket: reading every interface again")
        dump
        true
      end

      def note(name, up)
        return unless @names.include?(name)
        return if @state.key?(name) && @state[name] == up

        known = @state.key?(name)
        @state[name] = up
        @changes << [name, up] if known && @changes
      end

      def dump
        @sequence += 1
        body = [0, 0, 0, 0, 0, 0].pack("CCSlLL")
        socket.send([16 + body.bytesize, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, @sequence, 0].pack("LSSLL") + body, 0)
      end

      def socket
        @socket ||= Socket.new(Socket::AF_NETLINK, Socket::SOCK_RAW, 0).tap do |s|
          s.bind([Socket::AF_NETLINK, 0, 0, RTMGRP_LINK].pack("SSLL"))
        end
      end
    end

    # A Carrier for tests and simulations: a test says which interface lost
    # carrier or got it back, and the router polls it as it would the
    # kernel's.
    class SimulatedCarrier
      def initialize
        @state = {}
        @changes = []
        @names = []
      end

      def watch(names)
        @names = names.dup
        @names.to_h { [_1, @state.fetch(_1, true)] }
      end

      # Set +name+'s carrier, as the kernel would say it.
      def set(name, up)
        return if @state.fetch(name, true) == up

        @state[name] = up
        @changes << [name, up] if @names.include?(name)
      end

      def poll
        out = @changes
        @changes = []
        out
      end

      def up?(name) = @state.fetch(name, true)

      def close = nil
    end
  end
end
