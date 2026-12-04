# frozen_string_literal: true

module ISIS
  module Link
    # A real link: an open Datalink::Socket, on any backend datalink-socket
    # provides (a raw interface, BPF, or its loopback wire).
    #
    # This is the edge where blocking is allowed. #receive may wait up to
    # +timeout+ seconds for a frame, because that is what a socket does.
    # Protocol code above it never waits itself.
    #
    # An interface that goes down is a link that carries nothing, not a
    # failure of the program: the system calls fail with ENETDOWN or
    # ENXIO, and both directions then answer as a silent link would. A
    # frame sent is lost and receive answers nil. That was written so an
    # interface going down no longer stopped isis4r (2026-11-01), not to
    # time the adjacency out: what takes it down at once is Link::Carrier,
    # the kernel's link events, since ENETDOWN comes only when this end is
    # administratively down, and not when the far end loses carrier.
    # +errors+ counts what was absorbed, by Errno class name.
    class SocketTransport
      # What a link that is down, or gone, answers.
      LINK_DOWN = [Errno::ENETDOWN, Errno::ENXIO, Errno::ENODEV].freeze

      # The shortest receive timeout given to the socket. Router#step asks
      # for 0 to take what is already waiting; datalink-socket's Linux
      # backend (1.0, backends/linux.rb) reads nothing then: it selects
      # only while the time left is positive, and raises TimeoutError at
      # once. So a router whose first interfaces had a frame each turn
      # never read its last ones: on ti_lfa_too_deep's F, 33 interfaces,
      # toA27 to toA30 went unread and their adjacencies expired (#169,
      # 2026-11-30). A millisecond is enough for IO.select to look.
      POLL = 0.001

      attr_reader :socket, :errors

      def initialize(socket)
        @socket = socket
        @errors = Hash.new(0)
      end

      # The frame, or nil when the link is down and it was lost.
      def send(frame)
        @socket.send(frame)
        frame
      rescue *LINK_DOWN => e
        @errors[e.class.name] += 1
        nil
      end

      # The next frame, or nil if none arrived within +timeout+ seconds or
      # the link is down. With no timeout, the socket's own recv_timeout
      # applies; a timeout under POLL is POLL, so 0 takes a frame that is
      # waiting. A link that is down answers at once, so a caller that
      # polls waits for its own timer, not for the socket.
      def receive(timeout: nil)
        @socket.recv_timeout = [timeout, POLL].max unless timeout.nil?
        @socket.recv.frame
      rescue Datalink::TimeoutError
        nil
      rescue *LINK_DOWN => e
        @errors[e.class.name] += 1
        nil
      end

      def close
        @socket.close
      end
    end
  end
end
