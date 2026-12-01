# frozen_string_literal: true

require "ipaddr"
require "socket"

module ISIS
  module Spf
    # A SID list compressed by RFC 9800's NEXT-CSID flavor (docs/design/
    # srv6.md, "Step 9's design", 9b), by the method section 6.2 gives as
    # an illustration, its steps S01 to S16, read 2026-12-01:
    #
    # * Each run of consecutive NEXT-CSID SIDs goes in containers. A
    #   container is the run's first SID, its Locator-Block then its
    #   Locator-Node and Function, and its Argument receives each following
    #   SID's Locator-Node and Function, most significant first (S04), while
    #   the SID's block is the container's and its LNFL fits what is left;
    #   else the container is pushed and the SID starts the next (S05 to
    #   S08). Unused bits stay 0 (6.3.4).
    # * After a run, the SID that follows is taken in whole, its node,
    #   function and argument, when it has a SID Structure, the same block,
    #   and LNL + FL + AL fits what is left (S10 to S15). That is the
    #   End.DT6 a repair ends on: 4.1, "the last CSID in the sequence is
    #   not required to have the NEXT-CSID flavor".
    # * A SID is in a run when its behaviour has the NEXT-CSID flavor, its
    #   structure is valid by 6.1, "LBL is not 0", "LNFL is not 0", and
    #   "AL equals 128-LBL-LNL-FL", and its argument is 0. "A SID with an
    #   unknown structure is not compressible": FRR 10.7.1 advertises its
    #   uN and uA with argument 0 (the design's "Measured on FRR 10.7.1"),
    #   which 6.1 calls invalid, so they go uncompressed, which section 4.1
    #   allows ("Each CSID container for NEXT-CSID is independent").
    # * Anything else is pushed as it is.
    #
    # REPLACE-CSID is not here: nothing isisd sends or the kernel takes
    # has it (measured in step 9).
    module NextCsid
      # One SID of the list: +sid+ its address, +behavior+ its codepoint,
      # +structure+ [block, node, function, argument] or nil.
      Segment = Struct.new(:sid, :behavior, :structure, keyword_init: true)

      # One SID of the compressed list, +sid+, and the SIDs of the given
      # list it carries, +segments+, in order.
      Container = Struct.new(:sid, :segments)

      module_function

      # Section 6.1's three conditions.
      def valid?(structure)
        return false unless structure

        block, node, function, argument = structure
        block.positive? && (node + function).positive? && argument == 128 - block - node - function
      end

      # Whether +segment+ can be in a NEXT-CSID run.
      def next_csid?(segment)
        ISIS::Srv6.behavior(segment.behavior)&.flavors&.include?("NEXT-CSID") && valid?(segment.structure) &&
          (bits(segment.sid) & mask(segment.structure[3])).zero?
      end

      # +segments+ compressed, as Containers.
      def compress(segments)
        out = []
        i = 0
        while i < segments.size
          s = segments[i]
          i += 1
          unless next_csid?(s)
            out << Container.new(s.sid, [s.sid])
            next
          end

          c = start(s)
          while i < segments.size && next_csid?(segments[i])
            t = segments[i]
            i += 1
            if same_block?(c, t) && lnfl(t) <= c[:left]
              put(c, t, lnfl(t))
            else
              out << finish(c)
              c = start(t)
            end
          end
          if (t = segments[i]) && t.structure && same_block?(c, t) && whole(t) <= c[:left]
            put(c, t, whole(t))
            i += 1
          end
          out << finish(c)
        end
        out
      end

      # S01: a container from +s+, with its argument's length left.
      def start(s)
        { block: s.structure[0], bits: bits(s.sid), left: s.structure[3], segments: [s.sid] }
      end

      # S04, and S13 with +n+ a whole SID's bits after the block: +t+'s
      # first +n+ bits after its block, at the top of what is left.
      def put(c, t, n)
        value = (bits(t.sid) >> (128 - t.structure[0] - n)) & mask(n)
        c[:bits] |= value << (c[:left] - n)
        c[:left] -= n
        c[:segments] << t.sid
      end

      def finish(c) = Container.new(IPAddr.new(c[:bits], Socket::AF_INET6).to_s, c[:segments])

      def same_block?(c, t)
        t.structure[0] == c[:block] && (bits(t.sid) >> (128 - c[:block])) == (c[:bits] >> (128 - c[:block]))
      end

      def lnfl(t) = t.structure[1] + t.structure[2]

      def whole(t) = t.structure[1] + t.structure[2] + t.structure[3]

      def bits(sid) = IPAddr.new(sid).to_i

      def mask(n) = (1 << n) - 1
    end
  end
end
