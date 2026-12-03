# frozen_string_literal: true

module ISIS
  # Hello padding, RFC 1142 clauses 8.2.3 c and 8.4.1: a hello is "padded
  # (with trailing PAD options containing arbitrary valued octets) so that
  # the SNSDU containing the IIH PDU has a length of at least maxsize - 1
  # octets", and "Where possible the PDU should be padded to maxsize, but
  # if the PDU length is maxsize - 1 octets no padding is possible (or
  # required)", since "The minimum length of PAD which may be added is 2
  # octets". The point is that "an adjacency will only be formed between
  # systems which are capable of exchanging PDUs of length up to maxsize
  # octets".
  #
  # maxsize is the larger of dataLinkBlocksize and the originating LSP
  # buffer size of the hello's level (8.4.1), or of either level on a
  # point to point circuit (8.2.3 c). dataLinkBlocksize is the link's MTU
  # less the three LLC octets, from Router::Host; FRR 10.7.1 pads to the
  # same, a 1497 octet hello on a 1500 octet MTU (measured 2026-12-03).
  # A circuit with no MTU given pads to the buffer size alone.
  #
  # When to pad is the circuit's +hello_padding+, after FRR's `isis hello
  # padding` (frr-isisd.yang, 10.7.1: always, the default, disabled, and
  # during-adjacency-formation):
  #
  #   :always                       every hello; 8.4.1 for a LAN. On a
  #                                 point to point circuit 8.2.3 c asks
  #                                 only for the first IIH, and padding
  #                                 the rest asks nothing of the peer.
  #   :during_adjacency_formation   while no adjacency on the circuit is
  #                                 Up, as FRR counts it; on a point to
  #                                 point circuit that is the first IIHs,
  #                                 which is 8.2.3 c without an ISH.
  #   :disabled                     never.
  #
  # This is the hello builder's half; Tlv::Padding is only the TLV.
  module HelloPadding
    MODES = %i[always during_adjacency_formation disabled].freeze
    # A TLV value is at most 255 octets, so one Padding TLV adds 257.
    MAX_TLV = 257

    module_function

    # The mode named by +value+: a Symbol or a String as written in a
    # configuration, "during-adjacency-formation" included.
    def mode(value)
      return :always if value.nil?

      m = value.to_s.tr("-", "_").to_sym
      raise ArgumentError, "hello_padding is #{MODES.map { |x| x.to_s.tr('_', '-') }.join(', ')}, not #{value}" unless MODES.include?(m)

      m
    end

    # Whether a hello is padded now under +mode+, +up+ being whether an
    # adjacency on the circuit is Up.
    def pad?(mode, up:)
      mode == :always || (mode == :during_adjacency_formation && !up)
    end

    # Padding TLVs that take a PDU of +size+ octets to +maxsize+, or to
    # maxsize - 1 where one octet is all that is missing. None when the PDU
    # is already that long. Each TLV is encoded and measured as it is
    # chosen, so the total is what the octets say.
    def tlvs(size, maxsize)
      need = maxsize - size
      pads = []
      while need >= 2
        take = [need, MAX_TLV].min
        take -= 1 if need - take == 1 # leave two octets, an empty TLV, not one
        pad = Tlv::Padding.new(take - 2)
        need -= pad.encode.bytesize
        pads << pad
      end
      pads
    end
  end
end
