# frozen_string_literal: true

module ISIS
  # A broadcast circuit at one level: LAN hellos, the adjacencies they make,
  # and the election of the LAN Designated Intermediate System. RFC 1142
  # clauses 8.4.1 to 8.4.4. A system that runs both levels on a LAN runs
  # one of these per level, each with its own adjacencies, hello timer,
  # election and database, both with circuit_type :l1l2 so their hellos
  # say so, which is how clause 8.4.1 describes them: "Separate
  # adjacencies shall be created by the receipt of Level 1 and Level 2 LAN
  # IIH PDUs."
  #
  # Everything that varies is injected, as for P2pCircuit: the transport,
  # the scheduler and its clock, and the log. Each step is a method a test
  # can replace on one object: build_hello, transmit, receive_hello, elect,
  # receive_lsp and receive_snp.
  #
  # The update process is UpdateProcess's, for a broadcast circuit (RFC
  # 1142 clause 7.3.15): the DIS sends a CSNP every completeSNPInterval, and
  # one when it becomes DIS; the others send a PSNP every
  # partialSNPInterval with the entries SSN marks; LSPs with SRM set go out
  # one every minimumBroadcastLSPTransmissionInterval, and SRM is cleared as
  # each goes. LSPs and SNPs are taken only from a neighbour whose adjacency
  # is Up.
  #
  # With an Originator, this circuit puts the pseudonode, the DIS's LAN ID,
  # in this system's LSP once there is a DIS (clause 7.3.7), and while this
  # system is DIS it generates the pseudonode LSP (clause 7.3.8), through a
  # Pseudonode. At Level 2 the same holds with the Level 2 clauses, 7.3.9
  # and 7.3.10, and the originator's database must be this level's.
  #
  # A DIS that resigns purges its pseudonode LSP, and one that takes over
  # purges its predecessor's (clause 7.2.3).
  #
  class LanCircuit
    include UpdateProcess
    include Bfd::Circuit

    # RFC 1142 annex defaults: "iSISHelloTimer-Default INTEGER ::= 3",
    # "dRISISHelloTimer-Default INTEGER ::= 1",
    # "l1IntermediateSystemPriority-Default INTEGER ::= 64", and clause
    # 7.3.21's ISISHoldingMultiplier, 10.
    HELLO_INTERVAL = 3
    DIS_HELLO_INTERVAL = 1
    HOLDING_MULTIPLIER = 10
    PRIORITY = 64
    # Clause 8.4.3: a hello goes out when its contents change, but only
    # "when at least 1 second has transpired since the last transmission".
    MINIMUM_HELLO_SPACING = 1
    # RFC 1142 annex defaults: "completeSNPInterval-Default INTEGER ::= 10"
    # and "partialSNPInterval-Default INTEGER ::= 2", in seconds, and
    # "minimumBroadcastLSPTransmissionInterval-Default INTEGER ::=33", which
    # its attribute defines "in milliseconds".
    COMPLETE_SNP_INTERVAL = 10
    PARTIAL_SNP_INTERVAL = 2
    MINIMUM_BROADCAST_LSP_TRANSMISSION_INTERVAL = 0.033

    # A LAN ID as routers print it, "1921.6800.1001.01": the System ID in
    # groups of four hex digits, then the circuit octet. A convention.
    def self.lan_id_text(octets)
      hex = octets.unpack1("H*")
      (hex[0...-2].scan(/.{1,4}/) + [hex[-2..]]).join(".")
    end

    # One neighbour on the LAN, keyed by its LAN address (clause 8.4.1.4).
    # +ip_addresses+ is what its hellos carry in TLV 132 (RFC 1195 5.3.1),
    # and +ipv6_addresses+ in TLV 232, link-local only (RFC 5308 section 3).
    # The bfd_ fields are BFD's (Bfd::Circuit), as P2pCircuit::Neighbor's;
    # +listed+ is whether its last hello listed this system's LAN address,
    # which an adjacency held in Initializing for BFD comes Up on.
    Neighbor = Struct.new(:system_id, :snpa, :state, :priority, :holding_time, :lan_id, :areas, :expiry,
                          :ip_addresses, :ipv6_addresses, :listed, :bfd_pairs, :bfd_sessions, :bfd_seen_up) do
      def system_id_s
        system_id.unpack1("H*").scan(/.{1,4}/).join(".")
      end

      def lan_id_s
        LanCircuit.lan_id_text(lan_id)
      end
    end

    attr_reader :circuit_type, :name, :level, :system_id, :snpa, :neighbors, :log, :scheduler, :transport, :dis, :database,
                :originator, :pseudonode
    attr_accessor :areas, :priority, :hello_interval, :dis_hello_interval, :hello_multiplier, :hello_key, :metric,
                  :area_key, :decision
    # This end's IPv6 link-local addresses, sent in the hellos' TLV 232.
    # The router sets them again when the host's change (Router#
    # refresh_link_locals); the next hello carries them.
    attr_accessor :ipv6_addresses

    def initialize(transport:, scheduler:, log:, name:, system_id:, snpa:, level: 1, areas: ["49.0001"],
                   priority: PRIORITY, local_circuit_id: 1, hello_interval: HELLO_INTERVAL,
                   dis_hello_interval: DIS_HELLO_INTERVAL, hello_multiplier: HOLDING_MULTIPLIER,
                   ip_addresses: [], ipv6_addresses: [], protocols: [:ipv4], hello_key: nil, database: nil, originator: nil,
                   metric: 10, area_key: nil, complete_snp_interval: COMPLETE_SNP_INTERVAL,
                   partial_snp_interval: PARTIAL_SNP_INTERVAL,
                   lsp_transmission_interval: MINIMUM_BROADCAST_LSP_TRANSMISSION_INTERVAL, circuit_type: nil,
                   bfd: nil, bfd_interface: nil, bfd_tlv: nil, hello_padding: :always,
                   data_link_blocksize: nil)
      raise ArgumentError, "a LAN circuit is Level 1 or Level 2, not #{level.inspect}" unless [1, 2].include?(level)
      # The Circuit Type its hellos carry: :l1 or :l1l2 at Level 1, :l2 or
      # :l1l2 at Level 2. :l1l2 says this system runs both levels on the
      # link, with a circuit for each (RFC 1142 9.5 and 9.6: "3 both Level 1
      # and Level 2 (sender is Level 2 Intermediate system, and will use this
      # link both for Level 1 and Level 2 traffic)").
      circuit_type ||= level == 2 ? :l2 : :l1
      unless [level == 2 ? :l2 : :l1, :l1l2].include?(circuit_type)
        raise ArgumentError, "a Level #{level} circuit's hellos are not circuit type #{circuit_type.inspect}"
      end
      if originator && originator.level != level
        raise ArgumentError, "the originator's database is Level #{originator.level}, and this circuit is Level #{level}"
      end

      @transport = transport
      @scheduler = scheduler
      @log = log
      @name = name
      @level = level
      @circuit_type = circuit_type
      @system_id = Pdu.dotted_octets(system_id)
      @snpa = snpa.is_a?(Datalink::MAC) ? snpa : Datalink::MAC.new(snpa)
      @areas = areas
      @priority = priority
      @local_circuit_id = local_circuit_id
      @hello_interval = hello_interval
      @dis_hello_interval = dis_hello_interval
      @hello_multiplier = hello_multiplier
      @ip_addresses = ip_addresses
      # RFC 5308 section 3: link-local addresses only, in hellos.
      @ipv6_addresses = ipv6_addresses
      @protocols = protocols
      @hello_key = hello_key
      @hello_padding = HelloPadding.mode(hello_padding)
      @data_link_blocksize = data_link_blocksize
      setup_bfd(bfd, bfd_interface, bfd_tlv)
      @neighbors = {} # LAN address as a String => Neighbor
      @carrier = true
      @dis = nil      # nil, :self, or the Neighbor elected
      @electing = false
      @hello_timer = nil
      @pending_hello = nil
      @last_hello_at = nil
      @database = database || Database.new(level: level, clock: scheduler.clock, scheduler: scheduler, log: log)
      @database.attach(self)
      @metric = metric
      @area_key = area_key
      @complete_snp_interval = complete_snp_interval
      @partial_snp_interval = partial_snp_interval
      @lsp_transmission_interval = lsp_transmission_interval
      @psnp_timer = @csnp_timer = @srm_timer = nil
      @originator = originator
      @pseudonode = nil
      return unless originator

      @pseudonode = Pseudonode.new(circuit: self, database: @database, scheduler: scheduler, log: log,
                                   metric_style: originator.metric_style, area_key: originator.area_key,
                                   refresh_interval: originator.refresh_interval,
                                   minimum_interval: originator.minimum_interval,
                                   lsp_generation: originator.lsp_generation,
                                   buffer_size: originator.buffer_size, is_type: originator.is_type)
      @database.add_generator(@pseudonode)
      originator.attach(self)
    end

    # Clause 8.4.4: "Commence sending IIH PDUs with the LAN ID field set to
    # the concatenation of its own systemID and its locally assigned one
    # octet Local Circuit ID", and "After waiting iSISHelloTimer * 2
    # seconds, run the ... Designated Intermediate System election".
    def start
      periodic_hello
      @election_timer = @scheduler.after(@hello_interval * 2) do
        @electing = true
        @log.debug("election starts, #{@hello_interval * 2} s after the circuit (RFC 1142 8.4.4 d)", circuit: @name)
        elect
      end
      start_psnp_timer
      start_csnp_timer
      self
    end

    # Stops the timers. A pseudonode this system ran is purged in the
    # database first, though with the timers gone the purge is not sent.
    def stop
      @pseudonode&.stop
      [@hello_timer, @pending_hello, @election_timer, @psnp_timer, @csnp_timer, @srm_timer].each { |t| t&.cancel }
      @neighbors.each_value { |n| n.expiry&.cancel }
      @hello_timer = @pending_hello = @election_timer = @psnp_timer = @csnp_timer = @srm_timer = nil
      self
    end

    # Whether it is sending hellos: started and not stopped.
    def hellos? = !@hello_timer.nil?

    # Whether the link can carry frames, as the host last said (Router#
    # carrier_changed, from Link::Carrier). True until told otherwise.
    def carrier? = @carrier

    # The link lost carrier: every neighbour is gone now, not when its
    # holding time runs out (8.4.1.5 is all a silent link can tell), and
    # the election runs without them, so a DIS resigns and purges its
    # pseudonode (7.2.3). Frames are ignored until carrier returns. Our
    # reading, as FRR's isisd takes a circuit down on zebra's interface
    # down. Returns the neighbours dropped.
    def carrier_lost
      return [] if @carrier == false

      @carrier = false
      @log.info("carrier lost", circuit: @name, kind: :carrier, up: false)
      @neighbors.keys.each { |key| drop(key, :carrier, "carrier lost on #{@name}") }
    end

    # Carrier is back: a hello now, so the neighbours hear from this
    # system without waiting for the timer (8.4.3 b's spacing applies).
    def carrier_restored
      return if @carrier

      @carrier = true
      @log.info("carrier back", circuit: @name, kind: :carrier, up: true)
      hello_contents_changed if hellos?
    end

    # For UpdateProcess: a broadcast circuit.
    def broadcast?
      true
    end

    # The originators whose LSPs this circuit may receive copies of: this
    # system's own and the database's, the pseudonodes of its LANs among
    # them, this one's too.
    def generators
      [@originator].compact + @database.generators
    end

    # What this circuit puts in its system's IS reachability: the
    # pseudonode, the DIS's LAN ID, at the circuit's metric, once there is
    # a DIS. Clause 7.3.7 names "the l1CircuitIDs" of broadcast circuits.
    # Nil with no DIS, and nil while the DIS reports a LAN ID whose circuit
    # octet is zero, which names no pseudonode: measured on FRR 8.4.4, whose
    # first hellos carry a LAN ID of zeros until its own election.
    #
    # The third element is this end's first TLV 132 address, for sub-TLV 6
    # (RFC 5305 section 3.2). No sub-TLV 8: section 3.3 asks for it "on
    # point-to-point adjacencies", and the pseudonode has no address.
    def is_neighbor
      return nil if @dis.nil? || lan_id.getbyte(-1).zero?

      [lan_id, @metric, { interface: @ip_addresses.first }.compact]
    end

    # The first hops for the Decision Process: each neighbour Up, at the
    # circuit's metric. Clause 7.2.7 ranks by "l1CircuitID" or
    # "l2CircuitID", this circuit's, the same for every adjacency on it, so
    # "lANAddress" decides between two from one system.
    def spf_adjacencies
      up_neighbors.map { |n| [(n.system_id + "\x00".b).b, @metric, spf_adjacency(n)] }
    end

    # Annex C.2.4 step 0 i, the pseudonode LSP "for that circuit", with the
    # adjacency to the DIS, which the systems it lists and this system has
    # no adjacency to are reached through. Nil while this system is DIS,
    # with no DIS, or with the DIS's adjacency not Up.
    def spf_broadcast
      return nil unless @dis.is_a?(Neighbor) && @dis.state == :up && !lan_id.getbyte(-1).zero?

      [lan_id, @metric, spf_adjacency(@dis)]
    end

    def spf_adjacency(neighbor)
      Spf::Adjacency.new(circuit: @name, neighbor: neighbor.system_id.b, circuit_id: @local_circuit_id,
                         lan_address: neighbor.snpa.to_s, address: neighbor.ip_addresses&.first,
                         address6: neighbor.ipv6_addresses&.first)
    end

    # The originator generated +entry+: set SRM for it here, with an
    # adjacency up (RFC 1142 7.3.5, 7.3.6).
    def flood(entry)
      set_srm(entry) unless up_neighbors.empty?
    end

    def dis?
      @dis == :self
    end

    # The LAN ID this system reports: its own while it is the DIS or there
    # is none, the DIS's otherwise (clause 8.4.4).
    def lan_id
      @dis.is_a?(Neighbor) ? @dis.lan_id : own_lan_id
    end

    # This system's ID and its Local Circuit ID: the LAN ID it reports while
    # it is DIS, and so its pseudonode's ID.
    def own_lan_id
      (@system_id + [@local_circuit_id].pack("C")).b
    end

    def lan_id_s
      LanCircuit.lan_id_text(lan_id)
    end

    def up_neighbors
      @neighbors.values.select { |n| n.state == :up }
    end

    # Clause 8.4.3: "ISISHoldingMultiplier * iSISHelloTimer", and
    # dRISISHelloTimer in place of iSISHelloTimer for a DIS.
    def holding_time
      [current_hello_interval * @hello_multiplier, 0xffff].min
    end

    # The hello this circuit sends now. Clause 8.4.1: "the transmitting
    # Intermediate system's ID, holding timer, Level n Priority and
    # manualAreaAddresses, plus a list containing the lANAddresses of all
    # the adjacencies ... (in state Initialising or Up)".
    def build_hello
      tlvs = [Tlv::AreaAddresses.new(@areas), Tlv::ProtocolsSupported.new(@protocols)]
      tlvs << Tlv::IpInterfaceAddresses.new(@ip_addresses) unless @ip_addresses.empty?
      tlvs << Tlv::Ipv6InterfaceAddresses.new(@ipv6_addresses) unless @ipv6_addresses.empty?
      tlvs.concat(bfd_tlvs)
      # RFC 6213 3.2: "On a LAN circuit whenever "ISIS_NEIGHBOR_USEABLE" is
      # "FALSE", the IS Neighbors TLV advertising the Media Access Control
      # (MAC) address of the neighbor MUST be omitted in all transmitted
      # IIHs." While the adjacency is not Up: Bfd::Circuit says why.
      listed = @neighbors.values.reject { |n| bfd_hidden?(n) }.map(&:snpa)
      tlvs << Tlv::IsNeighbors.new(listed) unless listed.empty?
      hello = lan_hello(tlvs)
      return hello unless HelloPadding.pad?(@hello_padding, up: !up_neighbors.empty?)

      # Clause 8.4.1: padded to maxsize, measured on the hello as built.
      lan_hello(tlvs + HelloPadding.tlvs(hello.encode.bytesize, hello_maxsize))
    end

    # Clause 8.4.1: maxsize for a Level n hello is the larger of
    # dataLinkBlocksize, when the host gave the link's MTU, and
    # originatingLnLSPBufferSize.
    def hello_maxsize
      [@data_link_blocksize, @originator ? @originator.buffer_size : Originator::LSP_BUFFER_SIZE].compact.max
    end

    attr_reader :hello_padding

    def lan_hello(tlvs)
      hello = Pdu::LanHello.new(level: @level, circuit_type: @circuit_type,
                                source_id: Octets.new(@system_id), holding_time: holding_time,
                                priority: @priority, lan_id: Octets.new(lan_id),
                                tlvs: Receive::Authentication.keyed(tlvs, @hello_key))
      hello.key = @hello_key
      hello
    end

    def send_hello
      @last_hello_at = @scheduler.now
      transmit(build_hello)
    end

    # Hand one PDU to the transport, framed for AllL1ISs or AllL2ISs.
    def transmit(pdu, dst: Link.all_iss(@level))
      dst = Datalink::MAC.new(dst) unless dst.is_a?(Datalink::MAC)
      payload = Link.llc.wrap(pdu.encode)
      @transport.send(Datalink::Frame.ieee_802_3(dst: dst, src: @snpa, payload: payload))
      @log.trace(:sent, @name, pdu, dst.to_s)
      pdu
    end

    def poll(timeout: nil)
      count = 0
      while (frame = @transport.receive(timeout: timeout))
        count += 1
        receive_frame(frame)
      end
      count
    end

    def receive_frame(frame)
      return @log.debug("frame ignored: no carrier", circuit: @name) unless @carrier

      sdu = frame.sdu
      return @log.debug("not IS-IS LLC, ignored", circuit: @name) unless Link.isis_llc?(sdu)

      _llc, octets = Datalink::LLC.parse(sdu)
      pdu = Pdu.factory(Octets.new(octets))
      @log.trace(:received, @name, pdu, frame.src.to_s)
      case pdu
      when Pdu::LanHello then receive_hello(pdu, frame.src)
      when Pdu::Lsp, Pdu::Csnp, Pdu::Psnp then receive_update(pdu, frame.src)
      else @log.debug("#{pdu_name(pdu)} ignored on a LAN circuit", circuit: @name)
      end
    end

    # An LSP or SNP from +snpa+, handed to the update process when it may
    # change anything. Returns what was done, or why not, as a Symbol.
    def receive_update(pdu, snpa)
      unless pdu.level == @level
        @log.debug("Level #{pdu.level.inspect} #{pdu_name(pdu)} ignored on a Level #{@level} circuit", circuit: @name)
        return :level
      end
      # No clause in 7.3.15 asks this; isis4r takes LSPs and SNPs only from
      # a neighbour it has an adjacency Up with, as on a point to point
      # circuit.
      neighbor = @neighbors[snpa.to_s]
      unless neighbor&.state == :up
        @log.debug("#{pdu_name(pdu)} from #{snpa} ignored: no adjacency up with it", circuit: @name)
        return :no_adjacency
      end
      # Clause 7.3.17: "only the Designated Intermediate System of the
      # appropriate level shall respond to the PSNP."
      if pdu.is_a?(Pdu::Psnp) && !dis?
        @log.debug("PSNP from #{neighbor.system_id_s} ignored: only the DIS responds (RFC 1142 7.3.17)",
                   circuit: @name)
        return :not_dis
      end

      pdu.is_a?(Pdu::Lsp) ? receive_lsp(pdu) : receive_snp(pdu)
    end

    # What a received LAN hello changes. Returns what was done, or the
    # reason it was refused, as a Symbol.
    def receive_hello(hello, snpa)
      if hello.level != @level
        @log.debug("Level #{hello.level} hello ignored on a Level #{@level} circuit", circuit: @name)
        return :level
      end

      if hello.source_id == @system_id
        @log.debug("own hello, ignored", circuit: @name)
        return :own
      end
      # Clause 8.4.1.1 b.
      if hello.source_id.bytesize != @system_id.bytesize
        return refuse(:id_length, "ID Length #{hello.source_id.bytesize} octets, ours is #{@system_id.bytesize} " \
                                  "(RFC 1142 8.4.1.1 b)")
      end
      # Clause 9.5: circuit type 0, "the entire PDU shall be ignored".
      return refuse(:circuit_type, "circuit type 0 is reserved (RFC 1142 9.5)") if hello.circuit_type == 0
      # Clause 8.4.1.1 c, and RFC 5304 section 2.
      if (why = Receive::Authentication.refusal(hello, @hello_key, "RFC 1142 8.4.1.1 c"))
        return refuse(:authentication, why)
      end

      key = snpa.to_s
      their_areas = hello.tlvs.select { |t| t.is_a?(Tlv::AreaAddresses) }.flat_map { |t| t.areas.map(&:to_s) }
      # Clause 8.4.1.2: a Level 1 hello with no area in common rejects the
      # adjacency. Clause 8.4.1.3: a Level 2 one is accepted.
      if @level == 1 && (their_areas & normalized_areas).empty?
        return drop(key, :area, "no area in common: theirs #{their_areas.join(', ')}, ours #{@areas.join(', ')} " \
                                "(RFC 1142 8.4.1.2)")
      end

      neighbor = @neighbors[key]
      if neighbor && neighbor.system_id != hello.source_id
        drop(key, :replaced, "hello from #{hello.source_id_s} at #{key}, which was #{neighbor.system_id_s}")
        neighbor = nil
      end
      action = neighbor ? :updated : :new
      unless neighbor
        # Clause 8.4.1.5: "set the state of the adjacency to initialising".
        neighbor = @neighbors[key] = Neighbor.new(hello.source_id, snpa, :initializing)
        @log.info("adjacency with #{neighbor.system_id_s} at #{key} down -> initializing", circuit: @name,
                  kind: :adjacency, neighbor: neighbor.system_id_s, from: :down, to: :initializing)
      end
      # Clauses 8.4.1.4 and 8.4.1.5 b: holding time, priority and areas from
      # the PDU, and the LAN ID it reports, for the election.
      neighbor.priority = hello.priority
      neighbor.holding_time = hello.holding_time
      neighbor.lan_id = hello.lan_id
      neighbor.areas = their_areas
      addresses = [neighbor.ip_addresses, neighbor.ipv6_addresses]
      neighbor.ip_addresses = hello.tlvs.select { |t| t.is_a?(Tlv::IpInterfaceAddresses) }
                                   .flat_map { |t| t.addresses.map(&:to_s) }
      neighbor.ipv6_addresses = hello.tlvs.select { |t| t.is_a?(Tlv::Ipv6InterfaceAddresses) }
                                     .flat_map { |t| t.addresses.map(&:to_s) }
      neighbor.bfd_pairs = bfd_pairs_of(hello)
      bfd_sync(neighbor)
      restart_holding_timer(key, neighbor) if bfd_holds_time?(neighbor)
      # The next hop's address comes from TLVs 132 and 232, so a route
      # through a neighbour Up moves when they do.
      if neighbor.state == :up && addresses != [neighbor.ip_addresses, neighbor.ipv6_addresses]
        @decision&.changed("addresses of #{neighbor.system_id_s} on #{@name} changed")
      end

      listed = hello.neighbors.any? { |n| n.to_s == @snpa.to_s }
      neighbor.listed = listed
      if listed && neighbor.state != :up && bfd_blocked?(neighbor)
        # RFC 6213 3.2: ""ISIS_NEIGHBOR_USEABLE" MUST be "TRUE" before the
        # adjacency can transition from "INIT" to "UP" state."
        @log.debug("adjacency with #{neighbor.system_id_s} held in initializing: BFD required and not usable " \
                   "(RFC 6213 3.2)", circuit: @name)
      elsif listed && neighbor.state != :up
        # Clause 8.4.1.5: "When R reports this circuit's lANAddress ... set
        # the adjacency's state to Up".
        transition(neighbor, :up, "it lists our LAN address #{@snpa}")
      elsif !listed && neighbor.state == :up
        # "If ... this system's lANAddress is no longer in N's IIH PDU, ...
        # set the adjacency's state to initialising".
        transition(neighbor, :initializing, "it no longer lists our LAN address #{@snpa}")
      end
      hello_contents_changed if action == :new
      elect
      action
    end

    # Clause 8.4.4: the DIS is "the highest priority Intermediate system ...
    # with numerically highest MAC source lANAddress breaking ties", among
    # this system and the neighbours Up. This system does not declare
    # itself DIS "until it has at least one Up ... adjacency". Returns the
    # result: nil, :self or a Neighbor.
    def elect
      return @dis unless @electing

      candidates = up_neighbors.map { |n| [n.priority, mac_octets(n.snpa), n] }
      winner =
        if candidates.empty?
          nil
        else
          best = (candidates + [[@priority, mac_octets(@snpa), :self]]).max_by { |p, mac, _| [p, mac] }
          best.last
        end
      if same_dis?(winner)
        # The same DIS reporting another LAN ID changes what this system
        # reports too (clause 8.4.4), so the next hello differs.
        if @reported_lan_id && @reported_lan_id != lan_id
          @log.info("LAN ID #{LanCircuit.lan_id_text(@reported_lan_id)} -> #{lan_id_s}: " \
                    "the DIS now reports it (RFC 1142 8.4.4)", circuit: @name, kind: :dis, lan_id: lan_id_s)
          hello_contents_changed
          @originator&.changed("LAN ID on #{@name} now #{lan_id_s} (RFC 1142 7.3.7)")
        end
      else
        change_dis(winner)
      end
      @reported_lan_id = lan_id
      @dis
    end

    private

    def normalized_areas
      @areas.map { |a| AreaAddress.new(a).to_s }
    end

    def current_hello_interval
      dis? ? @dis_hello_interval : @hello_interval
    end

    # Clause 7.1.5: addresses compare numerically on their encoded form.
    # Six octets each, so the octet strings compare as numbers.
    def mac_octets(mac)
      [mac.to_s.delete(":")].pack("H*")
    end

    def same_dis?(winner)
      return @dis.equal?(winner) if winner.nil? || winner == :self || @dis.nil? || @dis == :self

      @dis.snpa.to_s == winner.snpa.to_s
    end

    def change_dis(winner)
      before = @dis
      @dis = winner
      describe = lambda do |d|
        case d
        when nil then "none"
        when :self then "this system (priority #{@priority}, #{@snpa})"
        else "#{d.system_id_s} (priority #{d.priority}, #{d.snpa})"
        end
      end
      @log.info("Level #{@level} DIS #{describe.call(before)} -> #{describe.call(winner)}; LAN ID #{lan_id_s} " \
                "(RFC 1142 8.4.4)", circuit: @name, kind: :dis, from: describe.call(before), to: describe.call(winner),
                                    lan_id: lan_id_s)
      # Clause 8.4.3 c: a hello when this system becomes or resigns as DIS,
      # and the hello timer reset, since the interval changes with it.
      if before == :self || winner == :self
        @hello_timer&.cancel
        periodic_hello
      else
        hello_contents_changed
      end
      if winner == :self
        purge_previous_pseudonode(before)
        @pseudonode&.start
        # Not asked by clause 7.3.15.3, which sends one every
        # completeSNPInterval: one at once, so the LAN need not wait for
        # the first.
        send_csnp
      elsif before == :self
        @pseudonode&.stop
      end
      @originator&.changed("Level #{@level} DIS on #{@name} now #{describe.call(winner)} (RFC 1142 7.3.7)")
      @decision&.changed("Level #{@level} DIS on #{@name} now #{describe.call(winner)}")
    end

    # Clause 7.2.3: "When an Intermediate system declares itself as
    # designated Intermediate system and it is in possession of a Link State
    # PDU of the same level issued by the previous Designated Intermediate
    # System for that circuit (if any), it shall initiate a network wide
    # purge of that (or those) Link State PDU(s)". LSP Number 0 only, the
    # one a pseudonode this side has seen uses.
    def purge_previous_pseudonode(before)
      return unless before.is_a?(Neighbor) && before.lan_id && !before.lan_id.getbyte(-1).zero?

      held = @database[(before.lan_id + "\x00".b).b]
      return if held.nil? || held.placeholder? || held.remaining_lifetime.zero?

      @database.purge(held, "the previous DIS's pseudonode, this system is now DIS on #{@name} (RFC 1142 7.2.3)",
                      retain: Database::MAX_AGE)
    end

    # The PSNP timer, clause 7.3.15.4 a: "every partialSNPInterval seconds
    # ... with jitter applied as described in 10.1", from a system that is
    # not DIS.
    def start_psnp_timer
      @psnp_timer = @scheduler.after(@scheduler.jittered(@partial_snp_interval)) do
        send_psnp unless dis? || up_neighbors.empty?
        start_psnp_timer
      end
    end

    # The CSNP timer, clause 7.3.15.3 a: every completeSNPInterval, from the
    # DIS, jittered as clause 10.1 asks of "all periodic timers, the
    # expiration of which can cause the transmission of PDUs".
    def start_csnp_timer
      @csnp_timer = @scheduler.after(@scheduler.jittered(@complete_snp_interval)) do
        send_csnp if dis?
        start_csnp_timer
      end
    end

    # The adjacencies Up changed: the pseudonode LSP lists them, and with
    # none left nothing is owed on the circuit.
    def up_changed(why)
      @pseudonode.changed("#{why} (RFC 1142 7.3.8)") if dis? && @pseudonode
      @decision&.changed("#{why} on #{@name}")
      clear_update_state if up_neighbors.empty?
    end

    def transition(neighbor, to, why)
      from = neighbor.state
      neighbor.state = to
      @log.info("adjacency with #{neighbor.system_id_s} at #{neighbor.snpa} #{from} -> #{to}: #{why} " \
                "(RFC 1142 8.4.1.5)", circuit: @name, kind: :adjacency, neighbor: neighbor.system_id_s,
                                      from: from, to: to)
      bfd_sync(neighbor)
      up_changed("adjacency with #{neighbor.system_id_s} #{to}")
    end

    # The hello timer, clause 8.4.3 a: iSISHelloTimer with jitter applied
    # as described in 10.1. The DIS's dRISISHelloTimer is not jittered: "In
    # this case jitter is not applied, since it would result in intervals
    # of less than one second" (the clause's footnote). Each level's
    # circuit has its own timer, "separately jittered".
    def periodic_hello
      @pending_hello&.cancel
      @pending_hello = nil
      send_hello
      wait = dis? ? @dis_hello_interval : @scheduler.jittered(@hello_interval)
      @hello_timer = @scheduler.after(wait) { periodic_hello }
    end

    # Clause 8.4.3 b: a hello whose contents would differ goes out now, or
    # once a second has passed since the last, without resetting the timer.
    def hello_contents_changed
      return if @pending_hello

      wait = @last_hello_at ? @last_hello_at + MINIMUM_HELLO_SPACING - @scheduler.now : 0
      if wait.positive?
        @pending_hello = @scheduler.after(wait) do
          @pending_hello = nil
          send_hello
        end
      else
        send_hello
      end
    end

    # Clause 8.4.1.5: "If a neighbour is not heard from in that time, the
    # IS shall purge it from the database".
    def restart_holding_timer(key, neighbor)
      neighbor.expiry&.cancel
      seconds = neighbor.holding_time
      neighbor.expiry = @scheduler.after(seconds) do
        drop(key, :expired, "holding time of #{seconds} s expired without a hello (RFC 1142 8.4.1.5)")
      end
    end

    def drop(key, reason, why)
      neighbor = @neighbors.delete(key)
      if neighbor
        neighbor.expiry&.cancel
        bfd_release(neighbor)
        @log.info("adjacency with #{neighbor.system_id_s} at #{key} #{neighbor.state} -> down: #{why}",
                  circuit: @name, kind: :adjacency, neighbor: neighbor.system_id_s, from: neighbor.state,
                  to: :down, reason: reason)
        hello_contents_changed
        up_changed("adjacency with #{neighbor.system_id_s} down") if neighbor.state == :up
        elect
      else
        @log.info("hello refused: #{why}", circuit: @name, kind: :refused, reason: reason)
      end
      reason
    end

    def refuse(reason, why)
      @log.info("hello refused: #{why}", circuit: @name, kind: :refused, reason: reason)
      reason
    end

    # For Bfd::Circuit.
    def bfd_neighbors = @neighbors.values

    # RFC 5882 10.1.2: the hold timer's path, with reason bfd.
    def bfd_drop(neighbor, why)
      drop(neighbor.snpa.to_s, :bfd, "#{why} (RFC 5882 10.1.2, RFC 6213 3.2)")
    end

    def bfd_hello_changed
      hello_contents_changed if hellos?
    end

    # +n+ may have become usable or stopped being: whether TLV 6 lists it
    # changes, and an adjacency held in Initializing for BFD comes Up once
    # its neighbour lists this system (RFC 1142 8.4.1.5).
    def bfd_usable_changed(n)
      if n.state != :up && n.listed && !bfd_blocked?(n)
        transition(n, :up, "it lists our LAN address #{@snpa}, and BFD is usable (RFC 6213 3.2)")
        elect
      end
      bfd_hello_changed
    end
  end
end
