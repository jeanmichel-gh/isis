# frozen_string_literal: true

require_relative "../../test_helper"

# UpdateProcess on its own, in a host that is broadcast or not: the
# places RFC 1142 clause 7.3.15 says "if C is a non-broadcast circuit".
# The circuits' own tests run it end to end.
class TestUpdateProcess < Minitest::Test
  # The least a circuit provides: its name, ID, database, log, scheduler
  # and key, and transmit, which here keeps what was sent.
  class Host
    include ISIS::UpdateProcess

    attr_reader :database, :sent, :sent_at
    attr_accessor :area_key, :generators

    def initialize(broadcast:, scheduler:, log:, name: "h-eth0", database: nil)
      @broadcast = broadcast
      @name = name
      @system_id = ISIS::Pdu.dotted_octets("0000.0000.000a")
      @scheduler = scheduler
      @log = log
      @database = database || ISIS::Database.new(level: 1, clock: scheduler.clock)
      @database.attach(self)
      @area_key = nil
      @generators = []
      @lsp_transmission_interval = 5
      @sent = []
      @sent_at = []
    end

    def broadcast?
      @broadcast
    end

    def level
      1
    end

    # As a circuit with an adjacency up does.
    def flood(entry)
      set_srm(entry)
    end

    def transmit(pdu)
      @sent << pdu
      @sent_at << [pdu, @scheduler.now]
      pdu
    end
  end

  ID = "0000.0000.00cc.00-00"
  # A point-to-point circuit sends a newly flagged LSP this long after.
  HOLD = ISIS::UpdateProcess::FLOOD_HOLD

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    TestLogs.heading(name)
  end

  def host(broadcast, name: "h-eth0", database: nil)
    log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    Host.new(broadcast: broadcast, scheduler: @scheduler, log: log, name: name, database: database)
  end

  # Two circuits on one database: C, where the LSP comes in, and another.
  def two_circuits(broadcast)
    c = host(broadcast)
    [c, host(broadcast, name: "h-eth1", database: c.database)]
  end

  def lsp(sequence = 5)
    ISIS::Pdu::Lsp.new(level: 1, lsp_id: ID, lifetime: 1200, sequence: sequence,
                       tlvs: [ISIS::Tlv::AreaAddresses.new("49.0001")])
  end

  def entry(h)
    h.database[ISIS::Pdu.lsp_id_octets(ID)]
  end

  # A PSNP reporting the LSP at +sequence+.
  def snp(sequence)
    reported = lsp(sequence)
    ISIS::Pdu::Psnp.new(level: 1, source_id: "0000.0000.000b.00",
                        tlvs: [ISIS::Tlv::LspEntries.new([ISIS::Tlv::LspEntries::Entry.new(1200, reported.lsp_id,
                                                                                            sequence,
                                                                                            reported.checksum)])])
  end

  def with_srm(h, sequence = 5)
    e = h.database.entry(lsp(sequence).lsp_id).store(lsp(sequence))
    e.srm << "h-eth0"
    e
  end

  # LSPs flagged on +h+, one per System ID in +ids+, each at sequence 5.
  def flag(h, ids)
    ids.map do |id|
      l = ISIS::Pdu::Lsp.new(level: 1, lsp_id: "#{id}.00-00", lifetime: 1200, sequence: 5, tlvs: [])
      e = h.database.entry(l.lsp_id).store(l)
      h.flood(e)
      e
    end
  end

  # The times at which +h+ sent an LSP, over +seconds+.
  def lsp_times(h, seconds)
    times = []
    h.define_singleton_method(:transmit) { |pdu| times << scheduler_now if pdu.is_a?(ISIS::Pdu::Lsp); super(pdu) }
    clock = @clock
    h.define_singleton_method(:scheduler_now) { clock.now }
    (seconds * 10).times { @scheduler.advance(0.1) }
    times
  end

  # Clause 7.3.15.6: a broadcast circuit scans for SRM "every
  # minimumBroadcastLSPTransmissionInterval (with jitter applied as
  # described in 10.1)". A jitter taking a fifth off: one LSP every 4 s,
  # not 5.
  def test_broadcast_lsp_transmission_is_jittered
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ->(base) { base * 0.8 })
    h = host(true)
    flag(h, %w[0000.0000.00c1 0000.0000.00c2 0000.0000.00c3])
    times = lsp_times(h, 12)
    assert_equal 3, times.size
    times.each_cons(2) { |x, y| assert_in_delta 4.0, y - x, 0.01 }
  end

  # Clause 7.3.15.5: a point to point circuit sends what SRM flags "every
  # minimumLSPTransmissionInterval seconds with jitter applied as described
  # in 10.1", and "The interval between two consecutive transmissions of
  # the same LSP shall be at least minimumLSPTransmissionInterval", any
  # interval up to twice it "acceptable". 10.1's jitter only shortens, so
  # here it lengthens instead, by as much: a fifth off becomes 6 s, not 5
  # and not 4.
  def test_point_to_point_retransmission_is_jittered_and_never_short
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ->(base) { base * 0.8 })
    h = host(false)
    flag(h, %w[0000.0000.00c1])
    times = lsp_times(h, 20)
    assert_equal 4, times.size
    times.each_cons(2) { |x, y| assert_in_delta 6.0, y - x, 0.01 }
  end

  # 7.3.15.1 e 1 iv: a new LSP sets SSN only on a non-broadcast circuit.
  def test_a_new_lsp_sets_ssn_only_off_a_lan
    { false => ["h-eth0"], true => [] }.each do |broadcast, ssn|
      h = host(broadcast)
      assert_equal :new, h.receive_lsp(lsp)
      assert_equal ssn, entry(h).ssn.to_a, "broadcast #{broadcast}"
    end
  end

  # 7.3.15.1 e 1 ii and v: a new LSP is flooded on every circuit but the
  # one it came on, and SSN is cleared there. Before, it went nowhere
  # else: a system with three circuits passed on nothing it received.
  def test_a_new_lsp_is_flooded_on_the_other_circuits
    [false, true].each do |broadcast|
      c, other = two_circuits(broadcast)
      entry_on = c.database.entry(lsp.lsp_id)
      entry_on.ssn << "h-eth1"
      assert_equal :new, c.receive_lsp(lsp)
      assert_equal ["h-eth1"], entry(c).srm.to_a, "broadcast #{broadcast}: SRM on the other circuit, not on C"
      assert_equal(broadcast ? [] : ["h-eth0"], entry(c).ssn.to_a, "broadcast #{broadcast}: SSN cleared on the other")
      @scheduler.advance(HOLD)
      assert_equal [lsp.lsp_id], other.sent.grep(ISIS::Pdu::Lsp).map(&:lsp_id), "broadcast #{broadcast}"
      assert_empty c.sent.grep(ISIS::Pdu::Lsp), "broadcast #{broadcast}: not sent back on C"
    end
  end

  # And a newer one, as a new one.
  def test_a_newer_lsp_is_flooded_on_the_other_circuits
    c, other = two_circuits(false)
    held(c, 4)
    assert_equal :newer, c.receive_lsp(lsp(5))
    assert_equal ["h-eth1"], entry(c).srm.to_a
    @scheduler.advance(HOLD)
    assert_equal [5], other.sent.grep(ISIS::Pdu::Lsp).map(&:sequence)
  end

  # An equal or older one changes nothing on the other circuit.
  def test_an_equal_or_older_lsp_is_not_flooded_on
    c, other = two_circuits(false)
    held(c, 5)
    assert_equal :equal, c.receive_lsp(lsp(5))
    assert_equal :older, c.receive_lsp(lsp(4))
    assert_equal ["h-eth0"], entry(c).srm.to_a, "the older one sends ours back on C only"
    @scheduler.advance(0)
    assert_empty other.sent
  end

  # 7.3.15.1 e 2 ii: so does an equal one.
  def test_an_equal_lsp_sets_ssn_only_off_a_lan
    { false => ["h-eth0"], true => [] }.each do |broadcast, ssn|
      h = host(broadcast)
      h.database.entry(lsp.lsp_id).store(lsp)
      assert_equal :equal, h.receive_lsp(lsp)
      assert_equal ssn, entry(h).ssn.to_a, "broadcast #{broadcast}"
    end
  end

  # 7.3.15.2 b 1: an SNP reporting an equal LSP clears SRM only on a
  # non-broadcast circuit.
  def test_an_equal_report_clears_srm_only_off_a_lan
    { false => [], true => ["h-eth0"] }.each do |broadcast, srm|
      h = host(broadcast)
      with_srm(h)
      h.receive_snp(snp(5))
      assert_equal srm, entry(h).srm.to_a, "broadcast #{broadcast}"
    end
  end

  # 7.3.15.2 b 3: a newer report sets SSN on both, and clears SRM only on a
  # non-broadcast circuit.
  def test_a_newer_report_clears_srm_only_off_a_lan
    { false => [], true => ["h-eth0"] }.each do |broadcast, srm|
      h = host(broadcast)
      with_srm(h, 4)
      h.receive_snp(snp(5))
      assert_equal srm, entry(h).srm.to_a, "broadcast #{broadcast}"
      assert_equal ["h-eth0"], entry(h).ssn.to_a
    end
  end

  # 7.3.15: SRM on a broadcast circuit is cleared once the LSP is sent; on
  # a non-broadcast one it stays, and the LSP goes again.
  def test_srm_is_cleared_by_sending_only_on_a_lan
    { false => ["h-eth0"], true => [] }.each do |broadcast, srm|
      h = host(broadcast)
      with_srm(h)
      assert_equal 1, h.send_srm_lsps
      assert_equal srm, entry(h).srm.to_a, "broadcast #{broadcast}"
    end
  end

  # -- Purges, RFC 1142 clause 7.3.16.4 --

  def purge(sequence = 5, tlvs: [])
    ISIS::Pdu::Lsp.new(level: 1, lsp_id: ID, lifetime: 0, sequence: sequence, tlvs: tlvs)
  end

  def held(h, sequence = 5)
    h.database.entry(lsp(sequence).lsp_id).store(lsp(sequence))
  end

  # b 1: a purge newer than the held LSP replaces it, SRM cleared for C,
  # SSN set only off a LAN.
  def test_a_newer_purge_replaces_the_held_lsp
    { false => ["h-eth0"], true => [] }.each do |broadcast, ssn|
      h = host(broadcast)
      held(h).srm << "h-eth0"
      assert_equal :newer, h.receive_lsp(purge)
      assert entry(h).purged?
      assert_empty entry(h).srm
      assert_equal ssn, entry(h).ssn.to_a, "broadcast #{broadcast}"
    end
  end

  # 7.3.16.4 b 1 ii and v: a newer purge is flooded on the other circuits
  # too, with SSN cleared there.
  def test_a_newer_purge_is_flooded_on_the_other_circuits
    c, other = two_circuits(false)
    held(c).ssn << "h-eth1"
    assert_equal :newer, c.receive_lsp(purge)
    assert_equal ["h-eth1"], entry(c).srm.to_a
    assert_equal ["h-eth0"], entry(c).ssn.to_a
    @scheduler.advance(HOLD)
    assert_equal [0], other.sent.grep(ISIS::Pdu::Lsp).map(&:lifetime)
  end

  # b 2 and b 3: an equal purge clears SRM; an older one sends ours back.
  def test_equal_and_older_purges
    h = host(false)
    e = held(h, 5)
    h.database.purge(e, "test")
    assert_equal ["h-eth0"], e.srm.to_a
    assert_equal :equal, h.receive_lsp(purge(5))
    assert_empty e.srm
    assert_equal :older, h.receive_lsp(purge(4))
    assert_equal ["h-eth0"], e.srm.to_a
  end

  # a: a purge of an LSP not held is acknowledged and not kept. Off a LAN
  # the acknowledgment is a PSNP naming it at lifetime 0; on a LAN nothing
  # is sent.
  def test_a_purge_not_held_is_acknowledged_and_not_kept
    { false => 1, true => 0 }.each do |broadcast, psnps|
      h = host(broadcast)
      assert_equal :not_held, h.receive_lsp(purge)
      assert_nil entry(h)
      sent = h.sent.select { |p| p.is_a?(ISIS::Pdu::Psnp) }
      assert_equal psnps, sent.size, "broadcast #{broadcast}"
      next if sent.empty?

      reported = sent.first.tlvs.first.entries.first
      assert_equal [0, 5, purge.checksum], [reported.lifetime, reported.sequence, reported.checksum]
    end
  end

  # A placeholder, an LSP asked for and not yet held (7.3.15.2 b 4), is
  # not an LSP in memory: a purge of it is acknowledged and the
  # placeholder dropped.
  def test_a_purge_of_a_placeholder_drops_it
    h = host(true)
    h.database.entry(lsp.lsp_id)
    assert_equal :not_held, h.receive_lsp(purge)
    assert_nil entry(h)
  end

  # The checksum of a purge is not checked (7.3.16.4 NOTE): one with a
  # wrong checksum is still a purge.
  def test_a_purge_with_a_wrong_checksum_is_still_a_purge
    h = host(true)
    held(h)
    octets = purge.encode
    octets[24, 2] = "\xde\xad".b
    assert_equal :newer, h.receive_lsp(ISIS::Pdu.factory(ISIS::Octets.new(octets)))
  end

  # 7.3.16.2: same sequence, another checksum: the held copy is kept with
  # zero lifetime and flooded.
  def test_confusion_purges_the_held_copy
    h = host(true)
    held(h)
    other = ISIS::Pdu::Lsp.new(level: 1, lsp_id: ID, lifetime: 1200, sequence: 5, tlvs: [])
    assert_equal :confused, h.receive_lsp(other)
    assert entry(h).purged?
    assert_equal 5, entry(h).sequence
    assert_equal ["h-eth0"], entry(h).srm.to_a
  end

  # RFC 5304 section 2, with a key: a purge carrying other TLVs is refused,
  # and a purge sent carries TLV 10 alone, with a digest that checks out.
  def test_keyed_purges
    h = host(true)
    h.area_key = "k"
    e = held(h)
    stuffed = purge(6, tlvs: [ISIS::Tlv::Authentication.new(:hmac_md5), ISIS::Tlv::AreaAddresses.new("49.0001")])
    stuffed.key = "k"
    assert_equal :purge_tlvs, h.receive_lsp(ISIS::Pdu.factory(ISIS::Octets.new(stuffed.encode)))
    h.database.purge(e, "test")
    h.send_srm_lsps
    out = ISIS::Pdu.factory(ISIS::Octets.new(h.sent.last.encode))
    assert_equal [ISIS::Tlv::Authentication], out.tlvs.map(&:class)
    assert out.authentic?("k")
    assert_equal 0, out.lifetime
  end

  # A generator stand-in, for this system's own LSPs.
  class Generator
    attr_reader :received

    def initialize(lsp_id)
      @lsp_id = lsp_id
    end

    def generates?(lsp_id)
      lsp_id == @lsp_id
    end

    def receive_own(result, lsp)
      @received = [result, lsp.sequence]
    end
  end

  OWN = "0000.0000.000a.00-00"

  # c: a purge of this system's own unexpired LSP is not stored; the
  # generator goes past its sequence.
  def test_a_purge_of_our_own_lsp_regenerates_it
    h = host(true)
    gen = Generator.new(ISIS::Pdu.lsp_id_octets(OWN))
    h.generators = [gen]
    own = ISIS::Pdu::Lsp.new(level: 1, lsp_id: OWN, lifetime: 1200, sequence: 3, tlvs: [])
    h.database.entry(own.lsp_id).store(own)
    gone = ISIS::Pdu::Lsp.new(level: 1, lsp_id: OWN, lifetime: 0, sequence: 3, tlvs: [])
    assert_equal :regenerated, h.receive_lsp(gone)
    assert_equal [:newer, 3], gen.received
    refute h.database[own.lsp_id].purged?
  end

  # 7.3.15.1 c: an LSP with our ID that no generator claims is purged at
  # the received sequence.
  def test_an_lsp_of_ours_nobody_generates_is_purged
    h = host(true)
    stale = ISIS::Pdu::Lsp.new(level: 1, lsp_id: "0000.0000.000a.01-00", lifetime: 1000, sequence: 9, tlvs: [])
    assert_equal :purged, h.receive_lsp(stale)
    e = h.database[stale.lsp_id]
    assert e.purged?
    assert_equal 9, e.sequence
    assert_equal ["h-eth0"], e.srm.to_a
  end

  # docs/design/lsp-flooding.md, option 1: on a point-to-point circuit the
  # retransmission timer stops once nothing is flagged, so a new LSP after
  # the acknowledgement goes at once. Measured against FRR 10.5.1 before
  # this, the second LSP waited to 5 s after the first send though the
  # first was acknowledged 0.2 s after it went.
  def flood_version(h, sequence)
    e = h.database.entry(lsp(sequence).lsp_id).store(lsp(sequence))
    h.flood(e)
    e
  end

  # Every send of an LSP in the same second of its lifetime is the same
  # sealed copy, encoded once, whichever circuit sends it; a second later
  # it is a new copy, its lifetime one less.
  def test_one_sealed_copy_per_second_of_lifetime
    h = host(false)
    e = flood_version(h, 5)
    first = h.send(:outgoing, e)
    assert first.sealed?
    assert_same first, h.send(:outgoing, e)
    other = host(false, name: "h-eth1", database: h.database)
    assert_same first, other.send(:outgoing, e)
    @scheduler.run_until(1)
    later = h.send(:outgoing, e)
    refute_same first, later
    assert_equal first.lifetime - 1, later.lifetime
    assert_equal first.to_shex.sub(/\A(.{20}).{4}/, ""), later.to_shex.sub(/\A(.{20}).{4}/, "")
  end

  def sent_sequences(h)
    h.sent.select { _1.is_a?(ISIS::Pdu::Lsp) }.map(&:sequence)
  end

  def test_a_new_lsp_after_the_acknowledgement_goes_at_once
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(HOLD)
    assert_equal [5], sent_sequences(h)
    @scheduler.run_until(0.3)
    h.receive_snp(snp(5))
    @scheduler.run_until(1.5)
    flood_version(h, 6)
    @scheduler.run_until(1.5 + HOLD)
    assert_equal [5, 6], sent_sequences(h)
  end

  # docs/design/lsp-flooding.md, option 2: a new version goes after the
  # hold, even while the first awaits its acknowledgement and the timer
  # runs. Under option 1 alone it waited to 5 s, the timer's next tick.
  def test_a_new_lsp_while_the_timer_runs_goes_at_once
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(1.5)
    flood_version(h, 6)
    @scheduler.run_until(1.5 + HOLD)
    assert_equal [5, 6], sent_sequences(h)
  end

  # UpdateProcess::FLOOD_WINDOW: with that many LSPs sent here and not
  # acknowledged, a new one waits for the retransmission tick, as before
  # option 2; once an acknowledgement brings the count under it, a new
  # one goes after the hold again.
  def test_a_new_lsp_waits_for_the_tick_while_the_window_is_full
    window = ISIS::UpdateProcess::FLOOD_WINDOW
    h = host(false)
    ids = (1..window + 1).map { format("0000.0000.%04x.00-00", 0x100 + _1) }
    pdu = ->(id, seq = 1) { ISIS::Pdu::Lsp.new(level: 1, lsp_id: id, lifetime: 1200, sequence: seq, tlvs: []) }
    ids.first(window).each { |id| h.flood(h.database.entry(pdu.(id).lsp_id).store(pdu.(id))) }
    @scheduler.run_until(HOLD)
    assert_equal window, h.sent.count { _1.is_a?(ISIS::Pdu::Lsp) }

    last = pdu.(ids.last)
    h.flood(h.database.entry(last.lsp_id).store(last))
    @scheduler.run_until(1)
    assert_equal window, h.sent.count { _1.is_a?(ISIS::Pdu::Lsp) }, "held for the tick"

    first = pdu.(ids.first)
    ack = ISIS::Tlv::LspEntries::Entry.new(1200, first.lsp_id, first.sequence, first.checksum)
    h.receive_snp(ISIS::Pdu::Psnp.new(level: 1, source_id: "0000.0000.000b.00",
                                      tlvs: [ISIS::Tlv::LspEntries.new([ack])]))
    @scheduler.run_until(1 + HOLD)
    assert_equal [last.lsp_id], h.sent.select { _1.is_a?(ISIS::Pdu::Lsp) }.drop(window).map(&:lsp_id)
  end

  # Another LSP too, not only a new version of the one awaiting its
  # acknowledgement.
  def test_another_lsp_while_the_timer_runs_goes_at_once
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(1.5)
    h.flood(h.database.entry(other_lsp.lsp_id).store(other_lsp))
    @scheduler.run_until(1.5 + HOLD)
    assert_equal [5, 3], sent_sequences(h)
  end

  def other_lsp
    ISIS::Pdu::Lsp.new(level: 1, lsp_id: "0000.0000.00dd.00-00", lifetime: 1200, sequence: 3,
                       tlvs: [ISIS::Tlv::AreaAddresses.new("49.0001")])
  end

  # The times, from the circuit's clock, at which +h+ sent each LSP.
  def send_times(h, lsp_id)
    h.sent_at.select { |pdu, _| pdu.is_a?(ISIS::Pdu::Lsp) && pdu.lsp_id == lsp_id }.map(&:last)
  end

  # Clause 7.3.15.5: "Any technique which ensures the interval will be
  # between minimumLSPTransmissionInterval and 2 *
  # minimumLSPTransmissionInterval is acceptable." One LSP flagged at 0,
  # the tick's phase, and one at 3, out of it, each sent the hold later:
  # each goes again 5 s after its last send, here with no jitter, never
  # sooner, since the tick runs when the earliest last send is an interval
  # old. The one sent at 3.1 goes at 8.1, not at the tick at 5.1 that sends
  # the other.
  def test_an_unacknowledged_lsp_goes_again_between_one_and_two_intervals
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(3)
    h.flood(h.database.entry(other_lsp.lsp_id).store(other_lsp))
    @scheduler.run_until(40)
    [lsp.lsp_id, other_lsp.lsp_id].each do |id|
      times = send_times(h, id)
      assert_operator times.size, :>=, 4
      times.each_cons(2) { |a, b| assert_in_delta 5.0, b - a, 1e-9, "#{times.inspect}" }
    end
    [3.0, 8.0, 13.0].zip(send_times(h, other_lsp.lsp_id)) { |want, got| assert_in_delta want + HOLD, got, 1e-9 }
  end

  # SRM set again for a version sent less than an interval ago, as a CSNP
  # that crossed the LSP on the wire does (7.3.15.2 c), is a
  # retransmission: it waits for the tick.
  def test_the_same_version_flagged_again_waits_for_the_tick
    h = host(false)
    e = flood_version(h, 5)
    @scheduler.run_until(1)
    h.flood(e)
    @scheduler.run_until(4.9 + HOLD)
    assert_equal [5], sent_sequences(h)
    @scheduler.run_until(5 + HOLD)
    assert_equal [5, 5], sent_sequences(h)
  end

  # A version sent at once and then acknowledged is not sent again.
  def test_an_acknowledged_new_version_is_not_sent_again
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(1.5)
    flood_version(h, 6)
    @scheduler.run_until(1.7)
    h.receive_snp(snp(6))
    @scheduler.run_until(30)
    assert_equal [5, 6], sent_sequences(h)
  end

  # The hold is what keeps two copies from crossing: the neighbour's copy
  # of the same LSP, arriving within it, acknowledges ours (7.3.15.1 e 2),
  # and nothing is sent. Sent at once, the two copies crossed, and a system
  # with 33 neighbours received one from nearly each (FLOOD_HOLD).
  def test_a_copy_arriving_within_the_hold_is_not_sent_back
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(HOLD / 2)
    assert_equal :equal, h.receive_lsp(lsp(5))
    @scheduler.run_until(30)
    assert_empty sent_sequences(h)
    assert_equal 0, @scheduler.pending_count
  end

  # And a copy arriving after it finds ours sent: one crossing, as before.
  def test_a_copy_arriving_after_the_hold_is_too_late
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(HOLD)
    h.receive_lsp(lsp(5))
    @scheduler.run_until(30)
    assert_equal [5], sent_sequences(h)
  end

  # Once nothing is flagged the timer stops, with nothing left scheduled.
  def test_the_timer_stops_when_nothing_is_flagged
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(7)
    assert_equal 1, @scheduler.pending_count
    h.receive_snp(snp(5))
    assert_equal 0, @scheduler.pending_count
  end

  # A LAN is unchanged: one LSP per tick, SRM cleared as each goes, so two
  # flagged together go one tick apart, and nothing goes again.
  def test_a_lan_still_sends_one_lsp_per_tick
    h = host(true)
    flood_version(h, 5)
    h.flood(h.database.entry(other_lsp.lsp_id).store(other_lsp))
    @scheduler.run_until(4.9)
    assert_equal [5], sent_sequences(h)
    @scheduler.run_until(5)
    assert_equal [5, 3], sent_sequences(h)
    @scheduler.run_until(30)
    assert_equal [5, 3], sent_sequences(h)
    assert_equal 0, @scheduler.pending_count
  end

  # An LSP nobody acknowledges is still sent again every
  # minimumLSPTransmissionInterval (RFC 1142 7.3.15.5), and an
  # acknowledgement ends that.
  def test_an_unacknowledged_lsp_is_sent_again
    h = host(false)
    flood_version(h, 5)
    @scheduler.run_until(10 + HOLD)
    assert_equal [5, 5, 5], sent_sequences(h)
    h.receive_snp(snp(5))
    @scheduler.run_until(30)
    assert_equal [5, 5, 5], sent_sequences(h)
  end

  # The timer stops only when nothing at all is flagged on the circuit.
  def test_the_timer_runs_while_another_lsp_is_flagged
    h = host(false)
    h.flood(h.database.entry(other_lsp.lsp_id).store(other_lsp))
    flood_version(h, 5)
    @scheduler.run_until(0.2)
    h.receive_snp(snp(5))
    @scheduler.run_until(5 + HOLD)
    # Sent in LSP ID order, 00cc before 00dd; at 5 s only 00dd goes again.
    assert_equal [5, 3, 3], sent_sequences(h)
  end
end
