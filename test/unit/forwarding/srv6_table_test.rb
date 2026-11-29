# frozen_string_literal: true

require_relative "../../test_helper"

# Forwarding::Srv6Table: this system's SRv6 SIDs of every level through
# one adapter, Level 1's where both levels have a SID, only what changed
# sent, and a SID the kernel refused tried again and logged once.
class TestForwardingSrv6Table < Minitest::Test
  # A Recorder that refuses the SIDs it is told to.
  class Adapter < ISIS::Forwarding::Recorder
    attr_accessor :refuse

    def apply(op)
      super
      !(op.respond_to?(:sid) && Array(refuse).include?(op.sid.sid))
    end
  end

  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @events = []
    @log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock))
    @log.on_event { @events << _1 }
    @adapter = Adapter.new
    @table = ISIS::Forwarding::Srv6Table.new(adapter: @adapter, log: @log, device: "sr0")
  end

  def adjacency(circuit, address6 = "fe80::2")
    ISIS::Spf::Adjacency.new(circuit: circuit, neighbor: "\x00\x00\x00\x00\x00\x02".b, circuit_id: 1, address6: address6)
  end

  def own(sid, behavior = "End", adjacency = nil)
    kind = { "End" => :end, "End.DT6" => :decap, "End.X" => :end_x }.fetch(behavior)
    ISIS::Spf::Srv6::Own.new(sid: sid, behavior: behavior, kind: kind, locator: "main", adjacency: adjacency)
  end

  def sent = @adapter.operations.map { [_1.kind, _1.sid.sid, _1.device] }

  def node = [own("fc00:0:1::"), own("fc00:0:1:1::", "End.DT6")]

  def test_install_then_only_changes
    @table.update(1, node + [own("fc00:0:1:2::", "End.X", adjacency("ab"))])
    assert_equal [[:install, "fc00:0:1::", "sr0"], [:install, "fc00:0:1:1::", "sr0"], [:install, "fc00:0:1:2::", "sr0"]],
                 sent
    assert_equal :installed, @table.state("fc00:0:1:2::")
    @adapter.operations.clear
    @table.update(1, node + [own("fc00:0:1:2::", "End.X", adjacency("ab"))])
    assert_empty sent, "nothing moved"
    # The neighbour's link-local address changed: the End.X goes in again.
    @table.update(1, node + [own("fc00:0:1:2::", "End.X", adjacency("ab", "fe80::9"))])
    assert_equal [[:install, "fc00:0:1:2::", "sr0"]], sent
    @adapter.operations.clear
    # The adjacency went down: its End.X is withdrawn.
    @table.update(1, node)
    assert_equal [[:withdraw, "fc00:0:1:2::", "sr0"]], sent
    assert_nil @table.state("fc00:0:1:2::")
    assert_equal %i[installed installed installed installed withdrawn], @events.map { _1.data[:change] }
  end

  # One Local serves both levels: the node SIDs come from both, once; an
  # End.X of either level goes in, and stays while one level has it.
  def test_two_levels
    @table.update(1, node)
    @table.update(2, node + [own("fc00:0:1:3::", "End.X", adjacency("cd"))])
    assert_equal %w[fc00:0:1:: fc00:0:1:1:: fc00:0:1:3::], sent.map { _1[1] }
    @adapter.operations.clear
    @table.update(1, [])
    assert_empty sent, "Level 2 still has the node SIDs"
    @table.update(2, [])
    assert_equal %w[fc00:0:1:: fc00:0:1:1:: fc00:0:1:3::], sent.map { _1[1] }
    assert(sent.all? { _1.first == :withdraw })
  end

  def test_a_refusal_is_logged_once_and_tried_again
    @adapter.refuse = ["fc00:0:1::"]
    @table.update(1, node)
    @table.update(1, node)
    assert_equal [[:install, "fc00:0:1::", "sr0"], [:install, "fc00:0:1:1::", "sr0"], [:install, "fc00:0:1::", "sr0"]], sent
    assert_equal :refused, @table.state("fc00:0:1::")
    assert_equal 1, @events.count { _1.data[:change] == :refused }
    @adapter.refuse = nil
    @table.update(1, node)
    assert_equal :installed, @table.state("fc00:0:1::")
  end

  # This system's own addresses go in once, as local routes, at the first
  # update, so End.DT6 delivers to them.
  def test_local_routes
    table = ISIS::Forwarding::Srv6Table.new(adapter: @adapter, log: @log, device: "sr0", local: %w[2001:db8:ff::1])
    table.update(1, [])
    table.update(1, [])
    assert_equal [[:install, "2001:db8:ff::1"]],
                 @adapter.operations.grep(ISIS::Forwarding::LocalOperation).map { [_1.kind, _1.address] }
  end
end
