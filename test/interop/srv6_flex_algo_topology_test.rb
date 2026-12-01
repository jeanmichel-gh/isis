# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/srv6_flex_topology_lab"
require_relative "../support/fault_matrix"

# Flex-algo's topologies over SRv6 (ISIS::Fault.srv6_flex_topologies) on
# real routers, in network namespaces (test/support/
# srv6_flex_topology_lab.rb): isisd at every system with SRv6 alone. S's
# route to D's locator of algorithm 128, and with a repair its backups,
# are read back from S and held to what the entry expects, written by
# hand (Fault::SRV6_FLEX_ALGO). There is no FRR half: FRR 10.7.1 refuses
# SRv6 flex-algo (docs/design/srv6.md, I6), so isisd is measured alone,
# for the fault matrix.
#
# Runs only as root with ISIS_FRR=1, as the other fault matrix files:
# the lab is TopologyLab's, which needs what FrrLab checks.
class TestSrv6FlexAlgoTopology < Minitest::Test
  def setup
    ok, why = FrrLab.available?
    flunk "interop asked for and cannot run: #{why}" if !ok && ENV["ISIS_FRR"] == "1"
    skip why unless ok
  end

  def teardown
    @lab&.stop
  end

  ISIS::Fault.srv6_flex_topology_names.each do |name|
    define_method(:"test_isisd_#{name}") do
      e = ISIS::Fault.srv6_flex_topologies.find { _1[:name] == name }
      @lab = Srv6FlexTopologyLab.new("sf#{Process.pid % 1000}", name).start
      got = @lab.settled_srv6_flex(180)
      FaultMatrix.record(:srv6_flex_topology, name, :isisd, FaultMatrix.srv6_flex_cell(got, e[:srv6]))
      assert_equal e[:srv6], got, e[:description]
    end
  end
end
