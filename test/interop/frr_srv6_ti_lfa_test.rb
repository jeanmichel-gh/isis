# frozen_string_literal: true

require_relative "../test_helper"
require_relative "../support/srv6_topology_lab"
require_relative "../support/fault_matrix"

# TI-LFA's topologies over SRv6 (ISIS::Fault.srv6_topologies) on real
# routers, in network namespaces (test/support/srv6_topology_lab.rb):
# isisd at every system with SRv6 and no SR-MPLS, and the PLR either
# isisd or FRR's isisd. The PLR's backup to D's IPv6 loopback is read
# back as SIDs, each named by the isisd that owns it.
#
# isisd is held to the SIDs the entry expects (Fault::SRV6_TI_LFA,
# written by hand from RFC 9855 7.2 and what step 5 measured in the
# kernel). FRR is held to what FRR 10.5.1 did here, recorded below, so a
# change in FRR shows; on another version its half is skipped.
#
# Runs only as root with FRR installed and ISIS_FRR=1.
class TestFrrSrv6TiLfa < Minitest::Test
  FRR_VERSION = "10.5.1"

  # What FRR 10.5.1 showed as the PLR, measured 2026-11-30, with SRv6
  # and TI-LFA on: no IPv6 backup but on ti_lfa_neighbor, where it backs
  # up through N with no SID, 5.1's empty repair list, a plain next hop.
  FRR = ISIS::Fault.srv6_topology_names.to_h { [_1, { none: true }] }
                   .merge(ti_lfa_neighbor: { first_hop: "N", sids: [] }).freeze

  def setup
    ok, why = FrrLab.available?
    flunk "FRR interop asked for and cannot run: #{why}" if !ok && ENV["ISIS_FRR"] == "1"
    skip why unless ok
  end

  def teardown
    @lab&.stop
  end

  def repair(name, plr)
    @lab = Srv6TopologyLab.new("s6#{Process.pid % 1000}", name, plr: plr).start
    @lab.settled_srv6(240)
  end

  def frr_version = `#{FrrLab::FRR}/isisd --version`[/version (\S+)/, 1]

  def entry(name) = ISIS::Fault.srv6_topologies.find { _1[:name] == name }

  ISIS::Fault.srv6_topology_names.each do |name|
    define_method(:"test_isisd_#{name}") do
      e = entry(name)
      got = repair(name, :isisd)
      FaultMatrix.record(:srv6_topology, name, :isisd, FaultMatrix.srv6_topology_cell(got, e[:srv6]))
      assert_equal e[:srv6], got, e[:description]
    end

    define_method(:"test_frr_#{name}") do
      skip "FRR's answers are recorded on #{FRR_VERSION}; this is #{frr_version}" unless
        frr_version == FRR_VERSION || ENV["ISIS_MATRIX_OUT"]
      e = entry(name)
      got = repair(name, :frr)
      FaultMatrix.record(:srv6_topology, name, :frr, FaultMatrix.srv6_topology_cell(got, e[:srv6]))
      skip "FRR #{frr_version} recorded for the matrix, not held to #{FRR_VERSION}'s answers" unless frr_version == FRR_VERSION
      assert_equal FRR.fetch(name), got, e[:description]
    end
  end

  def test_every_entry_runs_on_frr
    assert_equal ISIS::Fault.srv6_topology_names, FRR.keys
  end
end
