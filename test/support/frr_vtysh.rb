# frozen_string_literal: true

require "open3"

# Configuration lines for a running FRR, given through vtysh until FRR has
# taken every one.
#
# FRR 10.5.1's mgmtd refuses a line while something else holds its running
# configuration, as when a daemon has just connected to it:
#
#   % could not lock running DS
#
# vtysh goes on with the next line and can still exit 0. A lab that did not
# read the answer ran without some of its lines: in CI on 2026-12-21 and
# 12-23 FRR never had its link-params, or had them with no values, and
# frr_flex_algo_test failed. On ospflab it was 4 runs of 48.
module FrrVtysh
  # What FRR prints for a line it did not take. After link-params is
  # refused, "metric 77" is an unknown command, and starts with % too.
  REFUSED = /^%|deleted by another process/

  # Runs +vtysh+, the command's words up to its -c, with +lines+ under
  # configure. Every line is given again when any is refused, since a line
  # can depend on the one before it; giving FRR a line it has changes
  # nothing. Raises with FRR's words when it still refuses after +timeout+
  # seconds. Only stdout is read: on stderr vtysh always warns of a missing
  # vtysh.conf. Returns what vtysh printed.
  def self.configure(vtysh, lines, timeout: 20, pause: 0.25, run: Open3.method(:capture3))
    args = [*vtysh, "-c", "configure", *lines.flat_map { |l| ["-c", l] }]
    deadline = now + timeout
    loop do
      out, _, status = run.call(*args)
      return out if status.success? && !out.match?(REFUSED)
      raise "FRR did not take #{lines.inspect}; vtysh said:\n#{out}" if now > deadline

      sleep pause
    end
  end

  def self.now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
end
