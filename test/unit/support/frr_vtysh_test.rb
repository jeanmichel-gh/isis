# frozen_string_literal: true

require_relative "../../test_helper"
require_relative "../../support/frr_vtysh"

# FrrVtysh gives FRR its lines until none is refused. What FRR says here
# is what FRR 10.5.1 said on ospflab on 2026-12-23, in the runs where
# frr_flex_algo_test then failed. vtysh is stubbed, so no root and no lab.
class TestFrrVtysh < Minitest::Test
  Status = Struct.new(:ok) do
    def success? = ok
  end

  LINES = ["interface veth0", "link-params", "metric 77"].freeze

  # vtysh always warns of this on stderr. It is not a refusal.
  WARNING = "% Can't open configuration file /etc/frr/fa1/vtysh.conf due to 'No such file or directory'.\n"

  # link-params itself was refused, so vtysh stopped at its metric.
  STOPPED = ["% could not lock running DS\nCurrent configuration object was deleted by another process.\n\n" \
             "% Unknown command: metric 77\n", false].freeze

  # Only values were refused: vtysh still exits 0.
  EXIT_ZERO = ["% could not lock running DS\n% could not lock running DS\n", true].freeze

  TAKEN = ["", true].freeze

  # Answers +said+ in turn, the last one for ever.
  def configure(*said, timeout: 5)
    @calls = []
    run = lambda do |*args|
      @calls << args
      out, ok = said.size > 1 ? said.shift : said.first
      [out, WARNING, Status.new(ok)]
    end
    FrrVtysh.configure(["vtysh", "-N", "fa1"], LINES, timeout: timeout, pause: 0, run: run)
  end

  def test_lines_taken_at_once_are_given_once
    configure(TAKEN)
    assert_equal [["vtysh", "-N", "fa1", "-c", "configure", "-c", "interface veth0", "-c", "link-params", "-c", "metric 77"]], @calls
  end

  def test_a_refusal_with_exit_0_has_every_line_given_again
    configure(EXIT_ZERO, TAKEN)
    assert_equal 2, @calls.size
    assert_equal @calls[0], @calls[1]
  end

  def test_a_refusal_that_stopped_vtysh_has_every_line_given_again
    configure(STOPPED, EXIT_ZERO, TAKEN)
    assert_equal 3, @calls.size
  end

  def test_lines_never_taken_raise_with_what_frr_said
    error = assert_raises(RuntimeError) { configure(STOPPED, timeout: 0) }
    assert_includes error.message, "metric 77"
    assert_includes error.message, "could not lock running DS"
  end
end
