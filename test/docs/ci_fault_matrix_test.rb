# frozen_string_literal: true

require_relative "../test_helper"
require "yaml"

# CI runs the fault matrix a file per runner, from a list of its own in
# .github/workflows/ci.yml. A file added to the Rakefile's FAULT_MATRIX
# and not to that list would never run in CI, and its group would show
# "not run" in docs/fault-matrix.md. This holds the two lists equal.
class TestCiFaultMatrix < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def rakefile_list
    list = File.read(File.join(ROOT, "Rakefile"))[/^FAULT_MATRIX = %w\[(.*?)\]/m, 1] or flunk "no FAULT_MATRIX in the Rakefile"
    list.split
  end

  # The lab image copies the tree without .github/, and runs this suite.
  def ci
    path = File.join(ROOT, ".github/workflows/ci.yml")
    skip "no .github/workflows/ci.yml here (an image without it)" unless File.exist?(path)
    YAML.safe_load_file(path, aliases: true)
  end

  def test_ci_runs_every_fault_matrix_file
    parts = ci.dig("jobs", "interop-ti-lfa", "strategy", "matrix", "include") or flunk "no matrix in interop-ti-lfa"
    assert_equal rakefile_list.sort, parts.map { _1.fetch("file") }.sort
  end

  def test_each_part_has_its_own_name
    parts = ci.dig("jobs", "interop-ti-lfa", "strategy", "matrix", "include")
    names = parts.map { _1.fetch("part") }
    assert_equal names.uniq, names
  end

  def test_ci_waits_for_the_document
    assert_includes ci.dig("jobs", "ci", "needs"), "fault-matrix"
    assert_equal ["changes", "interop-ti-lfa"], ci.dig("jobs", "fault-matrix", "needs")
  end
end
