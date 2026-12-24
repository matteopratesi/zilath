# Fails if a workflow, or an action kept in this repository, refers to another action by
# anything but a full commit SHA.
#
# The files are parsed, not searched line by line: `"uses": a@v1`, `{uses: a@v1}` or a value on
# the next line are the same step to GitHub, and a pattern written for one spelling lets the
# others through.
#
#   usage: ruby scripts/check-action-pins.rb [repository root]
#
require "yaml"

ROOT = ARGV[0] || "."
FILES = Dir.glob([".github/**/*.{yml,yaml}", "**/action.{yml,yaml}"], File::FNM_DOTMATCH, base: ROOT).uniq.sort

# References to this repository need no SHA: ./path, and $/path, which GitHub resolves at the
# running commit and which must not carry an @ref at all.
ALLOWED = [%r{\A\./}, %r{\A\$/[^@\s]+\z}, /\A[^@\s]+@[0-9a-f]{40}\z/].freeze

def uses_of(node, found)
  if node.is_a?(Psych::Nodes::Mapping)
    node.children.each_slice(2) do |key, value|
      # An alias may stand for `uses`; no workflow needs one as a key, so none gets through.
      found << "a key that is not text" unless key.is_a?(Psych::Nodes::Scalar)
      next unless key.is_a?(Psych::Nodes::Scalar) && key.value == "uses"

      # Never a reference, which GitHub takes only as text, but an input or a job of that name.
      next if value.is_a?(Psych::Nodes::Mapping)

      # Anything else that is not plain (an alias, a list) cannot be read as a reference: refused.
      found << (value.is_a?(Psych::Nodes::Scalar) ? value.value : "a value that is not text")
    end
  end
  (node.children || []).each { |child| uses_of(child, found) }
  found
end

abort "no workflow found under #{ROOT}" if FILES.empty?

unpinned = FILES.flat_map do |file|
  uses_of(YAML.parse_stream(File.read(File.join(ROOT, file))), [])
    .reject { |reference| ALLOWED.any? { |form| form.match?(reference) } }
    .map { |reference| "#{file}: #{reference}" }
end

unless unpinned.empty?
  puts "actions not pinned to a full commit SHA:", unpinned
  exit 1
end
puts "every action is pinned to a full commit SHA (#{FILES.size} files read)"
