defmodule AbnfParsec.AnalyzerTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  describe "option validation" do
    test "warns on typo in :ignore, :untag, :unwrap, :unbox, :skip, and :transform" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule OptionTypoTest do
                use AbnfParsec,
                  abnf: """
                  word = 1*ALPHA
                  sep = ","
                  """,
                  ignore: ["wrod"],
                  unbox: ["Word"],
                  untag: ["sepp"],
                  unwrap: ["missing"],
                  skip: ["wor"],
                  transform: %{"Words" => {:reduce, {List, :to_string, []}}}
              end
            end
          )
        end)

      assert warnings =~ ~s|unknown rule "wrod" in :ignore option (did you mean "word"?)|

      assert warnings =~
               ~s|unknown rule "Word" in :unbox option (did you mean "word"? Rule names in options are case-sensitive)|

      assert warnings =~ ~s|unknown rule "sepp" in :untag option (did you mean "sep"?)|
      assert warnings =~ ~s|unknown rule "missing" in :unwrap option|
      assert warnings =~ ~s|unknown rule "wor" in :skip option (did you mean "word"?)|

      assert warnings =~
               ~s|unknown rule "Words" in :transform option (did you mean "word"?)|
    end

    test "warns on unknown :parse rule and unknown option keys" do
      warnings =
        capture_io(:stderr, fn ->
          assert_raise CompileError, fn ->
            Code.compile_quoted(
              quote do
                defmodule UnknownOptAndParseTest do
                  use AbnfParsec,
                    abnf: """
                    word = 1*ALPHA
                    """,
                    unwarp: ["word"],
                    parse: :wrod
                end
              end
            )
          end
        end)

      assert warnings =~ "unknown option :unwarp (did you mean :unwrap?)"
      assert warnings =~ "unknown rule :wrod in :parse option (did you mean :word?)"
    end

    test "does not warn when the module defines the :parse entry point itself" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule OwnEntryPointTest do
                use AbnfParsec,
                  abnf: """
                  word = 1*ALPHA
                  """,
                  parse: :mine

                defparsec :mine, parsec(:word) |> eos()
              end
            end
          )
        end)

      assert warnings == ""
    end

    test "warns on conflicting box options" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule ConflictingBoxOptsTest do
                use AbnfParsec,
                  abnf: """
                  word = 1*ALPHA
                  """,
                  ignore: ["word"],
                  unbox: ["word"]
              end
            end
          )
        end)

      assert warnings =~
               ~s|rule "word" appears in multiple options ([:ignore, :unbox]); :ignore takes precedence|
    end

    test "emits no warnings when options reference valid rules and core rules" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule ValidOptsTest do
                use AbnfParsec,
                  abnf: """
                  entry = word SP word
                  word = 1*ALPHA
                  """,
                  parse: :entry,
                  ignore: ["SP"],
                  unbox: ["word"],
                  transform: %{"word" => {:reduce, {List, :to_string, []}}}
              end
            end
          )
        end)

      assert warnings == ""
    end
  end

  describe "ordered-alternative prefix warnings" do
    test "warns when a literal alternative is a prefix of a later literal" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule LiteralPrefixWarnTest do
                use AbnfParsec,
                  abnf: """
                  a = "a" / "ab"
                  section = "HEADER" / "HEADER.FIELDS" SP 1*ALPHA
                  """
              end
            end
          )
        end)

      assert warnings =~
               ~s(in rule "a", alternative "a" can match a prefix of later alternative "ab")

      assert warnings =~
               ~s(in rule "section", alternative "HEADER" can match a prefix of later alternative "HEADER.FIELDS" SP 1*ALPHA)
    end

    test "warns when a literal followed only by nullable elements shadows a later alternative" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule NullableSuffixWarnTest do
                use AbnfParsec,
                  abnf: """
                  fetch-att = "BODY" ["STRUCTURE"] / "BODY.PEEK" SP 1*ALPHA
                  """
              end
            end
          )
        end)

      assert warnings =~
               ~s(in rule "fetch-att", alternative "BODY" ["STRUCTURE"] can match a prefix of later alternative "BODY.PEEK" SP 1*ALPHA)
    end

    test "warns when a rule alternative is a prefix of a later rule alternative" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule RulePrefixWarnTest do
                use AbnfParsec,
                  abnf: """
                  seq-number = 1*DIGIT
                  seq-range = seq-number ":" seq-number
                  sequence-set = seq-number / seq-range
                  """
              end
            end
          )
        end)

      assert warnings =~
               ~s(in rule "sequence-set", alternative seq-number can match a prefix of later alternative seq-range)
    end

    test "does not warn when alternatives are ordered longest-first or have required distinguishing suffix" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule NoShadowWarnTest do
                use AbnfParsec,
                  abnf: """
                  a = "ab" / "a"
                  rfc = "RFC822" [".HEADER"] SP 1*ALPHA / "RFC822.SIZE" SP 1*DIGIT
                  seq-number = 1*DIGIT
                  seq-range = seq-number ":" seq-number
                  sequence-set = seq-range / seq-number
                  """
              end
            end
          )
        end)

      assert warnings == ""
    end

    test "does not warn for skipped rules" do
      warnings =
        capture_io(:stderr, fn ->
          Code.compile_quoted(
            quote do
              defmodule SkippedRuleNoWarnTest do
                use AbnfParsec,
                  abnf: """
                  a = "a" / "ab"
                  """,
                  skip: ["a"]

                defparsec :a, choice([string("ab"), string("a")])
              end
            end
          )
        end)

      assert warnings == ""
    end
  end
end
