defmodule AbnfParsec.IncrementalAlternativesTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  # The example from RFC 5234, section 3.3
  defmodule Ruleset do
    use AbnfParsec,
      abnf: """
      ruleset     =  "alt1" / "alt2" ; base
      other       =  "x"
      ruleset     =/ "alt3"
      RuleSet     =/ "alt4" / "alt5" ; more
      """,
      parse: :ruleset
  end

  defmodule SingleElement do
    use AbnfParsec,
      abnf: """
      a = "x" "y"
      a =/ "z" "w"
      """
  end

  defmodule ExtendedCore do
    use AbnfParsec,
      abnf: """
      name = 1*ALPHA
      alpha =/ "_"
      """
  end

  test "appends alternatives to the earlier rule" do
    for n <- 1..5 do
      assert [ruleset: [_ | _] = parsed] = Ruleset.parse!("alt#{n}")
      assert IO.iodata_to_binary(parsed) == "alt#{n}"
    end

    assert {:error, _, _, _, _, _} = Ruleset.parse("alt6")
    assert {:ok, [other: ["x"]], "", _, _, _} = Ruleset.other("x")
  end

  test "keeps concatenations intact" do
    assert {:ok, [a: ["x", "y"]], "", _, _, _} = SingleElement.a("xy")
    assert {:ok, [a: ["z", "w"]], "", _, _, _} = SingleElement.a("zw")
    assert {:error, _, _, _, _, _} = SingleElement.a("xw")
  end

  test "extends core rules" do
    assert {:ok, [name: ["a", "_", "B"]], "", _, _, _} = ExtendedCore.name("a_B")
  end

  defmodule TaggedExtension do
    use AbnfParsec,
      abnf: """
      hex = HEXDIG
      DIGIT =/ custom / %x2B
      custom = "_"
      """
  end

  test "extends core rules with tagged rules" do
    assert {:ok, ["1"], "", _, _, _} = TaggedExtension.digit("1")
    assert {:ok, ["+"], "", _, _, _} = TaggedExtension.digit("+")
    assert {:ok, [custom: ["_"]], "", _, _, _} = TaggedExtension.digit("_")
    assert {:ok, [hex: [custom: ["_"]]], "", _, _, _} = TaggedExtension.hex("_")
    assert {:ok, [hex: ["a"]], "", _, _, _} = TaggedExtension.hex("a")
  end

  defmodule ExtensionSpelling do
    use AbnfParsec,
      abnf: """
      a = ALPHA DIGIT Sep "b"
      alpha =/ "_"
      digit =/ "#"
      Sep = ","
      sep =/ ";"
      """,
      ignore: ["alpha", "sep"],
      transform: %{"digit" => {:replace, :digit}}
  end

  test "options accept the spelling used in the extension" do
    assert {:ok, [a: [:digit, "b"]], "", _, _, _} = ExtensionSpelling.a("_#;b")
    assert {:ok, [a: [:digit, "b"]], "", _, _, _} = ExtensionSpelling.a("x1,b")
  end

  test "raises when there is no earlier rule to extend" do
    for abnf <- [~s|a =/ "x"|, ~s|a =/ "x"\na = "y"|] do
      assert_raise ArgumentError, ~r/cannot extend rule "a"/, fn ->
        compile(UndefinedBase, abnf)
      end
    end
  end

  test "warns about alternatives shadowed across definitions" do
    warnings = capture_io(:stderr, fn -> compile(ShadowedIncrement, ~s|a = "x"\na =/ "xy"|) end)

    assert warnings =~
             ~s|in rule "a", alternative "x" can match a prefix of later alternative "xy"|
  end

  defp compile(module, abnf) do
    Code.compile_quoted(
      quote do
        defmodule unquote(module) do
          use AbnfParsec, abnf: unquote(abnf)
        end
      end
    )
  end
end
