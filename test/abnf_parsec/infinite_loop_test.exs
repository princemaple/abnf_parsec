defmodule AbnfParsec.InfiniteLoopTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  for {abnf, described} <- [
        {~s|a = *["x"]|, ~s|*["x"]|},
        {~s|a = 1*(*"x")|, ~s|1**"x"|},
        {~s|a = "y" [*("x" / "")]|, ~s|*("x" / "")|},
        {~s|a = *b\nb = c c\nc = *"x"|, "*b"},
        {~s|a = *LWSP|, "*LWSP"}
      ] do
    test "warns about endless repetition in #{inspect(abnf)}" do
      assert warnings(unquote(abnf)) =~
               ~s|in rule "a", #{unquote(described)} repeats something that can match nothing|
    end
  end

  for {abnf, cycle} <- [
        {~s|a = a "x" / "y"|, "a -> a"},
        {~s|a = "y" / a|, "a -> a"},
        {~s|a = ["x"] B\nB = *"z" c\nc = A "x"|, "a -> B -> c -> a"},
        {~s|a = <any ALPHA except a>|, "a -> a"}
      ] do
    test "warns about left recursion in #{inspect(abnf)}" do
      warnings = warnings(unquote(abnf))
      assert warnings =~ ~s|rule "a" is left-recursive (#{unquote(cycle)})|
      assert length(String.split(warnings, "left-recursive")) == 2
    end
  end

  test "does not warn about grammars that terminate" do
    assert warnings("""
           a = "(" *a ")" / 1*b
           b = *3["x"] 2["y"] "z" [b]
           """) == ""
  end

  test "does not warn about skipped rules" do
    assert warnings(~s|a = a "x"|, ["a"]) == ""
  end

  for fixture <- ~w(abnf json imap dhall) do
    test "does not warn about the #{fixture} fixture" do
      # Some comments contain characters that are not in the configured range
      abnf =
        String.replace(
          File.read!("test/fixture/#{unquote(fixture)}.abnf"),
          ~r/[^\x00-\x7F]/u,
          "?"
        )

      rulelist = AbnfParsec.Parser.parse!(abnf)

      refute capture_io(:stderr, fn ->
               AbnfParsec.Analyzer.analyze(rulelist, %{}, __ENV__)
             end) =~ "loop forever"
    end
  end

  defp warnings(abnf, skip \\ []) do
    rulelist = AbnfParsec.Parser.parse!(abnf)
    capture_io(:stderr, fn -> AbnfParsec.Analyzer.analyze(rulelist, %{skip: skip}, __ENV__) end)
  end
end
