defmodule AbnfParsec.ErrorReportingTest do
  use ExUnit.Case, async: true

  defmodule CountedRuns do
    use AbnfParsec,
      abnf: """
      a = b *("," b)
      b = "x" / "y"
      """,
      parse: :a,
      transform: %{"a" => {:pre_traverse, {:notify, []}}}

    defp notify(rest, acc, context, _line, _offset) do
      send(self(), :run)
      {rest, acc, context}
    end
  end

  test "input is only parsed again when there is an error to explain" do
    assert {:ok, _, "", _, _, _} = CountedRuns.a("x,y")
    assert {:ok, _, ",q", _, _, _} = CountedRuns.a("x,q")
    assert_received :run
    assert_received :run
    refute_received :run

    assert_raise AbnfParsec.LeftoverTokenError, ~r/or string "y" \(in b\)/, fn ->
      CountedRuns.parse!("x,q")
    end

    assert_received :run
    assert_received :run
  end

  defmodule BacktrackParser do
    use AbnfParsec,
      parse: :response,
      abnf: """
      response = "*" SP (fetch-resp / bye-resp)
      fetch-resp = 1*DIGIT SP "FETCH" SP "(" item ")"
      item = basic / text
      basic = str SP str
      text = "T" SP str SP str
      bye-resp = "BYE" SP str
      str = 1*ALPHA
      """
  end

  defmodule LookaheadParser do
    use AbnfParsec,
      parse: :entry,
      abnf: """
      entry = ("A" SP atom "!") / ("BYE" SP atom)
      atom = 1*atom-char
      atom-char = <any CHAR except specials>
      specials = "!" / " "
      """
  end

  defmodule NestedLookaheadParser do
    use AbnfParsec,
      parse: :entry,
      abnf: """
      entry = atom "!"
      atom = <any CHAR except specials>
      specials = "ab" tail
      tail = "c"
      """
  end

  defmodule CallbackErrorParser do
    use AbnfParsec,
      parse: :entry,
      abnf: """
      entry = post / pre-entry
      pre-entry = "<" pre ">"
      post = 1*DIGIT ["." 1*DIGIT]
      pre = 1*DIGIT ["." 1*DIGIT]
      """,
      transform: %{
        "post" => {:post_traverse, {:check, [10]}},
        "pre" =>
          {:pre_traverse, {AbnfParsec.ErrorReportingTest.CallbackErrorParser, :check, [10]}}
      }

    def check(rest, args, context, _line, _offset, max) do
      if length(args) > max, do: {:error, "number too large"}, else: {rest, args, context}
    end
  end

  defmodule TermErrorParser do
    use AbnfParsec,
      parse: :entry,
      abnf: """
      entry = pair / "zz"
      pair = "a" num
      num = 1*DIGIT
      """,
      transform: %{"num" => {:post_traverse, {:reject, []}}}

    defp reject(_rest, _args, _context, _line, _offset), do: {:error, {:too_big, 5}}
  end

  defmodule LiteralsParser do
    use AbnfParsec,
      abnf: """
      words = "foo" "bar" "baz"
      grouped = "foo" ("bar" "baz")
      header = "Content-Length" ":" " " 1*DIGIT
      mixed = %s"foo" %x41 %x42-43
      repeated = 3"foo"
      """
  end

  defmodule SiblingParser do
    use AbnfParsec,
      parse: :entry,
      abnf: """
      entry = "(" item ")" / "zz"
      item = num-a / num-b
      num-a = 1*DIGIT
      num-b = 1*DIGIT "x"
      """
  end

  defmodule LengthPrefixedParser do
    use AbnfParsec,
      parse: :literal,
      abnf: """
      literal = "{" number "}" CRLF *OCTET
      number = 1*DIGIT
      """,
      skip: ["literal"],
      unbox: ["number"],
      transform: %{
        "number" => [{:reduce, {List, :to_string, []}}, {:map, {String, :to_integer, []}}]
      }

    defparsec :literal,
              ignore(string("{"))
              |> parsec(:number)
              |> ignore(string("}\r\n"))
              |> post_traverse({:take_bytes, []})
              |> tag(:literal)

    # TODO: match on `<<data::binary-size(^len), remaining::binary>>` once the minimum
    # Elixir version is 1.20, here and in the README recipe
    defp take_bytes(rest, [len], context, _line, _offset) do
      if byte_size(rest) >= len do
        data = binary_part(rest, 0, len)
        remaining = binary_part(rest, len, byte_size(rest) - len)
        {remaining, [data], context}
      else
        {:error, "expected #{len} bytes, got #{byte_size(rest)}"}
      end
    end
  end

  test "reports furthest position reached and rule path instead of outer choice fallback" do
    # `basic` matches "T a", leaving " b)" before the closing ")", so fetch-resp fails at byte 14.
    # Without furthest-error tracking, `response` would backtrack to byte 2 and report "BYE".
    assert {:error, reason, " b)", %{}, {1, 0}, 14} =
             BacktrackParser.parse("* 1 FETCH (T a b)")

    assert reason == ~s|expected string ")" (in fetch-resp)|
  end

  test "reports clean case-insensitive literal label when failing directly" do
    assert {:error, ~s(expected string "BYE"), "XYZ", %{}, {1, 0}, 0} =
             BacktrackParser.bye_resp("XYZ")
  end

  test "does not pollute furthest error with negative lookahead failures" do
    assert {:ok, _, "", _, _, _} = LookaheadParser.parse("A hello!")

    # At byte 7 (NUL), lookahead_not(specials) succeeds because `specials` fails,
    # then CHAR (%x01-7F) fails at byte 7. The reported error must be CHAR, not specials.
    assert {:error, reason, <<0, "!">>, %{}, {1, 0}, 7} = LookaheadParser.parse("A hello\0!")
    assert reason =~ "in atom-char > CHAR"
    refute reason =~ "specials"
  end

  test "does not report failures from rules nested inside a negative lookahead" do
    assert {:error, "expected string \"!\"", "bX", %{}, {1, 0}, 1} =
             NestedLookaheadParser.parse("abX")
  end

  test "keeps errors returned by transform callbacks over further parse failures" do
    digits = String.duplicate("1", 11)

    for {fun, input} <- [post: digits <> ".x", pre: digits <> ".x"] do
      assert {:error, "number too large", ".x", %{}, {1, 0}, 11} =
               apply(CallbackErrorParser, fun, [input])
    end

    # Callbacks that succeed do not affect furthest-error reporting.
    assert {:error, reason, "x", %{}, {1, 0}, 3} = CallbackErrorParser.pre_entry("<1.x")
    assert reason =~ "expected"

    assert Process.get(:__abnf_parsec_callback_error__) == nil
  end

  test "reports non-string callback reasons without raising" do
    assert {:error, "{:too_big, 5} (in pair > num)", "", %{}, {1, 0}, 4} =
             TermErrorParser.parse("a123")

    assert {:error, {:too_big, 5}, "", %{}, {1, 0}, 3} = TermErrorParser.num("123")
  end

  test "reports failures in adjacent literals at their own offset" do
    assert {:error, ~s(expected string "baz"), "XXX", _, _, 6} =
             LiteralsParser.words("foobarXXX")

    assert {:error, ~s(expected string "baz"), "XXX", _, _, 6} =
             LiteralsParser.grouped("foobarXXX")

    assert {:error, ~s(expected string " "), "5", _, _, 15} =
             LiteralsParser.header("content-length:5")

    assert {:error, _, "D", _, _, 4} = LiteralsParser.mixed("fooAD")
    assert {:error, ~s(expected string "foo"), "X", _, _, 6} = LiteralsParser.repeated("foofooX")

    assert {:ok, [words: ["foo", "bar", "baz"]], "", %{}, _, 9} =
             LiteralsParser.words("foobarbaz")

    assert {:ok, [repeated: ["foo", "foo", "foo"]], "", %{}, _, 9} =
             LiteralsParser.repeated("foofoofoo")
  end

  test "reports only actual nesting in the rule path" do
    assert {:error, reason, "q)", context, {1, 0}, 1} = SiblingParser.parse("(q)")
    assert reason =~ "(in item > num-b > DIGIT)"
    assert context == %{}

    assert {:error, _, "q", context, _, 0} = SiblingParser.item("q")
    assert context == %{}
  end

  test "cleans up error-tracking process state across parses" do
    assert {:error, _, _, _, _, _} = BacktrackParser.parse("* 1 FETCH (T a b)")
    assert Process.get(:__abnf_parsec_furthest_error__) == nil
    assert {:ok, _, "", _, _, _} = BacktrackParser.parse("* BYE ok")
  end

  test "length-prefixed literal recipe slices binary in O(1)" do
    assert {:ok, [literal: ["hello"]], "!", %{}, _, _} =
             LengthPrefixedParser.parse("{5}\r\nhello!")

    assert {:error, "expected 10 bytes, got 3", "abc", %{}, _, _} =
             LengthPrefixedParser.parse("{10}\r\nabc")
  end
end
