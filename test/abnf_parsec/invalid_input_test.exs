defmodule AbnfParsec.InvalidInputTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  defmodule Repeats do
    use AbnfParsec,
      abnf: """
      same = 2*2"x"
      none = *0"x"
      upto = 0*2"x"
      exact = 2"x"
      """
  end

  defmodule Words do
    use AbnfParsec,
      abnf: """
      words = *(word "," [CRLF])
      word = "foo"
      """,
      parse: :words
  end

  defmodule EvaluatedOptions do
    alias String, as: S

    use AbnfParsec,
      abnf_file: Path.join(["test", "fixture", "json.abnf"]),
      unbox: ~w(number int digit1-9),
      transform: %{
        "int" => [{:reduce, {List, :to_string, []}}, {:map, {S, :to_integer, []}}],
        "number" => {:map, {__MODULE__, :negate, []}}
      }

    def negate(number), do: -number
  end

  test "repeats with the same or zero bounds" do
    assert {:ok, [same: ["x", "x"]], "x", _, _, _} = Repeats.same("xxx")
    assert {:error, _, _, _, _, _} = Repeats.same("x")
    assert {:ok, [none: []], "x", _, _, _} = Repeats.none("x")
    assert {:ok, [upto: ["x", "x"]], "x", _, _, _} = Repeats.upto("xxx")
    assert {:ok, [exact: ["x", "x"]], "x", _, _, _} = Repeats.exact("xxx")
  end

  test "parse! explains leftovers" do
    assert_raise AbnfParsec.LeftoverTokenError,
                 ~s|Leftover: fox,\n\nexpected string "foo" (in word) at line 2, column 5|,
                 fn -> Words.parse!("foo,\r\nfoo,fox,") end

    assert Process.get(:__abnf_parsec_leftover_reason__) == nil
  end

  defmodule Accents do
    use AbnfParsec, abnf: ~s|a = "x" CRLF *%xE9 "y" ["z"]|, parse: :a
  end

  test "parse! counts columns in characters" do
    assert_raise AbnfParsec.UnexpectedTokenError, ~r/ at line 2, column 4$/, fn ->
      Accents.parse!("x\r\nééé!")
    end

    assert_raise AbnfParsec.LeftoverTokenError, ~r/ at line 2, column 5$/, fn ->
      Accents.parse!("x\r\néééy!")
    end
  end

  defmodule Rejecting do
    use AbnfParsec,
      abnf: ~s|a = "x" [b]\nb = "y"|,
      parse: :a,
      transform: %{"b" => {:post_traverse, {:reject, []}}}

    defp reject(_rest, _acc, _context, _line, _offset), do: {:error, :too_big}
  end

  test "parse! explains leftovers rejected by a callback" do
    assert_raise AbnfParsec.LeftoverTokenError, ~r/\n:too_big \(in b\) at line 1/, fn ->
      Rejecting.parse!("xy")
    end
  end

  test "options are evaluated" do
    assert {:ok, [-12], "", _, _, _} = EvaluatedOptions.number("12")
  end

  for {opts, message} <- [
        {[abnf: ~s|a = "x"\nA = "y"|], ~s|rule "A" is defined more than once|},
        {[abnf: ~s|a = 2*1"x"|], ~s|in rule "a", 2*1"x" has a minimum|},
        {[abnf: ~s|a = "x" [%x5A-41]|], ~s|in rule "a", %x5A-41 has a start|},
        {[abnf: ~s|a = %xD800-DFFF|], ~s|%xD800-DFFF is not a valid Unicode codepoint|},
        {[abnf: ~s|a = "x"|, mode: :bytes], "expected :mode option to be :text or :byte"},
        {[abnf: quote(do: @grammar)], "module attribute @grammar cannot be used"}
      ] do
    test "raises: #{message}" do
      error = catch_error(compile(unquote(Macro.escape(opts))))
      assert %ArgumentError{} = error
      assert Exception.message(error) =~ unquote(message)
    end
  end

  test "warns about undefined rules" do
    warnings =
      capture_io(:stderr, fn ->
        assert %CompileError{} =
                 catch_error(
                   compile(abnf: ~s|a = wrod skp\nword = "x"\nskp = "y"|, skip: ["skp"])
                 )
      end)

    assert warnings =~
             ~s|rule "a" refers to rule "wrod", which is not defined (did you mean "word"?)|

    assert warnings =~ ~s|rule "a" refers to rule "skp", which is in the :skip option but not|
  end

  test "does not warn about rules defined by the module" do
    assert capture_io(:stderr, fn ->
             compile([abnf: "a = b"], quote(do: defparsec(:b, string("q"))))
           end) == ""
  end

  defp compile(opts, body \\ nil) do
    Code.compile_quoted(
      quote do
        defmodule unquote(Module.concat(__MODULE__, "M#{System.unique_integer([:positive])}")) do
          use AbnfParsec, unquote(opts)
          unquote(body)
        end
      end
    )
  end
end
