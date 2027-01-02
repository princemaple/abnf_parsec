defmodule AbnfParsec.CoreTextTest do
  use ExUnit.Case, async: true

  defmodule Bytes do
    use AbnfParsec,
      mode: :byte,
      abnf: """
      word = 1*VCHAR
      VCHAR =/ UTF8-2
      UTF8-2 = %xC2-DF %x80-BF
      octets = 2OCTET
      """,
      unbox: ["UTF8-2"]
  end

  defmodule Transformed do
    use AbnfParsec,
      abnf: """
      digits = 1*DIGIT
      DIGIT =/ wild / shout
      wild = "*"
      shout = "x"
      """,
      unbox: ["wild", "shout"],
      transform: %{
        "wild" => {:replace, :wild},
        "shout" => {:map, {String, :upcase, []}}
      }
  end

  defmodule TransformedCore do
    use AbnfParsec,
      abnf: """
      hex = 1*HEXDIG
      eol = CRLF
      """,
      transform: %{
        "DIGIT" => {:reduce, {List, :to_integer, []}},
        "CR" => [{:reduce, {List, :to_string, []}}, {:map, {String, :upcase, []}}]
      }
  end

  test "core rules keep the matched bytes in byte mode" do
    assert {:ok, [word: ["a", "é"]], "", _, _, _} = Bytes.word("aé")
    assert {:ok, [octets: [<<200>>, "a"]], "", _, _, _} = Bytes.octets(<<200, ?a>>)
  end

  test "core rules leave results of transformed rules as they are" do
    assert {:ok, [digits: ["1", :wild, "X"]], "", _, _, _} = Transformed.digits("1*x")
    assert {:ok, [hex: [5, "a"]], "", _, _, _} = TransformedCore.hex("5a")
  end

  test "core rules still join transformed strings" do
    assert {:ok, [eol: ["\r\n"]], "", _, _, _} = TransformedCore.eol("\r\n")
  end
end
