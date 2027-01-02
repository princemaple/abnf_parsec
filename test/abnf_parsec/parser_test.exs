defmodule AbnfParsec.ParserTest do
  use ExUnit.Case, async: true

  alias AbnfParsec.Parser

  test "parse comment" do
    assert {:ok, [comment: "abc"], "", %{}, {2, 7}, 7} = Parser.comment("; abc\r\n")
  end

  test "parse rulename" do
    assert {:ok, [rulename: "a"], "", %{}, {1, 0}, 1} = Parser.rulename("a")

    assert {:ok, [rulename: "abc"], "", %{}, {1, 0}, 3} = Parser.rulename("abc")

    assert {:ok, [rulename: "a1b2c3"], "", %{}, {1, 0}, 6} = Parser.rulename("a1b2c3")

    assert {:ok, [rulename: "a1-b2-c3"], "", %{}, {1, 0}, 8} = Parser.rulename("a1-b2-c3")
  end

  test "parse repetition" do
    assert {:ok, [repetition: [repeat: [min: 1, max: 2], rulename: "abc"]], "", %{}, {1, 0}, 6} =
             Parser.repetition("1*2abc")

    assert {:ok, [repetition: [repeat: [{:max, 2}], rulename: "abc"]], "", %{}, {1, 0}, 5} =
             Parser.repetition("*2abc")

    assert {:ok, [repetition: [repeat: [{:min, 1}], rulename: "abc"]], "", %{}, {1, 0}, 5} =
             Parser.repetition("1*abc")

    assert {:ok, [repetition: [repeat: [], rulename: "abc"]], "", %{}, {1, 0}, 4} =
             Parser.repetition("*abc")

    assert {:ok, [repetition: [repeat: [times: 3], rulename: "abc"]], "", %{}, {1, 0}, 4} =
             Parser.repetition("3abc")

    assert {:ok, [rulename: "abc"], "", %{}, {1, 0}, 3} = Parser.repetition("abc")
  end

  test "parse option" do
    assert {:ok, [option: [rulename: "a"]], "", %{}, {1, 0}, 3} = Parser.option("[a]")
  end

  test "parse group" do
    assert {:ok, [rulename: "a"], "", %{}, {1, 0}, 3} = Parser.group("(a)")
  end

  test "parse num_val" do
    assert {:ok, [num_literal: [{:base, "x"}, "12AF"]], "", %{}, {1, 0}, 6} =
             Parser.num_val("%x12AF")

    assert {:ok, [num_range: [{:base, "x"}, "31", "39"]], "", %{}, {1, 0}, 7} =
             Parser.num_val("%x31-39")

    assert {:ok, [num_sequence: [{:base, "x"}, "97", "66", "99"]], "", %{}, {1, 0}, 10} =
             Parser.num_val("%x97.66.99")
  end

  test "parse char_val" do
    assert {:ok, ["ab cd ef"], "", %{}, {1, 0}, 10} = Parser.char_val(~s|"ab cd ef"|)

    assert {:ok, [""], "", %{}, {1, 0}, 2} = Parser.char_val(~s|""|)

    assert {:ok, [case_insensitive: "WxYz"], "", %{}, {1, 0}, 8} = Parser.char_val(~s|%i"WxYz"|)

    assert {:ok, [case_sensitive: "WxYz"], "", %{}, {1, 0}, 8} = Parser.char_val(~s|%s"WxYz"|)
  end

  test "prefixes are case-insensitive" do
    assert {:ok, [num_range: [{:base, "x"}, "41", "5a"]], "", _, _, _} =
             Parser.num_val("%X41-5a")

    assert {:ok, [num_sequence: [{:base, "d"}, "65", "66"]], "", _, _, _} =
             Parser.num_val("%D65.66")

    assert {:ok, [num_literal: [{:base, "b"}, "101"]], "", _, _, _} = Parser.num_val("%B101")
    assert {:ok, [case_sensitive: "x"], "", _, _, _} = Parser.char_val(~s|%S"x"|)
    assert {:ok, [case_insensitive: "x"], "", _, _, _} = Parser.char_val(~s|%I"x"|)
  end

  test "digits have to fit the base" do
    assert {:ok, _, "A", _, _, _} = Parser.num_val("%d6A")
    assert {:ok, _, "2", _, _, _} = Parser.num_val("%b12")
  end

  test "reports the position of syntax errors" do
    for {abnf, line, column} <- [
          {~s|1 = "x"|, 1, 1},
          {~s|a : "x"|, 1, 2},
          {~s|a = %b12|, 1, 8},
          {~s|a = "x"\n\r\n\n  \nb = ("y"\nc = "z"|, 5, 5},
          {~s|a = "x"\n; c\n  / "y"|, 2, 1},
          {~s|a = "x"\n  / "y" ; d\n  / "z" ?|, 3, 8}
        ] do
      error = catch_error(Parser.parse!(abnf))
      text = abnf |> String.split(["\r\n", "\n"]) |> Enum.at(line - 1)

      assert Exception.message(error) ==
               "invalid ABNF at line #{line}, column #{column}:\n\n" <>
                 "    #{text}\n    #{String.duplicate(" ", column - 1)}^"
    end
  end

  test "parse prose_val" do
    assert {:ok, [prose_val: ""], "", %{}, {1, 0}, 2} = Parser.prose_val("<>")

    assert {:ok, [prose_val: "something"], "", %{}, {1, 0}, 11} = Parser.prose_val("<something>")

    assert {:ok, [prose_val: "as a last resort"], "", %{}, {1, 0}, 18} =
             Parser.prose_val("<as a last resort>")
  end

  test "parse exception" do
    assert {:ok, [exception: [{:rulename, "some-rule"}, "A"]], "", %{}, {1, 0}, 26} =
             Parser.exception(~s|<any some-rule except "A">|)

    assert {:ok,
            [
              exception: [
                {:rulename, "CHAR"},
                "A",
                {:rulename, "DQUOTE"},
                {:num_literal, [{:base, "x"}, "42"]},
                {:rulename, "some-rule"}
              ]
            ], "", %{}, {1, 0}, 55} =
             Parser.exception(~s|<any CHAR except "A" and DQUOTE and %x42 and some-rule>|)
  end

  test "parse concatenation" do
    assert {:ok, [concatenation: [rulename: "a", rulename: "b"]], "", %{}, {1, 0}, 3} =
             Parser.concatenation("a b")

    assert {:ok, [rulename: "a"], "", %{}, {1, 0}, 1} = Parser.concatenation("a")
  end

  test "parse alternation" do
    assert {:ok, [alternation: [rulename: "a", rulename: "b"]], "", %{}, {1, 0}, 5} =
             Parser.alternation("a / b")

    assert {:ok, [rulename: "a"], "", %{}, {1, 0}, 1} = Parser.alternation("a")
  end

  test "parse element" do
    assert {:ok, ["abc"], "", %{}, {1, 0}, 5} = Parser.element(~s|"abc"|)

    assert {:ok,
            [
              option: [
                concatenation: [rulename: "a", rulename: "b", rulename: "c"]
              ]
            ], "", %{}, {1, 0}, 7} = Parser.element("[a b c]")

    assert {:ok, [rulename: "a-b-c"], "", %{}, {1, 0}, 5} = Parser.element("a-b-c")

    assert {:ok, [concatenation: [rulename: "a", rulename: "b", rulename: "c"]], "", %{}, {1, 0},
            7} = Parser.element("(a b c)")
  end

  test "parse" do
    assert {:ok, [rule: [rulename: "a", num_literal: [{:base, "x"}, "1"]]], "", %{}, {2, 9}, 9} =
             Parser.parse("a = %x1")

    assert {:ok,
            [
              rule: [
                rulename: "a",
                alternation: ["a", {:num_literal, [{:base, "x"}, "31"]}]
              ]
            ], "", %{}, {2, 16}, 16} = Parser.parse(~s{a = "a" / %x31})

    assert {:ok, [rule: [{:rulename, "a"}, "1"], rule: [{:rulename, "b"}, "2"]], "", %{}, {3, 18},
            18} =
             Parser.parse("""
             a = "1"
             b = "2"
             """)

    assert {:ok, [rule: [{:rulename, "a"}, "1", {:comment, "a = 1"}]], "", %{}, {2, 16}, 16} =
             Parser.parse("""
             a = "1"; a = 1
             """)

    assert {:ok,
            [
              rule: [
                {:rulename, "a"},
                "1",
                {:comment, "a = 1"},
                {:comment, "b does not exist"}
              ]
            ], "", %{}, {4, 46}, 46} =
             Parser.parse("""
             a = "1"
                 ; a = 1
                 ; b does not exist
             """)

    assert {:ok,
            [
              rule: [
                rulename: "rule",
                alternation: [
                  concatenation: [
                    rulename: "a",
                    concatenation: [
                      repetition: [repeat: [times: 3], rulename: "b"],
                      option: [concatenation: [rulename: "c", rulename: "d"]]
                    ]
                  ],
                  concatenation: [
                    num_literal: [{:base, "x"}, "49"],
                    repetition: [{:repeat, [times: 5]}, "x"]
                  ],
                  num_range: [{:base, "x"}, "51", "59"],
                  repetition: [
                    repeat: [min: 1, max: 2],
                    alternation: [rulename: "b", rulename: "c"]
                  ]
                ]
              ]
            ], "", %{}, {2, 56}, 56} =
             Parser.parse(~s|rule = a (3b [c d]) / %x49 5"x" / %x51-59 / 1*2(b / c)|)
  end

  test "parse incremental alternatives" do
    assert [
             rule: [{:rulename, "a"}, "1"],
             incremental_rule: [
               {:rulename, "a"},
               {:alternation, ["2", "3"]},
               {:comment, "more"}
             ],
             incremental_rule: [{:rulename, "a"}, "4"]
           ] =
             Parser.parse!("""
             a = "1"
             a =/ "2" / "3" ; more
             a=/"4"
             """)
  end

  test "ignores comments in the middle of a rule" do
    for abnf <- [
          ~s|a ; c\n = ("x" / "y") "z"|,
          ~s|a = ; c\n ("x" / "y") "z"|,
          ~s|a = ( ; c\n "x" / "y") "z"|,
          ~s|a = ("x" ; c\n / "y") "z"|,
          ~s|a = ("x" / ; c\n "y") "z"|,
          ~s|a = ("x" / "y" ; c\n ) "z"|,
          ~s|a = ("x" / "y") ; c\n "z"|,
          ~s|a = ("x" / "y")\n ; c\n ; d\n "z"|
        ] do
      assert [rule: [rulename: "a", concatenation: [{:alternation, ["x", "y"]}, "z"]]] =
               Parser.parse!(abnf)
    end

    assert [rule: [rulename: "a", option: ["x"]]] = Parser.parse!(~s|a = [ ; c\n "x" ; d\n ]|)
  end

  test "parse!" do
    assert [rule: [rulename: "a", num_literal: [{:base, "x"}, "1"]]] =
             Parser.parse!("a = %x1\r\n")

    assert [
             rule: [
               rulename: "a",
               alternation: ["a", {:num_literal, [{:base, "x"}, "31"]}]
             ]
           ] = Parser.parse!(~s{a = "a" / %x31})

    assert [rule: [{:rulename, "a"}, "1"], rule: [{:rulename, "b"}, "2"]] =
             Parser.parse!("""
             a = "1"

             b = "2"
             """)

    assert_raise AbnfParsec.UnexpectedTokenError, fn ->
      Parser.parse!("1 = %x1")
    end

    assert_raise AbnfParsec.LeftoverTokenError, fn ->
      Parser.parse!("a = %x1\r\nb = ?")
    end

    assert Parser.parse!(File.read!("test/fixture/abnf.abnf"))
  end

  test "extra utf8 range" do
    assert Application.get_env(:abnf_parsec, :extra_utf8_range) == [0x2190..0x21FF]

    assert [
             comment: "U+219x  ←   ↑   →   ↓   ↔   ↕   ↖   ↗   ↘   ↙   ↚   ↛   ↜   ↝   ↞   ↟",
             comment: "U+21Ax  ↠   ↡   ↢   ↣   ↤   ↥   ↦   ↧   ↨   ↩   ↪   ↫   ↬   ↭   ↮   ↯",
             comment: "U+21Bx  ↰   ↱   ↲   ↳   ↴   ↵   ↶   ↷   ↸   ↹   ↺   ↻   ↼   ↽   ↾   ↿",
             comment: "U+21Cx  ⇀   ⇁   ⇂   ⇃   ⇄   ⇅   ⇆   ⇇   ⇈   ⇉   ⇊   ⇋   ⇌   ⇍   ⇎   ⇏",
             comment: "U+21Dx  ⇐   ⇑   ⇒   ⇓   ⇔   ⇕   ⇖   ⇗   ⇘   ⇙   ⇚   ⇛   ⇜   ⇝   ⇞   ⇟",
             comment: "U+21Ex  ⇠   ⇡   ⇢   ⇣   ⇤   ⇥   ⇦   ⇧   ⇨   ⇩   ⇪   ⇫   ⇬   ⇭   ⇮   ⇯",
             comment: "U+21Fx  ⇰   ⇱   ⇲   ⇳   ⇴   ⇵   ⇶   ⇷   ⇸   ⇹   ⇺   ⇻   ⇼   ⇽   ⇾   ⇿",
             rule: [{:rulename, "a"}, "a"]
           ] =
             Parser.parse!("""
             ; U+219x  ←   ↑   →   ↓   ↔   ↕   ↖   ↗   ↘   ↙   ↚   ↛   ↜   ↝   ↞   ↟
             ; U+21Ax  ↠   ↡   ↢   ↣   ↤   ↥   ↦   ↧   ↨   ↩   ↪   ↫   ↬   ↭   ↮   ↯
             ; U+21Bx  ↰   ↱   ↲   ↳   ↴   ↵   ↶   ↷   ↸   ↹   ↺   ↻   ↼   ↽   ↾   ↿
             ; U+21Cx  ⇀   ⇁   ⇂   ⇃   ⇄   ⇅   ⇆   ⇇   ⇈   ⇉   ⇊   ⇋   ⇌   ⇍   ⇎   ⇏
             ; U+21Dx  ⇐   ⇑   ⇒   ⇓   ⇔   ⇕   ⇖   ⇗   ⇘   ⇙   ⇚   ⇛   ⇜   ⇝   ⇞   ⇟
             ; U+21Ex  ⇠   ⇡   ⇢   ⇣   ⇤   ⇥   ⇦   ⇧   ⇨   ⇩   ⇪   ⇫   ⇬   ⇭   ⇮   ⇯
             ; U+21Fx  ⇰   ⇱   ⇲   ⇳   ⇴   ⇵   ⇶   ⇷   ⇸   ⇹   ⇺   ⇻   ⇼   ⇽   ⇾   ⇿
             a = "a"
             """)
  end
end
