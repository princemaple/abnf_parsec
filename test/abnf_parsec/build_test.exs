defmodule AbnfParsec.BuildTest do
  use ExUnit.Case, async: true

  @json Path.expand("../fixture/json.abnf", __DIR__)

  test "tracks the grammar file, so that changes to it trigger a recompile" do
    defmodule Tracked do
      use AbnfParsec, abnf_file: "test/fixture/json.abnf"

      def resources, do: @external_resource
    end

    assert Tracked.resources() == [@json]
  end

  test "generated parsers do not call AbnfParsec, which may be absent at runtime" do
    [{module, beam}] =
      Code.compile_string("""
      defmodule AbnfParsec.BuildTest.Standalone do
        use AbnfParsec, abnf: "a = \\"x\\"", parse: :a
      end
      """)

    {:ok, {_, imports: imports}} = :beam_lib.chunks(beam, [:imports])

    refute Enum.any?(imports, fn {mod, _, _} -> inspect(mod) =~ ~r/^(AbnfParsec|NimbleParsec)/ end)

    assert_raise AbnfParsec.UnexpectedTokenError,
                 ~s|expected string "x" at line 1, column 1|,
                 fn ->
                   module.parse!("q")
                 end

    assert_raise AbnfParsec.LeftoverTokenError, ~r/^Leftover: q\n/, fn -> module.parse!("xq") end
  end
end
