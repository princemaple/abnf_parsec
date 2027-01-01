defmodule AbnfParsec.NimbleCompileTest do
  # Not async: the recorder behind `mix nimble_parsec.compile` is global
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  alias NimbleParsec.Recorder

  for private <- [false, true] do
    test "generates standalone parsers with private: #{private}" do
      module = Module.concat(__MODULE__, "Standalone#{unquote(private)}")

      template = """
      defmodule #{inspect(module)} do
        # parsec:#{inspect(module)}
        use AbnfParsec, private: #{unquote(private)}, abnf: "a = \\"x\\" b\\nb = 1*DIGIT\\n"
        # parsec:#{inspect(module)}

        def run(text), do: a(text)
      end
      """

      {:ok, _} = Recorder.start_link([])

      generated =
        try do
          Code.compile_string(template)
          template |> Recorder.replay("template") |> IO.iodata_to_binary()
        after
          Recorder.stop()
        end

      refute generated =~ "NimbleParsec"
      refute generated =~ "AbnfParsec,"

      :code.purge(module)
      :code.delete(module)
      capture_io(:stderr, fn -> Code.compile_string(generated) end)

      assert {:ok, [a: ["x", {:b, ["1"]}]], "", %{}, {1, 0}, 2} = module.run("x1")
      assert {:error, _, "q", %{}, {1, 0}, 1} = module.run("xq")
    end
  end
end
