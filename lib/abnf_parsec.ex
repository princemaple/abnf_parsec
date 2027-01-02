defmodule AbnfParsec do
  alias AbnfParsec.{Analyzer, Parser, Generator}

  @moduledoc """
  Generates a parser from ABNF definition - text (`:abnf`) or file path (`:abnf_file`)

  An entry rule can be defined by `:parse`. If defined, a `parse/1` function and a
  `parse!/1` function will be generated with the entry rule.

  By default, every chunk defined by a rule is wrapped (in list) and tagged by the
  rulename. Use the options to `:untag`, `:unwrap` or both (`:unbox`).

  Parsed chunks (rules) can be discarded `:ignore`.

  Transformations (`:map`, `:reduce`, `:replace`) can be applied by passing in a
  `:transform` map with keys being rulenames and values being 2-tuples of
  transformation type (`:map`, `:reduce`, `:replace`), and mfa tuple (for `:map` and `reduce`)
  or a literal value (for `:replace`)

  Example usage:

      defmodule JsonParser do
        use AbnfParsec,
          abnf_file: "test/fixture/json.abnf",
          parse: :json_text,
          transform: %{
            "string" => {:reduce, {List, :to_string, []}},
            "int" => [{:reduce, {List, :to_string, []}}, {:map, {String, :to_integer, []}}],
            "frac" => {:reduce, {List, :to_string, []}},
            "null" => {:replace, nil},
            "true" => {:replace, true},
            "false" => {:replace, false}
          },
          untag: ["member"],
          unwrap: ["int", "frac"],
          unbox: [
            "JSON-text",
            "null",
            "true",
            "false",
            "digit1-9",
            "decimal-point",
            "escape",
            "unescaped",
            "char"
          ],
          ignore: [
            "name-separator",
            "value-separator",
            "quotation-mark",
            "begin-object",
            "end-object",
            "begin-array",
            "end-array"
          ]
      end

      json = ~s| {"a": {"b": 1.2, "c": [true]}, "d": null, "e": "e\\te"} |

      JsonParser.json_text(json)
      # or
      JsonParser.parse(json)
      # => {:ok, ...}
      JsonParser.parse!(json)
      # =>

      [
        object: [
          [
            string: ["a"],
            value: [
              object: [
                [string: ["b"], value: [number: [int: 1, frac: ".2"]]],
                [string: ["c"], value: [array: [value: [true]]]]
              ]
            ]
          ],
          [string: ["d"], value: [nil]],
          [string: ["e"], value: [string: ["e\\te"]]]
        ]
      ]
  """

  @type rulename :: binary()
  @type rulenames :: [rulename()]
  @type callback :: {module(), atom(), [term()]} | {atom(), [term()]}
  @type transformation ::
          {:map | :reduce | :pre_traverse | :post_traverse, callback()} | {:replace, term()}
  @type transformations :: %{optional(rulename) => transformation | [transformation]}

  @doc """
  All rules by default are wrapped and tagged. See NimbleParsec for more details.

  Options:

    - `:abnf` (`binary`) - ABNF directly in string data
    - `:abnf_file` (`binary`) - ABNF file path
    - `:mode` (`:text | :byte`) - whether numeric literals/ranges match UTF-8 codepoints (`:text`, default) or raw bytes (`:byte`)
    - `:debug` (`boolean`) - whether to output generated parser code
    - `:private` (`boolean`) - whether to keep the generated rules parsers as
      private functions.

    - `:skip` (`rulenames`) - rules to be skipped when generating parser code
      - so user can define their own parsec definition
    - `:ignore` (`rulenames`) - rules to be discarded after being parsed
    - `:untag` (`rulenames`) - rules to be wrapped only after being parsed
    - `:unwrap` (`rulenames`) - rules to be tagged only after being parsed
      - needs to be sure that there is only singular parsed entry
    - `:unbox` (`rulenames`) - made up term, to both untag and unwrap
    - `:transform` (`transformations`) - a map of `rulenames` to transformations
      - `{:map, mfa}`
      - `{:reduce, mfa}`
      - `{:replace, val}`
      - `{:post_traverse, mfa}`
      - `{:pre_traverse, mfa}`
    - `:parse` (`atom`) - described in module doc, needs to be an atom that is in
      normalized form of its original string rulename

  Options are evaluated at compile time, before the body of the module. They can use
  aliases, sigils and function calls, but not module attributes.

  Note: alternatives (`a / b`) are compiled to ordered `NimbleParsec.choice/1`
  (first match wins) and repetitions are greedy. Put longer or more specific
  alternatives first. Incremental alternatives (`a =/ c`) are appended after the
  alternatives the rule already has. Unknown rule names in options and shadowed prefix
  alternatives emit compile-time warnings, and so do left-recursive rules and unbounded
  repetitions of something that can match nothing, as both make the parser loop forever.
  """
  defmacro __using__(opts) do
    opts = eval_opts(opts, __CALLER__)

    {abnf, external_resource} =
      case Keyword.fetch(opts, :abnf_file) do
        {:ok, filepath} ->
          {File.read!(filepath), quote(do: @external_resource(unquote(Path.expand(filepath))))}

        :error ->
          {Keyword.fetch!(opts, :abnf), nil}
      end

    debug? = Keyword.get(opts, :debug, false)

    parse = Keyword.get(opts, :parse)

    opts = opts |> Map.new() |> Map.put_new(:transform, %{})

    parsed = Parser.parse!(abnf)
    rulelist = Generator.merge_incremental_rules(parsed)
    opts = Generator.resolve_option_names(opts, parsed, rulelist)
    Analyzer.validate!(rulelist, opts)
    Analyzer.analyze(rulelist, opts, __CALLER__)
    code = Generator.generate(rulelist, opts)
    Generator.record_functions(code, __CALLER__.module)
    parse_warning = Analyzer.parse_warning(rulelist, opts)
    rule_warnings = Analyzer.undefined_rule_warnings(rulelist, opts)

    if debug? do
      code
      |> Macro.to_string()
      |> Code.format_string!()
      |> IO.puts()
    end

    # Inlined, as the exception modules are not available at runtime in releases
    # when the dependency is set to `runtime: false`
    leftover_error = Macro.escape(%AbnfParsec.LeftoverTokenError{})
    unexpected_error = Macro.escape(%AbnfParsec.UnexpectedTokenError{})

    quote do
      import NimbleParsec

      unquote(external_resource)
      unquote(code)

      if unquote(parse_warning != nil or rule_warnings != []) do
        # The entry point and rules may still be defined by the module itself
        Module.put_attribute(
          __MODULE__,
          :__abnf_undefined_warnings__,
          unquote(Macro.escape({parse, parse_warning, rule_warnings}))
        )

        @before_compile {AbnfParsec.Analyzer, :warn_undefined}
      end

      if unquote(parse) do
        def parse(text) do
          text |> unquote({parse, [], []})
        end

        def parse!(text) do
          Process.put(:__abnf_parsec_leftover_reason__, :none)

          {result, reason} =
            try do
              {parse(text), Process.get(:__abnf_parsec_leftover_reason__)}
            after
              Process.delete(:__abnf_parsec_leftover_reason__)
            end

          # In characters, or in bytes with `mode: :byte`
          column = fn line_offset, offset ->
            size = offset - line_offset

            if unquote(opts[:mode] != :byte) and offset <= byte_size(text) do
              String.length(binary_part(text, line_offset, size)) + 1
            else
              size + 1
            end
          end

          case result do
            {:ok, syntax, "", _, _, _} ->
              syntax

            {:ok, _, leftover, _, {line, line_offset}, offset} ->
              explanation =
                case reason do
                  {error_offset, {line, line_offset}, _, error, rules}
                  when error_offset >= offset ->
                    error = if is_binary(error), do: error, else: inspect(error)

                    "#{error} (in #{Enum.join(rules, " > ")}) " <>
                      "at line #{line}, column #{column.(line_offset, error_offset)}"

                  _ ->
                    "expected end of input at line #{line}, column #{column.(line_offset, offset)}"
                end

              raise %{
                unquote(leftover_error)
                | message: "Leftover: #{leftover}\n\n#{explanation}"
              }

            {:error, error, _, _, {line, line_offset}, offset} ->
              raise %{
                unquote(unexpected_error)
                | message: "#{error} at line #{line}, column #{column.(line_offset, offset)}"
              }
          end
        end
      end
    end
  end

  # Evaluated at compile time, so that options can use aliases, sigils and function calls
  defp eval_opts(opts, env) do
    Macro.prewalk(opts, fn
      {:@, _, [{name, _, context}]} when is_atom(name) and is_atom(context) ->
        raise ArgumentError,
              "module attribute @#{name} cannot be used in the options of AbnfParsec, " <>
                "as they are evaluated before module attributes are set"

      node ->
        node
    end)

    {opts, _} = Code.eval_quoted(opts, [], env)
    opts
  end
end
