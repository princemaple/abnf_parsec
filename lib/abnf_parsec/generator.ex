defmodule AbnfParsec.Generator do
  @moduledoc false

  @external_resource Path.join(:code.priv_dir(:abnf_parsec), "core.abnf")

  @core_rules AbnfParsec.Parser.parse!(File.read!(@external_resource))

  core_rulenames =
    Enum.map(
      @core_rules,
      fn {:rule, [{:rulename, rulename} | _definition]} ->
        rulename
      end
    )

  @core_rulenames core_rulenames

  def generate(rulelist, opts) do
    rules = for {:rule, _} = rule <- rulelist, do: rule
    required_core_rules = required_core_rules(rules)
    all_rules = required_core_rules ++ rules

    rules_by_name =
      Map.new(all_rules, fn {:rule, [{:rulename, rulename} | definition]} ->
        {normalize_rulename(rulename), {rulename, definition}}
      end)

    defs =
      for {:rule, [{:rulename, rulename} | definition]} <- all_rules do
        # transform core rules by default for convenience
        # TODO: maybe leave this to users or make it configurable
        definition =
          if rulename in @core_rulenames and not transformed?(rulename, opts),
            do: mark_text(definition, rules_by_name, opts),
            else: definition

        define(rulename, definition, opts)
      end

    has_active_rules? =
      Enum.any?(all_rules, fn {:rule, [{:rulename, rulename} | _]} ->
        rulename not in Map.get(opts, :skip, [])
      end)

    has_lookahead_helper? = has_active_rules? and ast_calls?(defs, :__abnf_enter_lookahead__)

    helpers =
      if has_active_rules? do
        error_tracking_helpers(has_lookahead_helper?)
      else
        []
      end

    helpers ++ defs
  end

  @doc """
  Merges incremental alternatives (`name =/ elements`) into the rule they extend, which
  is either an earlier rule or a core rule. Rule names are matched case-insensitively.
  """
  def merge_incremental_rules(rulelist) do
    rulelist
    |> Enum.reduce([], fn
      {:incremental_rule, [{:rulename, name} | definition]}, acc ->
        extend_rule(acc, name, definition)

      node, acc ->
        [node | acc]
    end)
    |> Enum.reverse()
  end

  @doc """
  Makes options accept the spelling used in an incremental alternative, by renaming it
  to the spelling of the rule it was merged into.
  """
  def resolve_option_names(opts, parsed, merged) do
    names = for {:rule, [{:rulename, name} | _]} <- merged, do: name

    aliases =
      for {:incremental_rule, [{:rulename, name} | _]} <- parsed,
          name not in names,
          into: %{} do
        {name, Enum.find(names, &(String.downcase(&1) == String.downcase(name)))}
      end

    resolve = &Map.get(aliases, &1, &1)

    Map.new(opts, fn
      {key, names} when key in [:ignore, :untag, :unwrap, :unbox, :skip] and is_list(names) ->
        {key, names |> Enum.map(resolve) |> Enum.uniq()}

      {:transform, transform} ->
        {:transform, Map.new(transform, fn {name, value} -> {resolve.(name), value} end)}

      opt ->
        opt
    end)
  end

  defp extend_rule(acc, name, definition) do
    extends? = fn node -> rule_named?(node, name) end

    cond do
      index = Enum.find_index(acc, extends?) ->
        List.update_at(acc, index, &add_alternatives(&1, definition))

      core_rule = Enum.find(@core_rules, extends?) ->
        [add_alternatives(core_rule, definition) | acc]

      true ->
        raise ArgumentError,
              "cannot extend rule #{inspect(name)} with \"=/\": " <>
                "it has to be defined with \"=\" first"
    end
  end

  defp rule_named?({:rule, [{:rulename, rulename} | _]}, name) do
    String.downcase(rulename) == String.downcase(name)
  end

  defp rule_named?(_node, _name), do: false

  defp add_alternatives({:rule, [rulename, element | comments]}, [new_element | new_comments]) do
    alternation = {:alternation, alternatives(element) ++ alternatives(new_element)}
    {:rule, [rulename, alternation | comments ++ new_comments]}
  end

  defp alternatives({:alternation, elements}), do: elements
  defp alternatives(element), do: [element]

  # `mix nimble_parsec.compile` only writes out what goes through NimbleParsec's own
  # macros, so hand it the plain functions as well. No-op outside of that task.
  @doc false
  def record_functions(code, module) do
    Macro.prewalk(code, fn
      {kind, _, [head, [do: body]]} = node when kind in [:def, :defp] ->
        {name, args, guards} =
          case head do
            {:when, _, [{name, _, args}, guards]} -> {name, args, guards}
            {name, _, args} -> {name, args, true}
          end

        NimbleParsec.Recorder.record(
          module,
          nil,
          kind,
          name,
          [{name, args, guards, body}],
          [],
          []
        )

        node

      node ->
        node
    end)

    :ok
  end

  @doc false
  def required_core_rules(rulelist) do
    required_rulenames =
      @core_rulenames --
        for(
          {:rule, [{:rulename, rulename} | _definition]} <- rulelist,
          do: String.upcase(rulename)
        )

    Enum.filter(@core_rules, fn {:rule, [{:rulename, rulename} | _definition]} ->
      rulename in required_rulenames
    end)
  end

  defp define(rulename, definition, opts) do
    parsec_name = normalize_rulename(rulename)
    impl_name = :"__abnf_#{parsec_name}"
    combinator_fn = :"#{parsec_name}__0"
    impl_fn = :"#{impl_name}__0"

    definition = expand(definition, opts[:mode] || :text)

    definition = transform(definition, get_in(opts, [:transform, rulename]))

    definition =
      cond do
        rulename in Map.get(opts, :ignore, []) ->
          Macro.pipe(definition, quote(do: ignore()), 0)

        rulename in Map.get(opts, :unwrap, []) ->
          Macro.pipe(definition, quote(do: unwrap_and_tag(unquote(parsec_name))), 0)

        rulename in Map.get(opts, :untag, []) ->
          Macro.pipe(definition, quote(do: wrap()), 0)

        rulename in Map.get(opts, :unbox, []) ->
          definition

        rulename in @core_rulenames ->
          # unbox core rules by default to achieve backwards compatibility
          # TODO: maybe leave this to users or make it configurable
          definition

        true ->
          Macro.pipe(definition, quote(do: tag(unquote(parsec_name))), 0)
      end

    cond do
      rulename in Map.get(opts, :skip, []) ->
        []

      opts[:private] ->
        capture = {:&, [], [{:/, [], [{combinator_fn, [], nil}, 6]}]}

        quote generated: true do
          defcombinatorp unquote(impl_name), unquote(definition)

          unquote(wrapper_def(combinator_fn, impl_fn, rulename))

          defp unquote(parsec_name)(binary, opts \\ []) when is_binary(binary) do
            __abnf_run__(binary, opts, unquote(capture))
          end
        end

      true ->
        doc = """
        Parses the given `binary` as #{parsec_name}.
        """

        capture = {:&, [], [{:/, [], [{combinator_fn, [], nil}, 6]}]}

        quote do
          defcombinatorp unquote(impl_name), unquote(definition)

          unquote(wrapper_def(combinator_fn, impl_fn, rulename))

          @doc unquote(doc)
          def unquote(parsec_name)(binary, opts \\ []) when is_binary(binary) do
            __abnf_run__(binary, opts, unquote(capture))
          end
        end
    end
  end

  defp wrapper_def(combinator_fn, impl_fn, rulename) do
    quote generated: true do
      defp unquote(combinator_fn)(rest, acc, _stack, context, line, offset) do
        case unquote(impl_fn)(rest, acc, [], context, line, offset) do
          {:ok, _, _, _, _, _} = ok ->
            ok

          error ->
            __abnf_record_error__(error, unquote(rulename))
        end
      end
    end
  end

  defp error_tracking_helpers(include_lookahead?) do
    base =
      quote generated: true do
        defp __abnf_run__(binary, opts, parsec_fun) do
          context = Map.new(Keyword.get(opts, :context, []))
          byte_offset = Keyword.get(opts, :byte_offset, 0)

          line =
            case Keyword.get(opts, :line, 1) do
              {_, _} = line -> line
              line -> {line, byte_offset}
            end

          prev = Process.delete(:__abnf_parsec_furthest_error__)
          prev_callback = Process.delete(:__abnf_parsec_callback_error__)
          explain_leftover? = Process.get(:__abnf_parsec_leftover_reason__) != nil

          try do
            case parsec_fun.(binary, [], [], context, line, byte_offset) do
              {:ok, acc, rest, context, line, offset}
              when rest == "" or not explain_leftover? ->
                {:ok, :lists.reverse(acc), rest, context, line, offset}

              # Alternatives fail all the time in a successful parse, so failures are only
              # tracked in a second run, when there is something to explain
              _ ->
                Process.put(:__abnf_parsec_furthest_error__, :none)
                result = parsec_fun.(binary, [], [], context, line, byte_offset)
                __abnf_explain__(result, explain_leftover?)
            end
          after
            if prev == nil do
              Process.delete(:__abnf_parsec_furthest_error__)
            else
              Process.put(:__abnf_parsec_furthest_error__, prev)
            end

            if prev_callback == nil do
              Process.delete(:__abnf_parsec_callback_error__)
            else
              Process.put(:__abnf_parsec_callback_error__, prev_callback)
            end
          end
        end

        defp __abnf_explain__({:ok, acc, rest, context, line, offset}, explain_leftover?) do
          # Picked up by `parse!/1` to explain why the rest was not parsed
          if explain_leftover? do
            Process.put(
              :__abnf_parsec_leftover_reason__,
              Process.get(:__abnf_parsec_furthest_error__)
            )
          end

          {:ok, :lists.reverse(acc), rest, context, line, offset}
        end

        defp __abnf_explain__({:error, reason, rest, context, line, offset}, _) do
          context = Map.drop(context, [:__abnf_path__, :__abnf_lookahead__])
          error = {:error, reason, rest, context, line, offset}

          case Process.get(:__abnf_parsec_furthest_error__) do
            {best_offset, best_line, best_rest, best_reason, best_rules}
            when best_offset > offset ->
              if Process.get(:__abnf_parsec_callback_error__) == reason do
                error
              else
                best_reason =
                  if is_binary(best_reason), do: best_reason, else: inspect(best_reason)

                {:error, "#{best_reason} (in #{Enum.join(best_rules, " > ")})", best_rest,
                 context, best_line, best_offset}
              end

            _ ->
              error
          end
        end

        # Records the failure if nothing got further, and returns the error with the
        # path of failing rules in its context. NimbleParsec hands a nested rule's error
        # to the parent unchanged, so the path only grows through actual nesting.
        defp __abnf_record_error__(error, rulename) do
          {:error, reason, rest, context, line, offset} = error
          best = Process.get(:__abnf_parsec_furthest_error__)

          if best == nil or Map.has_key?(context, :__abnf_lookahead__) do
            error
          else
            path = [rulename | Map.get(context, :__abnf_path__, [])]

            if best == :none or offset >= elem(best, 0) do
              Process.put(
                :__abnf_parsec_furthest_error__,
                {offset, line, rest, reason, path}
              )
            end

            {:error, reason, rest, Map.put(context, :__abnf_path__, path), line, offset}
          end
        end
      end

    lookahead =
      if include_lookahead? do
        [
          quote generated: true do
            defp __abnf_enter_lookahead__(rest, args, context, _line, _offset) do
              {rest, args, Map.put(context, :__abnf_lookahead__, true)}
            end
          end
        ]
      else
        []
      end

    [base | lookahead]
  end

  defp ast_calls?(ast, fun_name) do
    {_, found?} =
      Macro.prewalk(ast, false, fn
        ^fun_name, _ -> {fun_name, true}
        # prewalk does not visit the atom head of a call on its own
        {^fun_name, _, args} = node, _ when is_list(args) -> {node, true}
        node, acc -> {node, acc}
      end)

    found?
  end

  # Marks what can be reduced to a string. Alternatives that may produce tagged results,
  # which `List.to_string/1` would raise on, are left as they are.
  defp mark_text([element | comments], rules_by_name, opts) do
    text? = &text?(&1, rules_by_name, opts, MapSet.new())

    element =
      case {text?.(element), element} do
        {true, _} ->
          {:text, element}

        {false, {:alternation, alternatives}} ->
          {:alternation,
           alternatives
           |> Enum.chunk_by(text?)
           |> Enum.flat_map(fn [first | rest] = chunk ->
             cond do
               not text?.(first) -> chunk
               rest == [] -> [{:text, first}]
               true -> [{:text, {:alternation, chunk}}]
             end
           end)}

        {false, _} ->
          element
      end

    [element | comments]
  end

  defp text?({:rulename, name}, rules_by_name, opts, visited) do
    key = normalize_rulename(name)

    with false <- MapSet.member?(visited, key),
         {:ok, {rulename, definition}} <- Map.fetch(rules_by_name, key) do
      option? = fn option -> rulename in Map.get(opts, option, []) end

      cond do
        option?.(:skip) or option?.(:ignore) ->
          true

        option?.(:unwrap) ->
          false

        option?.(:untag) or option?.(:unbox) or rulename in @core_rulenames ->
          if transformed?(rulename, opts) do
            opts.transform[rulename] |> List.wrap() |> List.last() |> returns_string?()
          else
            text?(definition, rules_by_name, opts, MapSet.put(visited, key))
          end

        true ->
          false
      end
    else
      _ -> true
    end
  end

  defp text?({type, elements}, rules_by_name, opts, visited)
       when type in [:concatenation, :alternation, :option, :repetition] do
    text?(elements, rules_by_name, opts, visited)
  end

  defp text?({:exception, [range | _]}, rules_by_name, opts, visited) do
    text?(range, rules_by_name, opts, visited)
  end

  defp text?(elements, rules_by_name, opts, visited) when is_list(elements) do
    Enum.all?(elements, &text?(&1, rules_by_name, opts, visited))
  end

  defp text?(_, _, _, _), do: true

  # Transformations can return anything, so only those known to return strings count
  defp returns_string?({:replace, value}), do: is_binary(value)
  defp returns_string?({:reduce, {List, :to_string, []}}), do: true
  defp returns_string?({:reduce, {Enum, :join, _}}), do: true
  defp returns_string?({:reduce, {:erlang, :iolist_to_binary, []}}), do: true
  defp returns_string?({:reduce, {IO, :iodata_to_binary, []}}), do: true

  defp returns_string?({:map, {String, fun, _}}) do
    fun in [:upcase, :downcase, :capitalize, :trim, :replace, :to_string]
  end

  defp returns_string?(_), do: false

  defp transformed?(rulename, opts), do: get_in(opts, [:transform, rulename]) != nil

  defp transform(definition, transformations) do
    transformations |> List.wrap() |> Enum.reduce(definition, &do_transform/2)
  end

  defp do_transform(transformation, definition) do
    case transformation do
      {:reduce, mfa} ->
        Macro.pipe(definition, quote(do: reduce(unquote(Macro.escape(mfa)))), 0)

      {:map, mfa} ->
        Macro.pipe(definition, quote(do: map(unquote(Macro.escape(mfa)))), 0)

      {:replace, val} ->
        Macro.pipe(definition, quote(do: replace(unquote(Macro.escape(val)))), 0)

      {:pre_traverse, mfa} ->
        Macro.pipe(definition, traverse_call(:quoted_pre_traverse, mfa), 0)

      {:post_traverse, mfa} ->
        Macro.pipe(definition, traverse_call(:quoted_post_traverse, mfa), 0)

      nil ->
        definition
    end
  end

  defp traverse_call(fun, mfa) do
    quote do
      unquote(fun)({unquote(__MODULE__), :__traverse__, [unquote(Macro.escape(mfa))]})
    end
  end

  # Invoked by NimbleParsec at compile time. Remembers the reason returned by a
  # user callback, so that `__abnf_run__` does not replace it with a furthest error.
  @doc false
  def __traverse__(rest, acc, context, line, offset, mfa) do
    args = [rest, acc, context, line, offset]

    call =
      case mfa do
        {mod, fun, extra} ->
          quote(do: unquote(mod).unquote(fun)(unquote_splicing(args ++ Macro.escape(extra))))

        {fun, extra} ->
          quote(do: unquote(fun)(unquote_splicing(args ++ Macro.escape(extra))))
      end

    quote generated: true do
      case unquote(call) do
        {:error, reason} = error ->
          if Process.get(:__abnf_parsec_furthest_error__) != nil do
            Process.put(:__abnf_parsec_callback_error__, reason)
          end

          error

        result ->
          result
      end
    end
  end

  @doc false
  def normalize_rulename(rulename) do
    rulename
    |> String.downcase()
    |> String.replace("-", "_")
    |> String.to_atom()
  end

  @doc false
  def base_num(num, base) do
    String.to_integer(
      num,
      case base do
        "x" -> 16
        "d" -> 10
        "b" -> 2
      end
    )
  end

  defp pipe(a, b) do
    quote do
      unquote(a) |> unquote(b)
    end
  end

  defp expand(list, mode) when is_list(list) do
    [element] = Enum.reject(list, &match?({:comment, _}, &1))
    expand(element, mode)
  end

  defp expand({:text, element}, mode) do
    # `List.to_string/1` would encode bytes above 127 as codepoints
    to_text =
      case mode do
        :text -> {List, :to_string, []}
        :byte -> {:erlang, :iolist_to_binary, []}
      end

    do_transform({:reduce, to_text}, expand(element, mode))
  end

  defp expand({:rulename, rulename}, _mode) do
    parsec_name = normalize_rulename(rulename)

    quote do
      parsec(unquote(parsec_name))
    end
  end

  defp expand(string, mode) when is_binary(string) do
    expand({:case_insensitive, string}, mode)
  end

  defp expand({:case_insensitive, string}, _mode) when is_binary(string) do
    lower = String.downcase(string)
    upper = String.upcase(string)

    if lower == upper do
      quote do
        string(unquote(string))
      end
    else
      chars =
        Enum.zip_with(String.to_charlist(lower), String.to_charlist(upper), fn
          c, c -> quote(do: ascii_char([unquote(c)]))
          l, u -> quote(do: ascii_char([unquote(l), unquote(u)]))
        end)

      piped = Enum.reduce(chars, fn b, a -> pipe(a, b) end)
      label_text = "string #{inspect(string)}"

      quote do
        label(reduce(unquote(piped), {List, :to_string, []}), unquote(label_text))
      end
    end
  end

  defp expand({:case_sensitive, string}, _mode) when is_binary(string) do
    quote do
      string(unquote(string))
    end
  end

  defp expand({:num_literal, [{:base, base}, num]}, mode) do
    num = base_num(num, base)
    char_combinator([num], mode)
  end

  defp expand({:num_range, [{:base, base}, a, b]}, mode) do
    a = base_num(a, base)
    b = base_num(b, base)
    char_combinator([quote(do: unquote(a)..unquote(b))], mode)
  end

  defp expand({:num_sequence, [{:base, base} | nums]}, mode) do
    nums = Enum.map(nums, &base_num(&1, base))

    case mode do
      :text ->
        str = to_string(nums)

        quote do
          string(unquote(str))
        end

      :byte ->
        quote do
          string(<<unquote_splicing(nums)>>)
        end
    end
  end

  defp expand({:concatenation, elements}, mode) do
    separated =
      for {prev, element} <- Enum.zip([nil | elements], elements) do
        expanded = expand(element, mode)
        if mergeable?(prev) and mergeable?(element), do: separate(expanded), else: expanded
      end

    Enum.reduce(separated, fn
      {:|>, _, _} = b, a ->
        Enum.reduce(
          [a | b |> Macro.unpipe() |> Enum.map(&elem(&1, 0))],
          &pipe(&2, &1)
        )

      b, a ->
        pipe(a, b)
    end)
  end

  defp expand({:alternation, elements}, mode) do
    alternations =
      elements
      |> Enum.chunk_by(&num_char_element?/1)
      |> Enum.flat_map(fn
        [first | _] = chunk ->
          if num_char_element?(first) do
            ranges = Enum.map(chunk, &num_char_range/1)
            [char_combinator(ranges, mode)]
          else
            Enum.map(chunk, &expand(&1, mode))
          end
      end)

    case alternations do
      [single] ->
        single

      many ->
        quote do
          choice(unquote(many))
        end
    end
  end

  defp expand({:repetition, [{:repeat, repeat}, repeated]}, mode) do
    expanded = expand(repeated, mode)
    repeated = if separate_repeats?(repeat, repeated), do: separate(expanded), else: expanded

    # NimbleParsec requires `:max` to be positive and greater than `:min`
    max = repeat[:max]
    times = if max && max in [0, repeat[:min]], do: max, else: repeat[:times]

    case repeat do
      [] ->
        quote do
          repeat(unquote(repeated))
        end

      _ when is_integer(times) ->
        quote do
          duplicate(unquote(repeated), unquote(times))
        end

      repeat ->
        quote do
          times(unquote(repeated), unquote(repeat))
        end
    end
  end

  defp expand({:option, element}, mode) do
    option = expand(element, mode)

    quote do
      optional(unquote(option))
    end
  end

  defp expand({:prose_val, _}, _mode) do
    quote do
      ascii_string([{:not, ?\r}, {:not, ?\n}], min: 0)
    end
  end

  # Extension: Used in RFC3501

  defp expand({:exception, [range | exceptions]}, mode) do
    except = Enum.map(exceptions, &expand(&1, mode))
    proceed = expand(range, mode)

    lookahead =
      case except do
        [except] ->
          except

        [_ | _] ->
          quote do
            choice(unquote(except))
          end
      end

    lookahead_comb =
      if ast_calls?(lookahead, :parsec) do
        label_text = Enum.map_join(exceptions, " or ", &exception_label(&1, mode))

        quote do
          label(
            lookahead_not(
              empty()
              |> post_traverse({:__abnf_enter_lookahead__, []})
              |> unquote(lookahead)
            ),
            unquote(label_text)
          )
        end
      else
        quote do
          lookahead_not(unquote(lookahead))
        end
      end

    quote do
      unquote(lookahead_comb) |> unquote(proceed)
    end
  end

  # NimbleParsec merges adjacent fixed-size combinators into a single match, which
  # then fails as a whole at the offset of the first one. Wrapping an element in a
  # traversal that is not a plain passthrough keeps it a separate step, so that
  # a failure is reported where it happens.
  defp separate(expanded) do
    quote do
      quoted_post_traverse(unquote(expanded), {unquote(__MODULE__), :__separate__, []})
    end
  end

  # Invoked by NimbleParsec at compile time.
  @doc false
  def __separate__(rest, acc, context, _line, _offset) do
    {:{}, [], [{:__block__, [], [rest]}, acc, context]}
  end

  defp mergeable?(element) when is_binary(element), do: true

  defp mergeable?({type, _})
       when type in [
              :case_sensitive,
              :case_insensitive,
              :num_literal,
              :num_range,
              :num_sequence,
              :concatenation,
              :repetition
            ],
       do: true

  defp mergeable?(_), do: false

  # Repeated single characters are left merged.
  defp separate_repeats?(repeat, element) do
    (repeat[:times] || repeat[:min] || 0) > 1 and mergeable?(element) and
      not num_char_element?(element)
  end

  defp char_combinator(ranges, :text) do
    quote do
      utf8_char(unquote(ranges))
    end
  end

  defp char_combinator(ranges, :byte) do
    quote do
      ascii_char(unquote(ranges))
    end
  end

  defp num_char_element?({:num_literal, _}), do: true
  defp num_char_element?({:num_range, _}), do: true
  defp num_char_element?(_), do: false

  defp num_char_range({:num_literal, [{:base, base}, num]}), do: base_num(num, base)

  defp num_char_range({:num_range, [{:base, base}, a, b]}) do
    a = base_num(a, base)
    b = base_num(b, base)
    quote(do: unquote(a)..unquote(b))
  end

  defp exception_label({:rulename, name}, _mode), do: Atom.to_string(normalize_rulename(name))
  defp exception_label(str, _mode) when is_binary(str), do: "string #{inspect(str)}"

  defp exception_label({:num_literal, [{:base, base}, num]}, mode) do
    cp = base_num(num, base)
    prefix = if mode == :byte, do: "ASCII character", else: "utf8 codepoint"
    "#{prefix} equal to #{inspect(<<cp::utf8>>)}"
  end
end
