defmodule AbnfParsec.Analyzer do
  @moduledoc false

  alias AbnfParsec.Generator

  @valid_opts [
    :abnf,
    :abnf_file,
    :debug,
    :private,
    :mode,
    :parse,
    :skip,
    :ignore,
    :untag,
    :unwrap,
    :unbox,
    :transform
  ]

  @rulename_list_opts [:ignore, :untag, :unwrap, :unbox, :skip]
  @box_opts [:ignore, :unwrap, :untag, :unbox]

  def analyze(rulelist, opts, env) do
    rules = for {:rule, _} = rule <- rulelist, do: rule
    required_core_rules = Generator.required_core_rules(rules)
    stacktrace = Macro.Env.stacktrace(env)

    validate_options(rules, required_core_rules, opts, stacktrace)

    skipped = MapSet.new(List.wrap(Map.get(opts, :skip, [])))
    check_alternatives(rules, skipped, stacktrace)
    check_infinite_loops(required_core_rules ++ rules, skipped, stacktrace)
  end

  @doc """
  Raises on grammars and options that no parser can be generated from.
  """
  def validate!(rulelist, opts) do
    mode = Map.get(opts, :mode, :text)

    unless mode in [:text, :byte] do
      raise ArgumentError, "expected :mode option to be :text or :byte, got: #{inspect(mode)}"
    end

    skipped = List.wrap(Map.get(opts, :skip, []))

    rules =
      for {:rule, [{:rulename, name} | definition]} <- rulelist, name not in skipped do
        {name, definition}
      end

    Enum.reduce(rules, MapSet.new(), fn {name, _}, seen ->
      norm = Generator.normalize_rulename(name)

      if norm in seen do
        raise ArgumentError,
              "rule #{inspect(name)} is defined more than once; " <>
                "use \"=/\" to add alternatives to a rule"
      end

      MapSet.put(seen, norm)
    end)

    for {name, definition} <- rules, node <- nodes(definition) do
      if problem = problem(node, mode) do
        raise ArgumentError, "in rule #{inspect(name)}, #{describe_node(node)} #{problem}"
      end
    end

    :ok
  end

  defp nodes({_type, children} = node) when is_list(children), do: [node | nodes(children)]
  defp nodes(nodes) when is_list(nodes), do: Enum.flat_map(nodes, &nodes/1)
  defp nodes(node), do: [node]

  defp problem({:repetition, [{:repeat, repeat}, _]}, _mode) do
    if repeat[:max] && repeat[:min] && repeat[:min] > repeat[:max] do
      "has a minimum that is greater than its maximum"
    end
  end

  defp problem({type, [{:base, base} | nums]}, mode)
       when type in [:num_literal, :num_range, :num_sequence] do
    nums = Enum.map(nums, &Generator.base_num(&1, base))

    cond do
      type == :num_range and hd(nums) > List.last(nums) ->
        "has a start that is greater than its end"

      mode == :text and Enum.any?(nums, &(&1 in 0xD800..0xDFFF or &1 > 0x10FFFF)) ->
        "is not a valid Unicode codepoint; use `mode: :byte` to match raw bytes"

      true ->
        nil
    end
  end

  defp problem(_node, _mode), do: nil

  @doc """
  Returns the warnings for rules that are referred to but not defined in the grammar,
  as a list of `{rule, warning}`. The module may still define them itself.
  """
  def undefined_rule_warnings(rulelist, opts) do
    rules = for {:rule, _} = rule <- rulelist, do: rule
    skipped = List.wrap(Map.get(opts, :skip, []))

    {skipped_rules, rules} =
      Enum.split_with(
        Generator.required_core_rules(rules) ++ rules,
        fn {:rule, [{:rulename, name} | _]} -> name in skipped end
      )

    names = for {:rule, [{:rulename, name} | _]} <- rules, do: name
    skipped_names = for {:rule, [{:rulename, name} | _]} <- skipped_rules, do: name
    defined = MapSet.new(names, &Generator.normalize_rulename/1)

    for {:rule, [{:rulename, name} | definition]} <- rules,
        {:rulename, reference} <- nodes(definition),
        norm = Generator.normalize_rulename(reference),
        norm not in defined,
        uniq: true do
      reason =
        if Enum.any?(skipped_names, &(Generator.normalize_rulename(&1) == norm)) do
          "which is in the :skip option but not defined by the module"
        else
          "which is not defined#{suggestion_hint(reference, names, &inspect/1)}"
        end

      {norm, "rule #{inspect(name)} refers to rule #{inspect(reference)}, #{reason}"}
    end
  end

  @doc """
  Returns the warning for a `:parse` option that names no rule in the grammar, if any.
  """
  def parse_warning(rulelist, opts) do
    rules = for {:rule, _} = rule <- rulelist, do: rule
    parse = Map.get(opts, :parse)

    names =
      for {:rule, [{:rulename, name} | _]} <- Generator.required_core_rules(rules) ++ rules,
          do: Generator.normalize_rulename(name)

    if is_atom(parse) and parse != nil and parse not in names do
      hint =
        suggestion_hint(Atom.to_string(parse), Enum.map(names, &Atom.to_string/1), &":#{&1}")

      "unknown rule #{inspect(parse)} in :parse option#{hint}"
    end
  end

  # `@before_compile` callback, as the module may define the entry point and rules itself.
  def warn_undefined(env) do
    {parse, parse_warning, rule_warnings} =
      Module.get_attribute(env.module, :__abnf_undefined_warnings__)

    defines? = &Module.defines?(env.module, {&1, &2})

    for {rule, message} <- rule_warnings, not defines?.(:"#{rule}__0", 6) do
      IO.warn(message, Macro.Env.stacktrace(env))
    end

    if parse_warning && not (defines?.(parse, 1) or defines?.(parse, 2)) do
      IO.warn(parse_warning, Macro.Env.stacktrace(env))
    end

    nil
  end

  ## Option validation

  defp validate_options(rulelist, required_core_rules, opts, stacktrace) do
    all_rules = required_core_rules ++ rulelist

    defined_names =
      MapSet.new(all_rules, fn {:rule, [{:rulename, name} | _]} -> name end)

    downcase_map =
      Map.new(defined_names, fn name -> {String.downcase(name), name} end)

    for key <- Map.keys(opts), key not in @valid_opts do
      hint =
        suggestion_hint(Atom.to_string(key), Enum.map(@valid_opts, &Atom.to_string/1), &":#{&1}")

      IO.warn("unknown option #{inspect(key)}#{hint}", stacktrace)
    end

    for opt_key <- @rulename_list_opts do
      for name <- List.wrap(Map.get(opts, opt_key, [])) do
        unless MapSet.member?(defined_names, name) do
          IO.warn(unknown_rule_message(name, opt_key, defined_names, downcase_map), stacktrace)
        end
      end
    end

    for {name, _} <- Map.get(opts, :transform, %{}) do
      unless MapSet.member?(defined_names, name) do
        IO.warn(unknown_rule_message(name, :transform, defined_names, downcase_map), stacktrace)
      end
    end

    with parse when not is_atom(parse) <- Map.get(opts, :parse) do
      IO.warn("expected :parse option to be an atom, got: #{inspect(parse)}", stacktrace)
    end

    warn_conflicting_box_options(opts, stacktrace)
  end

  defp warn_conflicting_box_options(opts, stacktrace) do
    occurrences =
      for opt_key <- @box_opts,
          name <- List.wrap(Map.get(opts, opt_key, [])),
          reduce: %{} do
        acc -> Map.update(acc, name, [opt_key], &(&1 ++ [opt_key]))
      end

    for {name, [winner | [_ | _]] = matched_opts} <- occurrences do
      IO.warn(
        "rule #{inspect(name)} appears in multiple options (#{inspect(matched_opts)}); #{inspect(winner)} takes precedence",
        stacktrace
      )
    end
  end

  defp unknown_rule_message(name, opt_key, defined_names, downcase_map) do
    name_str = if is_binary(name), do: name, else: to_string(name)

    case Map.get(downcase_map, String.downcase(name_str)) do
      nil ->
        hint = suggestion_hint(name_str, MapSet.to_list(defined_names), &inspect/1)
        "unknown rule #{inspect(name)} in #{inspect(opt_key)} option#{hint}"

      match ->
        "unknown rule #{inspect(name)} in #{inspect(opt_key)} option " <>
          "(did you mean #{inspect(match)}? Rule names in options are case-sensitive)"
    end
  end

  defp suggestion_hint(target, candidates, formatter) do
    down_target = String.downcase(target)

    best =
      candidates
      |> Enum.map(fn candidate ->
        {String.jaro_distance(down_target, String.downcase(candidate)), candidate}
      end)
      |> Enum.max_by(&elem(&1, 0), fn -> {0.0, nil} end)

    case best do
      {score, candidate} when score >= 0.8 ->
        " (did you mean #{formatter.(candidate)}?)"

      _ ->
        ""
    end
  end

  ## Infinite loop analysis

  defp check_infinite_loops(rulelist, skipped, stacktrace) do
    rules =
      for {:rule, [{:rulename, name} | definition]} <- rulelist,
          not MapSet.member?(skipped, name) do
        {Generator.normalize_rulename(name), name, extract_body(definition)}
      end

    empty_rules = empty_rules(rules, MapSet.new())

    for {_, name, body} <- rules, repetition <- endless_repetitions(body, empty_rules) do
      IO.warn(
        "in rule #{inspect(name)}, #{describe_node(repetition)} repeats something that can " <>
          "match nothing, which makes the parser loop forever",
        stacktrace
      )
    end

    names = Map.new(rules, fn {norm, name, _} -> {norm, name} end)
    edges = Map.new(rules, fn {norm, _, body} -> {norm, first_rules(body, empty_rules)} end)

    Enum.reduce(rules, MapSet.new(), fn {norm, name, _}, reported ->
      cycle = if norm not in reported, do: find_cycle([[norm]], norm, edges, MapSet.new())

      if cycle do
        IO.warn(
          "rule #{inspect(name)} is left-recursive " <>
            "(#{Enum.map_join(cycle, " -> ", &Map.fetch!(names, &1))}), " <>
            "which makes the parser loop forever; use repetition instead",
          stacktrace
        )

        MapSet.union(reported, MapSet.new(cycle))
      else
        reported
      end
    end)

    :ok
  end

  # Names of the rules that can succeed without consuming any input
  defp empty_rules(rules, known) do
    found = for {norm, _, body} <- rules, empty?(body, known), into: MapSet.new(), do: norm
    if MapSet.equal?(found, known), do: known, else: empty_rules(rules, found)
  end

  defp empty?(node, empty_rules) do
    case node do
      "" -> true
      {:case_insensitive, str} -> str == ""
      {:case_sensitive, str} -> str == ""
      {:prose_val, _} -> true
      {:option, _} -> true
      {:rulename, name} -> Generator.normalize_rulename(name) in empty_rules
      {:concatenation, elements} -> Enum.all?(elements, &empty?(&1, empty_rules))
      {:alternation, elements} -> Enum.any?(elements, &empty?(&1, empty_rules))
      {:exception, [range | _]} -> empty?(range, empty_rules)
      {:repetition, [{:repeat, rep}, elem]} -> repeat_min(rep) == 0 or empty?(elem, empty_rules)
      _ -> false
    end
  end

  defp endless_repetitions({:repetition, [{:repeat, repeat}, element]} = node, empty_rules) do
    unbounded? = not (Keyword.has_key?(repeat, :times) or Keyword.has_key?(repeat, :max))
    nested = endless_repetitions(element, empty_rules)
    if unbounded? and empty?(element, empty_rules), do: [node | nested], else: nested
  end

  defp endless_repetitions({type, elements}, empty_rules)
       when type in [:concatenation, :alternation, :option] do
    Enum.flat_map(elements, &endless_repetitions(&1, empty_rules))
  end

  defp endless_repetitions(_, _), do: []

  # Names of the rules that can be tried before any input is consumed
  defp first_rules(node, empty_rules) do
    case node do
      {:rulename, name} ->
        [Generator.normalize_rulename(name)]

      {:concatenation, elements} ->
        {skippable, rest} = Enum.split_while(elements, &empty?(&1, empty_rules))
        Enum.flat_map(skippable ++ Enum.take(rest, 1), &first_rules(&1, empty_rules))

      {:repetition, [_repeat, element]} ->
        first_rules(element, empty_rules)

      {type, elements} when type in [:alternation, :option, :exception] ->
        Enum.flat_map(elements, &first_rules(&1, empty_rules))

      _ ->
        []
    end
  end

  # Breadth-first, so that the shortest cycle is reported
  defp find_cycle([], _target, _edges, _visited), do: nil

  defp find_cycle([[current | _] = path | queue], target, edges, visited) do
    next = Map.get(edges, current, [])

    if target in next do
      Enum.reverse([target | path])
    else
      new = next |> Enum.uniq() |> Enum.reject(&(&1 in visited))
      paths = Enum.map(new, &[&1 | path])
      find_cycle(queue ++ paths, target, edges, MapSet.union(visited, MapSet.new(new)))
    end
  end

  ## Ordered-alternative prefix shadowing analysis

  defp check_alternatives(rulelist, skipped, stacktrace) do
    rules_by_norm =
      Map.new(rulelist, fn {:rule, [{:rulename, name} | definition]} ->
        {Generator.normalize_rulename(name), extract_body(definition)}
      end)

    for {:rule, [{:rulename, rulename} | definition]} <- rulelist,
        not MapSet.member?(skipped, rulename) do
      check_node(extract_body(definition), rulename, rules_by_norm, stacktrace)
    end
  end

  defp extract_body(definition) when is_list(definition) do
    case Enum.reject(definition, &match?({:comment, _}, &1)) do
      [element] -> element
      other -> other
    end
  end

  defp extract_body(other), do: other

  defp check_node({:alternation, elements}, rulename, rules_by_norm, stacktrace) do
    check_alternative_pairs(elements, rulename, rules_by_norm, stacktrace)

    Enum.each(elements, &check_node(&1, rulename, rules_by_norm, stacktrace))
  end

  defp check_node({:concatenation, elements}, rulename, rules_by_norm, stacktrace) do
    Enum.each(elements, &check_node(&1, rulename, rules_by_norm, stacktrace))
  end

  defp check_node({:repetition, [_repeat, element]}, rulename, rules_by_norm, stacktrace) do
    check_node(element, rulename, rules_by_norm, stacktrace)
  end

  defp check_node({:option, element}, rulename, rules_by_norm, stacktrace) do
    check_node(extract_body(element), rulename, rules_by_norm, stacktrace)
  end

  defp check_node(list, rulename, rules_by_norm, stacktrace) when is_list(list) do
    Enum.each(list, &check_node(&1, rulename, rules_by_norm, stacktrace))
  end

  defp check_node(_other, _rulename, _rules_by_norm, _stacktrace), do: :ok

  defp check_alternative_pairs([], _rulename, _rules_by_norm, _stacktrace), do: :ok

  defp check_alternative_pairs([earlier | rest], rulename, rules_by_norm, stacktrace) do
    Enum.each(rest, fn later ->
      case shadowed_reason(earlier, later, rules_by_norm) do
        {:shadowed, earlier_desc, later_desc} ->
          IO.warn(
            "in rule #{inspect(rulename)}, alternative #{earlier_desc} can match a prefix of " <>
              "later alternative #{later_desc}; because alternatives are ordered (first match wins), " <>
              "put the more specific or longer alternative first",
            stacktrace
          )

        :ok ->
          :ok
      end
    end)

    check_alternative_pairs(rest, rulename, rules_by_norm, stacktrace)
  end

  defp shadowed_reason(earlier, later, rules_by_norm) do
    with :no_match <- check_literal_shadowing(earlier, later, rules_by_norm),
         :no_match <- check_rule_shadowing(earlier, later, rules_by_norm) do
      :ok
    end
  end

  defp check_literal_shadowing(earlier, later, rules_by_norm) do
    with {:ok, a_lit} <- terminal_literal(earlier, rules_by_norm, MapSet.new()),
         {:ok, b_lit} <- leading_literal(later, rules_by_norm, MapSet.new()),
         true <- literal_shadows?(a_lit, b_lit) do
      {:shadowed, describe_node(earlier), describe_node(later)}
    else
      _ -> :no_match
    end
  end

  defp check_rule_shadowing(earlier, later, rules_by_norm) do
    with {:ok, norm_name} <- terminal_rulename(earlier),
         later_rules = leading_rulenames(later, rules_by_norm, MapSet.new()),
         true <- MapSet.member?(later_rules, norm_name) do
      {:shadowed, describe_node(earlier), describe_node(later)}
    else
      _ -> :no_match
    end
  end

  # Extracts a literal {str, case_insensitive?} if `node` can finish immediately
  # after matching that literal (either a standalone literal or followed only by
  # nullable elements like `[opt]` or `*elem`).
  defp terminal_literal(node, rules_by_norm, visited) do
    case node do
      str when is_binary(str) ->
        {:ok, {str, true}}

      {:case_insensitive, str} when is_binary(str) ->
        {:ok, {str, true}}

      {:case_sensitive, str} when is_binary(str) ->
        {:ok, {str, false}}

      {:num_literal, [{:base, base}, num]} ->
        {:ok, {<<Generator.base_num(num, base)::utf8>>, false}}

      {:num_sequence, [{:base, base} | nums]} ->
        str = nums |> Enum.map(&Generator.base_num(&1, base)) |> to_string()
        {:ok, {str, false}}

      {:concatenation, [first | rest]} ->
        if Enum.all?(rest, &nullable?/1) do
          terminal_literal(first, rules_by_norm, visited)
        else
          :error
        end

      {:rulename, name} ->
        norm = Generator.normalize_rulename(name)

        if MapSet.member?(visited, norm) do
          :error
        else
          case Map.fetch(rules_by_norm, norm) do
            {:ok, body} -> terminal_literal(body, rules_by_norm, MapSet.put(visited, norm))
            :error -> :error
          end
        end

      _ ->
        :error
    end
  end

  # Extracts the leading literal {str, case_insensitive?} that `node` must begin with.
  defp leading_literal(node, rules_by_norm, visited) do
    case node do
      str when is_binary(str) ->
        {:ok, {str, true}}

      {:case_insensitive, str} when is_binary(str) ->
        {:ok, {str, true}}

      {:case_sensitive, str} when is_binary(str) ->
        {:ok, {str, false}}

      {:num_literal, [{:base, base}, num]} ->
        {:ok, {<<Generator.base_num(num, base)::utf8>>, false}}

      {:num_sequence, [{:base, base} | nums]} ->
        str = nums |> Enum.map(&Generator.base_num(&1, base)) |> to_string()
        {:ok, {str, false}}

      {:concatenation, [first | _rest]} ->
        leading_literal(first, rules_by_norm, visited)

      {:repetition, [{:repeat, repeat}, elem]} ->
        if repeat_min(repeat) >= 1 do
          leading_literal(elem, rules_by_norm, visited)
        else
          :error
        end

      {:rulename, name} ->
        norm = Generator.normalize_rulename(name)

        if MapSet.member?(visited, norm) do
          :error
        else
          case Map.fetch(rules_by_norm, norm) do
            {:ok, body} -> leading_literal(body, rules_by_norm, MapSet.put(visited, norm))
            :error -> :error
          end
        end

      _ ->
        :error
    end
  end

  defp literal_shadows?({"", _}, _), do: true

  defp literal_shadows?({a, false}, {b, false}) do
    String.starts_with?(b, a)
  end

  defp literal_shadows?({a, _}, {b, _}) do
    String.starts_with?(String.downcase(b), String.downcase(a))
  end

  defp terminal_rulename({:rulename, name}) do
    {:ok, Generator.normalize_rulename(name)}
  end

  defp terminal_rulename({:concatenation, [{:rulename, name} | rest]}) do
    if Enum.all?(rest, &nullable?/1) do
      {:ok, Generator.normalize_rulename(name)}
    else
      :error
    end
  end

  defp terminal_rulename(_), do: :error

  defp leading_rulenames(node, rules_by_norm, visited) do
    case node do
      {:rulename, name} ->
        norm = Generator.normalize_rulename(name)

        if MapSet.member?(visited, norm) do
          MapSet.new([norm])
        else
          visited = MapSet.put(visited, norm)

          nested =
            case Map.fetch(rules_by_norm, norm) do
              {:ok, body} -> leading_rulenames(body, rules_by_norm, visited)
              :error -> MapSet.new()
            end

          MapSet.put(nested, norm)
        end

      {:concatenation, [first | _]} ->
        leading_rulenames(first, rules_by_norm, visited)

      {:repetition, [{:repeat, repeat}, elem]} ->
        if repeat_min(repeat) >= 1 do
          leading_rulenames(elem, rules_by_norm, visited)
        else
          MapSet.new()
        end

      _ ->
        MapSet.new()
    end
  end

  defp nullable?({:option, _}), do: true

  defp nullable?({:repetition, [{:repeat, repeat}, _]}) do
    repeat_min(repeat) == 0
  end

  defp nullable?(_), do: false

  defp repeat_min(repeat) do
    cond do
      Keyword.has_key?(repeat, :times) -> Keyword.fetch!(repeat, :times)
      Keyword.has_key?(repeat, :min) -> Keyword.fetch!(repeat, :min)
      true -> 0
    end
  end

  defp describe_node(str) when is_binary(str), do: inspect(str)
  defp describe_node({:case_insensitive, str}), do: "%i#{inspect(str)}"
  defp describe_node({:case_sensitive, str}), do: "%s#{inspect(str)}"
  defp describe_node({:rulename, name}), do: name
  defp describe_node({:num_literal, [{:base, b}, n]}), do: "%#{b}#{n}"
  defp describe_node({:num_sequence, [{:base, b} | ns]}), do: "%#{b}#{Enum.join(ns, ".")}"

  defp describe_node({:num_range, [{:base, b}, first, last]}), do: "%#{b}#{first}-#{last}"

  defp describe_node({:concatenation, elements}) do
    elements
    |> Enum.take(3)
    |> Enum.map_join(" ", &describe_node/1)
    |> then(fn text -> if length(elements) > 3, do: text <> " ...", else: text end)
  end

  defp describe_node({:option, elem}), do: "[#{describe_node(extract_body(elem))}]"

  defp describe_node({:repetition, [{:repeat, rep}, elem]}) do
    prefix =
      cond do
        Keyword.has_key?(rep, :times) -> "#{rep[:times]}"
        true -> "#{rep[:min]}*#{rep[:max]}"
      end

    "#{prefix}#{describe_node(elem)}"
  end

  defp describe_node({:alternation, elems}),
    do: "(#{Enum.map_join(elems, " / ", &describe_node/1)})"

  defp describe_node(other), do: inspect(other)
end
