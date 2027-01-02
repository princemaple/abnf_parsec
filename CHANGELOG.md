## v2.3.0 - 2027-01-02

### ⚠️ Compatibility

- Errors raised by `parse!/1` include the position, and for leftover input also the reason.
  Check any code that matches on these messages, `parse/1` is not affected
- Reversed ranges, such as `%x5A-41`, used to compile and now raise
- Input that does not match is parsed twice, including any callbacks in `:transform`
- New compile-time warnings can fail builds that use `--warnings-as-errors`

### 🚀 Features

- Support incremental alternatives (`=/`), for both user-defined and core rules (#2)
- Warn about left-recursive rules and endless repetitions, e.g. `*["x"]`
- Report the line and column of syntax errors in the ABNF
- Explain undefined rules, duplicate rules, invalid codepoints, ranges and repeats, and
  an invalid `:mode`, instead of failing with an unrelated error
- Allow aliases, sigils and function calls in the options
- Parse valid input about a third faster, by tracking errors only when there is one to report

### 🐛 Bug Fixes

- Support uppercase prefixes (`%X41`, `%S"x"`), `5*5"x"`, `*0"x"` and empty prose (`<>`)
- Keep bytes above 127 as they are in core rules such as `OCTET` with `mode: :byte`, instead
  of encoding them as UTF-8
- Do not convert the results of transformed rules to strings in core rules that refer to them
- Recompile when the file given in `:abnf_file` changes
- Raise the proper exceptions from `parse!/1` in releases when using `runtime: false`

## v2.2.0 - 2027-01-01

### ⚠️ Compatibility

- Require Elixir 1.17 or later
- Error messages and positions have changed, check any code that matches on them
  - errors report the furthest position reached, followed by the rules that failed,
    e.g. `expected string "NIL" (in body-fld-md5 > nstring > nil)`
  - case insensitive literals read `expected string "BYE"` instead of
    `expected string "b" or string "B"...`
- New compile-time warnings can fail builds that use `--warnings-as-errors`

### 🚀 Features

- Warn about unknown option keys, unknown rule names in options and conflicting box options
- Warn about alternatives that are shadowed by an earlier one, e.g. `"a" / "ab"`
- Report the furthest failure instead of the last alternative tried (#112)
- Generate smaller parsers that compile faster

### 🐛 Bug Fixes

- Support empty string literals (`""`)

### 📚 Documentation

- Document ordered choice, greedy repetition, `:mode`, large grammars and length-prefixed data

## v2.1.0 - 2025-11-03

### 🚀 Features

- add :private option to use defparsecp @lud (#101)

## v2.0.0 - 2025-03-05

### Highlights 🎉

- Core rules are no longer special-cased, they are brought in via parsing and compiling `core.abnf`
  - hence they can now be transformed, ignored, just like other rules
- Core rules are now all transformed to string format by default
  - so when matching `*HEXDIG` on `"1A"`, instead of getting `[49, 65]`, you get `["1", "A"]`
  - however, performing `List.to_string` on either one gives you the same result - `"1A"`
- Core rules are defined only when they are not already defined in your abnf
  - if they are already defined in your abnf, they will be skipped
  - note the way we generate the functions unifies cases, so if you have `char` defined,
    the core rule `CHAR` will be ignored as well
  - this also makes it possible to override core rules

## v1.3.0 - 2025-01-30

- Add byte mode to generate parsers that work on byte representation instead of text codepoints

## v1.2.6 - 2025-01-29

- support utf-8 codepoint sequence

## v1.2.5 - 2025-01-29

### 🐛 Bug Fixes

- Fix core rule HEXDIG to allow lowercase chars

## v1.2.4 - 2025-01-28

### 🐛 Bug Fixes

- Fix nimble parsec deprecation warnings @sax (#82)

## v1.2.3 - 2025-01-06

### Fixed

- Generate utf8 matcher instead of ascii on num_range (c40c2b9) fix [#76](https://github.com/princemaple/abnf_parsec/issues/76)

## v1.2.1 - 2022-02-05

### Fixed

- String concatenation bug caused by case insensitivity implementation

## v1.2.0 - 2021-03-17

### Changed

Now strings default to be case insensitive

## v1.1.0 - 2020-12-28

### 🚀 Features

- Rfc7405 @guenni68 (#16)
  - Adds case-insensitive string matching but haven't switched default to case-insensitive yet

## v1.0.0 - 2020-11-03

Not much, just that it's stable enough

--------------------
[pre-1.0 CHANGELOG](https://github.com/princemaple/abnf_parsec/blob/v1.0.0/CHANGELOG.md)
