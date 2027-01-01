# SPEC.md — Project-Specific Rule Overrides

Project-specific implementation choices explicitly required by `AI.md` live here, alongside rules that must contradict `AI.md` or global `CLAUDE.md`. A listed contradiction overrides the higher-level rule only for its stated scope; otherwise `AI.md` governs.

The server-hosting, TUI/CLI-style surface, and privileged-port rules that
previously lived here have been folded directly into `AI.md` (PART 0, PART 2, PART 3, PART 4).

## Date and time implementation

The application uses the pure-Rust `jiff` crate. Locale date and time patterns
use the formatter implemented in `src/common/i18n/mod.rs`: `%Y`, `%y`, `%m`,
`%d`, `%e`, `%H`, `%I`, `%M`, `%S`, `%B`, `%b`, `%A`, `%a`, `%p`, `%Z`, `%z`,
and `%%`. The application applies localized month names, digits, and day-period
words and formats in the operating-system local time zone.

## App reset

app_reset: true
reset_cutoff: 202612312214
set_by: specification
