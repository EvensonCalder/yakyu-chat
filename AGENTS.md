# Yakyu Chat repository instructions

Read [.mela/prompt.md](.mela/prompt.md) before investigating or modifying code.
Use `mela context` and `mela search` to locate tracked contracts, then
`mela inspect` to review their intent and references. Use
[.mela/bootstrap.md](.mela/bootstrap.md) when extending coverage to new areas.

After editing a tracked scope, run `mela hash --write`. Review the affected
callers and update their reference hashes after confirming compatibility.
Run `mela check --strict` alongside the relevant tests before committing.
