# Codex × Claude Adversarial Review

[简体中文](README.md) | English

An adversarial code and architecture review skill where **Codex** leads execution, **Claude Code CLI** performs read-only red-team auditing, and Codex independently verifies every finding before issuing a final verdict.

Suitable for code, architecture, product rules, documentation, and workflow audits—covering legacy health checks, pre-implementation design reviews, post-change verification, rule audits, and targeted inspections.

## Hard Safety Boundaries

- Codex builds neutral project context, invokes the auditor, verifies claims against real code, and makes final rulings (`accept` / `reject` / `defer` / `needs-confirmation`).
- Claude only inspects a sanitized temporary snapshot with read-only tools (`Read`, `Glob`, `Grep`).
- Conservative defaults: Haiku model, low reasoning effort, `$0.50` hard cost ceiling, single pass.
- Escalated models, higher budgets, retained snapshots, and overwriting outputs require explicit user authorization.
- `--scope` enforces real file-level snapshot filtering rather than prompt-only instructions.
- Common credentials, binaries, and high-confidence sensitive content are automatically excluded or blocked.

> Security Note: Automated redaction does not replace human review. Repositories containing production credentials or sensitive user data should still be inspected manually with strict `--scope` boundaries.

## Manual Installation

```bash
git clone https://github.com/Piloting06/codex-claude-review.git \
  ~/.codex/skills/codex-claude-review
```

You may also symlink the same directory into other compatible skill discovery roots.

## Local Verification

```bash
python3 -m unittest -v tests/test_codex_claude_review.py
python3 -m py_compile scripts/run_claude_review.py
python3 scripts/run_claude_review.py --help
```

Build a sanitized snapshot and review prompt without calling Claude (`--dry-run`):

```bash
python3 scripts/run_claude_review.py /absolute/path/to/project \
  --request "Audit primary architectural and security risks" \
  --mode targeted \
  --scope src \
  --dry-run
```

## License

Released under the [MIT License](LICENSE).
