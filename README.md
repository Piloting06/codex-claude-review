# Codex × Claude Adversarial Review

简体中文 | [English](README.en.md)

一个由 Codex 主驾、Claude Code CLI 只读挑刺、再由 Codex 独立核验与裁决的对抗审查 Skill。

它适合代码、架构、产品规则、文档和工作流审查，支持老项目体检、改动前审查、改动后复核、规则审计和定向审查。

## 核心边界

- Codex 理解项目、调用审查、核验证据并作出最终裁决。
- Claude 仅查看脱敏临时快照，只开放 `Read`、`Glob`、`Grep`。
- 默认使用 Haiku、低推理、最高 0.50 美元、最多一轮。
- 高价模型、更高预算、保留快照和覆盖输出都需要显式授权。
- `--scope` 会真实限制进入快照的文件，而不只是提示词说明。
- 常见凭据、二进制和高置信度敏感内容会被排除或直接阻断。

> 安全提醒：自动脱敏不能替代人工判断。包含生产密钥、真实用户数据或高度敏感材料的项目，仍应先做人工检查并严格限制 `--scope`。

## 一键复制：安装提示词

把下面整段复制给 Codex：

```text
请从 https://github.com/Piloting06/codex-claude-review 安装 Skill「codex-claude-review」。先检查仓库内容和安装目标，不要覆盖现有同名目录；将仓库安装到当前 Codex 可发现的 skills 目录，并验证 SKILL.md、agents/openai.yaml、references/protocol.md 和 scripts/run_claude_review.py 完整可用。完成后运行 Skill 校验、Python 语法检查和 --dry-run；不要实际调用 Claude，不要产生费用。最后告诉我安装路径和验证结果。
```

## 一键复制：启动审查

把下面整段复制给 Codex：

```text
使用 $codex-claude-review 对当前项目启动一次对抗性审查。先读取项目约定、README、关键实现、测试和 Git 状态，建立中立事实底座；根据当前任务自动选择审查模式并尽量用 --scope 限定必要范围。调用 Claude 前告诉我模型和预算上限；Claude 只负责只读挑刺，最终由 Codex 逐条核验证据、校准严重度并给出接受、拒绝、延期或待确认的裁决。除非我明确要求审查后实施，否则不要修改项目。
```

## 手动安装

```bash
git clone https://github.com/Piloting06/codex-claude-review.git \
  ~/.codex/skills/codex-claude-review
```

也可以把同一目录链接到其他兼容的 Skill 发现入口。

## 本地验证

```bash
python3 -m unittest -v tests/test_codex_claude_review.py
python3 -m py_compile scripts/run_claude_review.py
python3 scripts/run_claude_review.py --help
```

只构建脱敏快照和提示词、不调用 Claude：

```bash
python3 scripts/run_claude_review.py /absolute/path/to/project \
  --request "审查当前项目的主要风险" \
  --mode targeted \
  --scope src \
  --dry-run
```

## 许可

本项目采用 [MIT License](LICENSE)。
