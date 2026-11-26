# Installation / Установка

## English

**You need:** Claude Code installed, Python 3.8+, macOS or Linux, `git`.

1. Download:
   ```bash
   git clone https://github.com/vezdesushiy/claude-security-gate
   cd claude-security-gate
   ```
2. (Recommended) Read the 6 files before installing: `agents/security-master.md`, `hooks/security-gate.py`, `hooks/security-confirm.py`, `hooks/security-watch.py`, `security/seclib.py`, `security/verdict.py`. They are short.
3. Install:
   ```bash
   python3 install.py
   ```
   It copies the files into `~/.claude/` and adds three hooks to `~/.claude/settings.json`. A backup `settings.json.bak-<date>` is saved next to it.
4. Restart Claude Code (close and reopen the session).
5. Check it works — ask Claude: *"run `npm install left-pad`"*. You should see `🛡 SECURITY GATE — check #1`, then Claude calls the `security-master` agent and shows a verdict.

**Confirming a risk.** 🟢 and 🟡 — send one message that says only `Accept risk 1`. 🔴 — send `Accept risk 1` twice, as two separate messages. Then ask Claude to repeat the command.

**Journal:** `~/.claude/security/risk-log.md`.

**Uninstall:** `python3 install.py --uninstall` (asks before deleting your risk journal). Backups of your settings are kept as `~/.claude/settings.json.bak-<date>`.

## Русский

**Нужно:** установленный Claude Code, Python 3.8+, macOS или Linux, `git`.

1. Скачать:
   ```bash
   git clone https://github.com/vezdesushiy/claude-security-gate
   cd claude-security-gate
   ```
2. (Советуем) Прочитать 6 файлов до установки — они короткие.
3. Установить:
   ```bash
   python3 install.py
   ```
   Скрипт копирует файлы в `~/.claude/` и добавляет три хука в `~/.claude/settings.json`, предварительно сохранив копию `settings.json.bak-<дата>`.
4. Перезапустить Claude Code.
5. Проверить — попросить Claude: *«выполни `npm install left-pad`»*. Должно появиться `🛡 SECURITY GATE — check #1`, затем Claude вызовет агента `security-master` и покажет вердикт.

**Подтверждение риска.** 🟢 и 🟡 — одно сообщение, в котором только `Принимаю риск 1`. 🔴 — два отдельных сообщения `Принимаю риск 1`. После этого попросить Claude повторить команду.

**Журнал:** `~/.claude/security/risk-log.md`.

**Удаление:** `python3 install.py --uninstall` (перед удалением журнала спросит). Копии настроек лежат рядом: `~/.claude/settings.json.bak-<дата>`.
