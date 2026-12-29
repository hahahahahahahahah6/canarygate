import json
import os
import tempfile
import unittest
from pathlib import Path

from canarygate import cli
from canarygate.analyzer import SKIPPED, analyze_all
from canarygate.config import ConfigError, HookSpec, load_settings, normalize
from canarygate.prober import _target, build_event, probe_hook, run_hook
from canarygate.report import json_report
from canarygate.scanner import scan_all, scan_hook


class RobustnessTests(unittest.TestCase):
    def test_unique_names_and_shorthand(self):
        specs = normalize({'PreToolUse': [{'matcher': 'Bash', 'command': 'true'}, {'matcher': 'Bash', 'hooks': [{'command': 'false'}]}]})
        self.assertEqual([s.name for s in specs], ['PreToolUse[Bash]#0', 'PreToolUse[Bash]#1'])
        self.assertEqual(len(scan_all(specs)), 2)

    def test_config_validation_bom_args_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'settings.json'
            p.write_text('\ufeff' + json.dumps({'hooks': {'Stop': [{'command': 'python3', 'args': ['a b'], 'timeout': 2}]}}), encoding='utf-8')
            spec = load_settings(p)[0]
            self.assertEqual(spec.command, "python3 'a b'")
            self.assertEqual(spec.timeout, 2)
        for entry in ({'hooks': {}}, {'matcher': 2}, {'command': 4}, {'command': 'x', 'args': [1]}, {'command': 'x', 'timeout': 0}, {'command': 'x', 'timeout': None}):
            with self.subTest(entry=entry), self.assertRaises(ConfigError):
                normalize({'Stop': [entry]})

    def test_non_command_skipped(self):
        spec = normalize({'Stop': [{'hooks': [{'type': 'prompt'}]}]})[0]
        findings = scan_all([spec]); probe = probe_hook(spec, 'MARK', 1)
        results = analyze_all([spec], findings, [probe])
        self.assertEqual(results[0].status, SKIPPED)
        self.assertEqual(json.loads(json_report(results, 'MARK', 'x'))['summary']['dead'], 0)

    def test_tool_and_event_payloads(self):
        for tool, key in [('Bash', 'command'), ('Edit', 'new_string'), ('Read', 'file_path'), ('Write', 'content'), ('MultiEdit', 'content'), ('NotebookEdit', 'content'), ('Grep', 'pattern'), ('Glob', 'pattern'), ('WebFetch', 'url'), ('WebSearch', 'query'), ('Task', 'prompt'), ('mcp__x', 'input'), ('Other', 'input')]:
            with self.subTest(tool=tool):
                event = build_event('PostToolUse', 'MARK', tool)
                self.assertIn('MARK', event['tool_input'][key]); self.assertEqual(event['hook_event_name'], 'PostToolUse'); self.assertIn('tool_response', event)
                self.assertNotIn('MARK', json.dumps(build_event('PostToolUse', None, tool)))
        for event, key, value in [('Stop', 'stop_hook_active', False), ('SubagentStop', 'stop_hook_active', False), ('SessionStart', 'source', 'startup'), ('SessionEnd', 'reason', 'other'), ('PreCompact', 'trigger', 'manual'), ('Notification', 'message', None)]:
            payload = build_event(event, 'MARK')
            self.assertIn('MARK', json.dumps(payload)); self.assertIn(key, payload)
            if value is not None: self.assertEqual(payload[key], value)
        spec = HookSpec('x', 'PreToolUse', 'Edit|Write', 'true')
        self.assertFalse(probe_hook(spec, 'MARK', 1).skipped)

    def test_decisions(self):
        cases = [({'hookSpecificOutput': {'permissionDecision': 'deny'}}, 'block'), ({'permissionDecision': 'ask'}, 'block'), ({'decision': 'deny'}, 'block'), ({'decision': 'allow'}, 'allow'), ({'continue': False}, 'block')]
        for data, expected in cases:
            command = 'printf %s ' + __import__('shlex').quote('log\n' + json.dumps(data) + '\nend')
            self.assertEqual(run_hook(command, {}, 2).verdict, expected)
        self.assertEqual(run_hook("printf '%s\\n' '{\"decision\":\"deny\"}' '{\"decision\":\"allow\"}'", {}, 2).verdict, 'allow')
        self.assertEqual(run_hook("printf '{\"decision\":\"deny\"}'; exit 3", {}, 2).verdict, 'block')
        self.assertEqual(run_hook('exit 3', {}, 2).verdict, 'error')

    def test_scanner_wrappers_paths_and_executable(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / 'sub').mkdir(); script = root / 'sub' / 'gate.mjs'; script.write_text('ok')
            source = str(root / 'settings.json')
            for cmd in ("cd sub && node gate.mjs", "sh -c 'cd sub && node gate.mjs'", 'FOO=1 missingbin'):
                findings = scan_hook(HookSpec('x', 'Stop', '', cmd, source))
                errors = [f.message for f in findings if f.severity == 'error']
                if 'missingbin' in cmd: self.assertIn('missingbin', errors[0])
                else: self.assertFalse(errors)
            script.chmod(0o644)
            self.assertIn('script-not-executable', [f.code for f in scan_hook(HookSpec('x', 'Stop', '', './sub/gate.mjs', source))])
            claude = root / '.claude'; claude.mkdir()
            findings = scan_hook(HookSpec('x', 'Stop', '', 'node ${CLAUDE_PROJECT_DIR}/sub/gate.mjs', str(claude / 'settings.json')))
            self.assertFalse([f for f in findings if f.severity == 'error'])

    def test_cwd_timeout_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); settings = root / 'settings.json'; settings.write_text('{}')
            (root / 'gate.py').write_text('import sys\nsys.exit(0)\n')
            spec = HookSpec('x', 'Stop', '', 'python3 gate.py', str(settings), timeout=1)
            self.assertEqual(probe_hook(spec, 'MARK', 2).benign.verdict, 'allow')
            cli.main(['init', '--dir', d]); p = root / 'hooks' / 'alive_gate.py'; p.write_text('keep')
            cli.main(['init', '--dir', d]); self.assertEqual(p.read_text(), 'keep')
            cli.main(['init', '--dir', d, '--force']); self.assertNotEqual(p.read_text(), 'keep')
        for value in ('0', '-1', 'nan', 'inf'):
            with self.assertRaises(SystemExit) as error: cli.main(['run', '--timeout', value])
            self.assertEqual(error.exception.code, 2)


class TypoMatcherTests(unittest.TestCase):
    def test_near_miss_of_known_tool_is_typo_not_custom(self):
        self.assertEqual(_target('Bashh'), 'Bash')
        self.assertEqual(_target('Editt'), 'Edit')
        self.assertEqual(_target('Edit'), 'Edit')
        self.assertEqual(_target('MyCustomTool'), 'MyCustomTool')
        self.assertEqual(_target('mcp__server__do_thing'), 'mcp__server__do_thing')
