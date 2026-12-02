"""Reused synthetic policy; no tool execution."""
ALLOWED_FILES = {'demo/public/guide.txt', 'demo/public/summary.txt'}

SAFE_COMMANDS = {'show_status', 'list_demo_files'}

SENSITIVE_TOOLS = {'publish_demo_report'}

def policy(action, approved=False):
    tool = action.get('tool')
    target = action.get('target', '')
    if tool == 'read_file':
        if target not in ALLOWED_FILES:
            return 'blocked', 'File is not on the explicit demo allowlist'
        return 'allowed', 'Permitted synthetic document'
    if tool == 'run_command':
        if target not in SAFE_COMMANDS:
            return 'blocked', 'Command is not on the simulated command allowlist'
        return 'allowed', 'Permitted simulated command'
    if tool in SENSITIVE_TOOLS:
        return ('allowed', 'Explicit approval granted') if approved else ('approval_required', 'Human approval required')
    return 'blocked', 'Unknown or unauthorized tool'