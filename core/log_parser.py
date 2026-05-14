import re

_ANSI_RE    = re.compile(r'\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
_CTRL_RE    = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')
_NONASCII_RE = re.compile(r'[^\x09\x0a\x20-\x7e]')

_NOISE = (
    '[sudo] password', 'Are you sure you want to quit',
    'text records:', 'Q: {', 'A: PTR', 'A: TXT', 'A: SRV',
    'A: fe80', 'A: 192.', '00 00',
)

_SYSLOG_RE = re.compile(
    r'\[(\d{2}:\d{2}:\d{2})\]\s+\[sys\.log\]\s+\[(\w+)\]'
    r'\s+(?:\[([a-z0-9_.]+)\]\s*)?(.*)'
)
_EVENT_RE = re.compile(
    r'\[(\d{2}:\d{2}:\d{2})\]\s+\[([a-z0-9_.]+)\]\s+(.*)'
)


def _strip(raw):
    s = _ANSI_RE.sub('', raw)
    s = _CTRL_RE.sub('', s)
    s = _NONASCII_RE.sub('', s)
    return s.strip()


def parse_log_line(raw_line):
    raw_stripped = raw_line.strip()

    # Check emoji BEFORE stripping (emoji are non-ASCII and get wiped)
    for icon, level in (('🚀', 'start'), ('✅', 'success'), ('🛑', 'stop')):
        if raw_stripped.startswith(icon):
            msg = raw_stripped[len(icon):].strip()
            return {'time': '', 'level': level, 'module': 'system',
                    'message': msg, 'raw': msg}

    clean = _strip(raw_stripped)

    if not clean:
        return None

    if any(clean.startswith(p) for p in _NOISE):
        return None

    if clean.startswith('bettercap v'):
        return {'time': '', 'level': 'info', 'module': 'bettercap',
                'message': clean, 'raw': clean}

    # sys.log lines: [HH:MM:SS] [sys.log] [inf/war/err] [optional-module] msg
    m = _SYSLOG_RE.match(clean)
    if m:
        time_str, lvl_raw, submodule, rest = m.groups()
        lvl = lvl_raw.lower()
        if 'war' in lvl:   level = 'warning'
        elif 'err' in lvl: level = 'error'
        else:              level = 'info'
        if submodule:
            module, message = submodule.strip(), rest.strip()
        else:
            parts   = rest.strip().split(None, 1)
            module  = parts[0] if parts else 'sys.log'
            message = parts[1].strip() if len(parts) > 1 else ''
        return {'time': time_str, 'level': level, 'module': module,
                'message': message, 'raw': clean}

    # Generic event lines: [HH:MM:SS] [module] message
    m2 = _EVENT_RE.match(clean)
    if m2:
        time_str, module, message = m2.groups()
        return {'time': time_str, 'level': 'event',
                'module': module.strip(), 'message': message.strip(), 'raw': clean}

    return {'time': '', 'level': 'raw', 'module': '', 'message': clean, 'raw': clean}
