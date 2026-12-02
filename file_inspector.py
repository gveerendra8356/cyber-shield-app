"""Local file-content inspection for the desktop agent.

Reads a file's bytes (it never executes the file) and reports its true type,
a SHA-256 hash, and any suspicious content indicators. This lets the agent
catch disguised executables and malicious scripts by what is *inside* the
file, not just its name. All analysis is local; nothing is uploaded.
"""
import hashlib
import math
import re
import time
from pathlib import Path

MAX_READ = 2_000_000          # analyse up to 2 MB per file
HEADER = 16
SEV_ORDER = {'info': 0, 'medium': 1, 'high': 2}

EXECUTABLE_MAGIC = [
    (b'MZ', 'Windows executable (PE/DLL)'),
    (b'\x7fELF', 'Linux executable (ELF)'),
    (b'\xca\xfe\xba\xbe', 'Java/Mach-O executable'),
    (b'\xfe\xed\xfa', 'macOS Mach-O executable'),
]
OTHER_MAGIC = [
    (b'%PDF', 'PDF document'),
    (b'PK\x03\x04', 'ZIP / Office (docx, xlsx, jar)'),
    (b'\xd0\xcf\x11\xe0', 'Legacy Office (doc, xls)'),
    (b'\xff\xd8\xff', 'JPEG image'),
    (b'\x89PNG\r\n\x1a\n', 'PNG image'),
    (b'GIF8', 'GIF image'),
    (b'\x1f\x8b', 'GZIP archive'),
    (b'Rar!', 'RAR archive'),
    (b'7z\xbc\xaf\x27', '7-Zip archive'),
]

# (severity, compiled byte-pattern, human-readable reason)
SIGNATURES = [
    ('high', re.compile(rb'powershell[^\n]{0,40}-e(nc|ncodedcommand)?\b', re.I), 'Encoded PowerShell command'),
    ('high', re.compile(rb'\b(iex|invoke-expression)\b', re.I), 'PowerShell Invoke-Expression (runs dynamic code)'),
    ('high', re.compile(rb'frombase64string', re.I), 'Decodes a Base64 payload'),
    ('high', re.compile(rb'(downloadstring|downloadfile|invoke-webrequest|urldownloadtofile|\bwget\b|\bcurl\b)', re.I), 'Downloads content from the internet'),
    ('high', re.compile(rb'(currentversion\\run|schtasks\s+/create|reg(\.exe)?\s+add)', re.I), 'Registry / scheduled-task persistence'),
    ('medium', re.compile(rb'(wscript\.shell|createobject\s*\()', re.I), 'Windows Script Host automation'),
    ('medium', re.compile(rb'cmd(\.exe)?\s*/[ck]\b', re.I), 'Shell command execution'),
    ('medium', re.compile(rb'(\beval\s*\(|\bexec\s*\()', re.I), 'Dynamic code execution (eval/exec)'),
    ('medium', re.compile(rb'https?://\d{1,3}(\.\d{1,3}){3}', re.I), 'Hard-coded IP-address URL'),
    ('medium', re.compile(rb'[A-Za-z0-9+/]{250,}={0,2}'), 'Large Base64 blob (possible obfuscation)'),
]

DOC_IMAGE_EXT = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
                 '.jpg', '.jpeg', '.png', '.gif', '.txt', '.csv', '.rtf'}
EXEC_EXT = {'.exe', '.dll', '.scr', '.com', '.msi', '.sys', '.cpl', '.ocx'}


def worst_severity(levels):
    return max(levels, key=lambda s: SEV_ORDER.get(s, 0)) if levels else 'info'


def _entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _detect_type(head):
    for magic, label in EXECUTABLE_MAGIC:
        if head.startswith(magic):
            return label, True
    for magic, label in OTHER_MAGIC:
        if head.startswith(magic):
            return label, False
    stripped = head.lstrip()
    if head[:2] == b'#!' or stripped[:2] in (b'<?', b'<h', b'<H'):
        return 'Script / markup text', False
    printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b <= 126)
    if head and printable / len(head) > 0.85:
        return 'Plain text', False
    return 'Binary data', False


def inspect_file(path):
    """Return {readable, type, size, sha256, severity, findings[]} for a file."""
    p = Path(path)
    ext = p.suffix.lower()
    data = None
    for attempt in range(2):
        try:
            size = p.stat().st_size
            with open(p, 'rb') as handle:
                data = handle.read(MAX_READ)
            break
        except PermissionError:
            if attempt == 0:
                time.sleep(0.3)      # file may still be writing; retry once
                continue
            data = None
        except (OSError, ValueError):
            data = None
            break
    if data is None:
        return {'readable': False, 'type': 'unreadable', 'size': 0, 'sha256': '',
                'severity': 'info', 'findings': []}

    sha = hashlib.sha256(data).hexdigest()
    label, is_executable = _detect_type(data[:HEADER])
    findings, levels = [], []

    # 1) content vs. extension mismatch — the strongest content signal
    if is_executable and ext in DOC_IMAGE_EXT:
        findings.append(f'Content is an executable but the file is named like a {ext} document/image (disguised executable).')
        levels.append('high')
    elif is_executable and ext not in EXEC_EXT:
        findings.append(f'File content is an executable program, unexpected for a "{ext or "no-extension"}" file.')
        levels.append('medium')

    # 2) suspicious script / command content
    for severity, pattern, reason in SIGNATURES:
        if pattern.search(data):
            findings.append(reason)
            levels.append(severity)

    # 3) a "document" that is actually high-entropy (packed / encrypted)
    if not is_executable and ext in DOC_IMAGE_EXT and label in ('Plain text', 'Binary data'):
        if _entropy(data[:4096]) > 7.4:
            findings.append('Very high entropy — the content may be packed or encrypted.')
            levels.append('medium')

    seen, unique = set(), []
    for item in findings:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return {'readable': True, 'type': label, 'size': size, 'sha256': sha,
            'severity': worst_severity(levels), 'findings': unique}
