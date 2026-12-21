'''Bounded heuristic checks for the local demo. Never log inspected values.'''
import html
import json
import re
import unicodedata
from urllib.parse import unquote

BAD_ESCAPE = re.compile(r'%(?![0-9a-fA-F]{2})')
ESCAPE = re.compile(r'%[0-9a-fA-F]{2}')
TRAVERSAL = re.compile(r'(?:^|[\\/=:])\.\.(?:[\\/]|$)')
SCRIPT = re.compile(
    r'<\s*(?:script|iframe|object|embed)\b|javascript\s*:'
    r'|<[^<>]{0,256}\s+on[a-z]{2,32}\s*='
)
SQL = re.compile(
    r'\bunion\s+(?:all\s+)?select\b'
    r'|;\s*(?:drop|alter|truncate)\s+table\b'
    r'|[\x27\x22]\s*(?:or|and)\s+[\x27\x22]?\w{1,64}[\x27\x22]?\s*='
    r'|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d'
)
COMMENT = re.compile(r'/\*.{0,256}?\*/', re.S)


def classify(value, *, encoded=False, plus=False):
    if encoded and BAD_ESCAPE.search(value):
        return 'invalid_encoding'
    if plus:
        value = value.replace('+', ' ')
    for depth in range(3):
        text = unicodedata.normalize('NFKC', html.unescape(value)).casefold()
        if '\x00' in text:
            return 'invalid_encoding'
        if TRAVERSAL.search(text):
            return 'path_traversal'
        if SCRIPT.search(text):
            return 'xss'
        if SQL.search(COMMENT.sub(' ', text)):
            return 'sql_injection'
        if not ESCAPE.search(value):
            break
        if depth == 2:
            return 'excessive_encoding'
        try:
            value = unquote(value, errors='strict')
        except UnicodeError:
            return 'invalid_encoding'
    return None


def inspect_target(target):
    path, _, query = target.decode('ascii').partition('?')
    reason = classify(path, encoded=True)
    if reason:
        return reason
    for field in query.split('&'):
        for part in field.split('=', 1):
            reason = classify(part, encoded=True, plus=True)
            if reason:
                return reason
    return None


def json_strings(root):
    # Objects are lists of pairs to preserve duplicate keys during inspection.
    stack = [root]
    remaining = 20000
    while stack:
        remaining -= 1
        if remaining < 0:
            raise ValueError('JSON complexity limit')
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, (list, tuple)):
            stack.extend(item)


def inspect_payload(content_type, body):
    if not body:
        return None
    media = content_type.partition(';')[0].strip().lower()
    try:
        text = body.decode('utf-8')
    except UnicodeError:
        return 'invalid_encoding'
    if media == 'application/json' or media.endswith('+json'):
        try:
            root = json.loads(text, object_pairs_hook=list)
            for value in json_strings(root):
                reason = classify(value)
                if reason:
                    return reason
        except (ValueError, RecursionError):
            return 'invalid_json'
        return None
    if media == 'application/x-www-form-urlencoded':
        if text.count('&') >= 1024:
            return 'too_many_fields'
        for field in text.split('&'):
            for value in field.split('=', 1):
                reason = classify(value, encoded=True, plus=True)
                if reason:
                    return reason
        return None
    if media in ('', 'text/plain'):
        return classify(text)
    return 'unsupported_media'


def category(reason):
    return {
        'passed': 'allowed',
        'method_denied': 'access_control',
        'path_denied': 'access_control',
        'temporary_block': 'rate_limit',
        'rate_limit': 'rate_limit',
        'sql_injection': 'sql_injection',
        'xss': 'cross_site_scripting',
        'path_traversal': 'path_traversal',
        'invalid_encoding': 'suspicious_encoding',
        'excessive_encoding': 'suspicious_encoding',
    }.get(reason, 'request_validation')
