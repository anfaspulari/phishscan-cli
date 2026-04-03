import sys

try:
    from colorama import init as _colorama_init, Fore, Style, Back
    _colorama_init(autoreset=True)
    _HAS_COLOR = True
except ImportError:
    _HAS_COLOR = False

    class _Stub:
        def __getattr__(self, _):
            return ''

    Fore  = _Stub()
    Style = _Stub()
    Back  = _Stub()

from utils.helpers import defang


def print_step(msg):
    print(_c(Fore.CYAN, '[+]') + ' ' + msg)


def print_error(msg):
    print(_c(Fore.RED, '[ERROR]') + ' ' + msg, file=sys.stderr)


def print_report(result):
    print()
    _bar('═', 54)
    print('  ' + _c(Fore.CYAN + Style.BRIGHT, 'PHISHSCAN REPORT'))
    _bar('═', 54)

    print()
    _section_head('EMAIL METADATA')
    _kv('File',    result['file'])
    _kv('Subject', result['headers']['subject'] or '(no subject)')
    _kv('Date',    result['headers']['date'] or '(unknown)')

    sender_str = defang(result['sender']) if result['sender'] else _dim('(none)')
    _kv('Sender', sender_str)

    if result['reply_to']:
        mismatch  = result['headers'].get('reply_to_mismatch', False)
        reply_str = defang(result['reply_to'])
        if mismatch:
            reply_str += '  ' + _c(Fore.RED + Style.BRIGHT, '[MISMATCH]')
        _kv('Reply-To', reply_str)

    print()
    _section_head('AUTHENTICATION')
    _kv_auth('SPF',  result['spf'],  good='pass', warn=('softfail',), bad=('fail', 'none'))
    _kv_auth('DKIM', result['dkim'], good='pass', warn=(),            bad=('fail', 'none', 'neutral'))

    url_count = result['url_analysis']['count']
    print()
    _section_head('URLs FOUND ({})'.format(url_count))

    if result['url_analysis']['defanged']:
        shorteners = set(result['url_analysis']['shorteners'])
        suspicious = set(result['url_analysis']['suspicious'])
        for url in result['url_analysis']['defanged']:
            flag = ''
            if url in suspicious:
                flag = '  ' + _c(Fore.RED,    '[SUSPICIOUS]')
            elif url in shorteners:
                flag = '  ' + _c(Fore.YELLOW, '[SHORTENER]')
            print('    ' + _c(Fore.WHITE, url) + flag)
    else:
        print('    ' + _dim('None found'))

    print()
    _section_head('EXTRACTED IOCs')
    iocs     = result['iocs']
    any_iocs = any([iocs['domains'], iocs['ips'], iocs['hashes']])

    if iocs['domains']:
        print('    ' + _label('Domains'))
        for d in iocs['domains']:
            print('      ' + defang(d))
    if iocs['ips']:
        print('    ' + _label('IP Addresses'))
        for ip in iocs['ips']:
            print('      ' + ip)
    if iocs['hashes']:
        print('    ' + _label('File Hashes'))
        for h in iocs['hashes']:
            print('      [{}]  {}'.format(h['type'].upper(), h['value']))
    if not any_iocs:
        print('    ' + _dim('None extracted'))

    print()
    _bar('─', 54)

    score   = result['score']
    verdict = result['verdict']

    if verdict == 'HIGH RISK PHISHING':
        v_color = Fore.RED
    elif verdict == 'SUSPICIOUS':
        v_color = Fore.YELLOW
    else:
        v_color = Fore.GREEN

    bar_str = _score_bar(score, v_color)
    print('  Score   : ' + _c(v_color + Style.BRIGHT, '{}/100'.format(score)) + '  ' + bar_str)
    print('  Verdict : ' + _c(v_color + Style.BRIGHT, verdict))
    _bar('─', 54)

    reasons = result['reasons']
    if reasons:
        print()
        _section_head('DETECTION REASONS')
        for reason in reasons:
            print('    ' + _c(Fore.YELLOW, '!') + '  ' + reason)

    if result.get('verbose'):
        print()
        _section_head('RULE BREAKDOWN  (--verbose)')
        for hit in result['rule_hits']:
            pts = hit['score']
            if pts == 0:
                color   = Fore.GREEN
                pts_str = '  +0'
            elif pts < 20:
                color   = Fore.YELLOW
                pts_str = '+{:>2}'.format(pts)
            else:
                color   = Fore.RED
                pts_str = '+{:>2}'.format(pts)
            label = hit['reason'] if hit['reason'] else '({})'.format(hit['rule'])
            print('    ' + _c(color, pts_str) + '  ' + label)

    print()


def _c(code, text):
    if _HAS_COLOR:
        return code + text + Style.RESET_ALL
    return text


def _dim(text):    return _c(Style.DIM, text)
def _label(text):  return _c(Fore.CYAN, text + ':')
def _bar(char, width): print(_c(Fore.CYAN, '  ' + char * width))


def _section_head(title):
    print('  ' + _c(Fore.CYAN, title))
    print('  ' + _c(Fore.CYAN, '─' * len(title)))


def _kv(key, value): print('  {:10s}  {}'.format(key, value))


def _kv_auth(key, value, good, warn, bad):
    value = value or 'none'
    if value == good:
        colored = _c(Fore.GREEN,  value.upper())
    elif value in bad:
        colored = _c(Fore.RED,    value.upper())
    elif value in warn:
        colored = _c(Fore.YELLOW, value.upper())
    else:
        colored = _c(Fore.YELLOW, value.upper())
    print('  {:10s}  {}'.format(key, colored))


def _score_bar(score, color):
    filled = score // 5
    empty  = 20 - filled
    bar    = '[' + '█' * filled + '░' * empty + ']'
    return _c(color, bar)
