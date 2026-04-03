import re
from utils.helpers import is_suspicious_domain

_RULES = []


def _register(fn):
    _RULES.append(fn)
    return fn


def apply_rules(headers, url_analysis, iocs):
    return [rule(headers, url_analysis, iocs) for rule in _RULES]


def _hit(rule_id, score, reason=''):
    return {'rule': rule_id, 'score': score, 'reason': reason}


@_register
def rule_spf(headers, url_data, iocs):
    spf = headers.get('spf', 'none')
    if spf == 'fail':
        return _hit('spf_fail',     20, 'SPF validation failed (FAIL) — sender not authorised')
    if spf == 'softfail':
        return _hit('spf_softfail', 10, 'SPF soft failure (~all policy) — weak sender policy')
    if spf == 'none':
        return _hit('spf_none',     10, 'No SPF record published for sender domain')
    return _hit('spf_pass', 0)


@_register
def rule_dkim(headers, url_data, iocs):
    dkim = headers.get('dkim', 'none')
    if dkim in ('none', 'fail', 'neutral'):
        return _hit('dkim_absent', 10, 'DKIM signature absent or invalid ({})'.format(dkim.upper()))
    return _hit('dkim_pass', 0)


@_register
def rule_reply_to_mismatch(headers, url_data, iocs):
    if headers.get('reply_to_mismatch'):
        return _hit(
            'reply_to_mismatch', 25,
            'Reply-To domain ({}) differs from sender domain ({})'.format(
                headers.get('reply_to_domain', '?'),
                headers.get('from_domain', '?'),
            ),
        )
    return _hit('reply_to_ok', 0)


@_register
def rule_suspicious_sender(headers, url_data, iocs):
    domain = headers.get('from_domain', '')
    if domain and is_suspicious_domain(domain):
        return _hit('suspicious_sender', 25, 'Sender domain matches suspicious pattern: {}'.format(domain))
    return _hit('sender_ok', 0)


@_register
def rule_suspicious_urls(headers, url_data, iocs):
    suspicious = url_data.get('suspicious', [])
    if suspicious:
        sample = suspicious[0]
        extra = ' (+{} more)'.format(len(suspicious) - 1) if len(suspicious) > 1 else ''
        return _hit('suspicious_url', 25, 'Suspicious URL pattern detected: {}{}'.format(sample, extra))
    return _hit('urls_clean', 0)


@_register
def rule_url_shorteners(headers, url_data, iocs):
    shorteners = url_data.get('shorteners', [])
    if shorteners:
        return _hit('url_shortener', 15, 'URL shortener detected (destination hidden): {}'.format(shorteners[0]))
    return _hit('no_shorteners', 0)


@_register
def rule_many_urls(headers, url_data, iocs):
    count = url_data.get('count', 0)
    if count > 3:
        return _hit('many_urls', 10, 'High URL count ({} URLs) — unusual for legitimate email'.format(count))
    return _hit('url_count_ok', 0)


@_register
def rule_urgency_subject(headers, url_data, iocs):
    subject = headers.get('subject', '').lower()
    triggers = [
        'urgent', 'verify', 'suspended', 'unusual activity', 'confirm your',
        'immediate', 'action required', 'account locked', 'unauthorized',
        'limited time', 'expires', 'click here', 'update your',
    ]
    for kw in triggers:
        if kw in subject:
            return _hit('urgency_subject', 10, 'Subject line contains urgency trigger word: "{}"'.format(kw))
    return _hit('subject_ok', 0)


@_register
def rule_bare_ip_relay(headers, url_data, iocs):
    bare_ip = re.compile(r'\(\s*(\d{1,3}(?:\.\d{1,3}){3})\s*\)')
    private = re.compile(r'^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.)')
    for received in headers.get('received', []):
        m = bare_ip.search(received)
        if m:
            ip = m.group(1)
            if not private.match(ip):
                return _hit('bare_ip_relay', 10, 'Email relayed through bare public IP (no reverse DNS): {}'.format(ip))
    return _hit('relay_ok', 0)
