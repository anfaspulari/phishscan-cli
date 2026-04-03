import re

URL_SHORTENERS = frozenset({
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'buff.ly',
    'short.link', 'rb.gy', 'cutt.ly', 'is.gd', 'v.gd', 'tiny.cc',
    'bl.ink', 'snip.ly', 'shorturl.at', 'clck.ru', 'x.co',
})

BRAND_NAMES = frozenset({
    'paypal', 'microsoft', 'google', 'apple', 'amazon', 'netflix',
    'facebook', 'instagram', 'twitter', 'linkedin', 'dropbox',
    'chase', 'wellsfargo', 'bankofamerica', 'citibank', 'hsbc',
    'zelle', 'venmo', 'cashapp', 'coinbase', 'binance', 'outlook',
    'office365', 'docusign', 'fedex', 'dhl', 'ups', 'usps',
})

SUSPICIOUS_KEYWORDS = frozenset({
    'secure', 'verify', 'update', 'login', 'signin', 'account',
    'banking', 'confirm', 'validation', 'password', 'credential',
    'recovery', 'suspended', 'unlock', 'alert', 'support', 'helpdesk',
    'portal', 'authenticate', 'access', 'service',
})

_DOMAIN_RE = re.compile(r'(?:https?://)?([^/?\s#:@\[\]]+)')


def defang(text):
    if not text:
        return text
    return text.replace('http', 'hxxp').replace('.', '[.]')


def extract_domain(url):
    if not url:
        return ''
    url = url.strip()
    match = _DOMAIN_RE.match(url)
    if match:
        host = match.group(1).lower()
        host = host.split(':')[0]
        return host
    return ''


def is_url_shortener(domain):
    return domain.lower().strip() in URL_SHORTENERS


def is_suspicious_domain(domain):
    if not domain:
        return False
    domain = domain.lower().strip('.')
    parts = domain.split('.')
    if len(parts) < 2:
        return False
    sld = parts[-2]
    for brand in BRAND_NAMES:
        if brand in domain and sld != brand:
            return True
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in sld:
            return True
    return False
