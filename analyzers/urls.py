import re
from utils.helpers import defang, extract_domain, is_url_shortener, is_suspicious_domain

_URL_RE = re.compile(r'https?://[^\s\'"<>()\[\]]+', re.IGNORECASE)
_TRAILING = '.,:;)>]"\''


def extract_urls(msg):
    seen = set()
    urls = []
    for part in msg.walk():
        if part.get_content_type() not in ('text/plain', 'text/html'):
            continue
        try:
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset() or 'utf-8'
            body = payload.decode(charset, errors='replace')
        except Exception:
            continue
        for url in _URL_RE.findall(body):
            url = url.rstrip(_TRAILING)
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


def analyze_urls(urls):
    defanged = []
    domains = []
    shorteners = []
    suspicious = []
    seen_domains = set()

    for url in urls:
        domain = extract_domain(url)
        defanged_url = defang(url)
        defanged.append(defanged_url)
        if domain and domain not in seen_domains:
            seen_domains.add(domain)
            domains.append(domain)
        if is_url_shortener(domain):
            shorteners.append(defanged_url)
        if is_suspicious_domain(domain):
            suspicious.append(defanged_url)

    return {
        'raw':        urls,
        'defanged':   defanged,
        'count':      len(urls),
        'domains':    domains,
        'shorteners': shorteners,
        'suspicious': suspicious,
    }
