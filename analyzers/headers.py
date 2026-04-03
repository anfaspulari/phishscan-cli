import re
from email.utils import parseaddr


def parse_headers(msg):
    from_raw     = msg.get('From', '')
    reply_to_raw = msg.get('Reply-To', '')
    _, from_addr     = parseaddr(from_raw)
    _, reply_to_addr = parseaddr(reply_to_raw)
    from_addr     = from_addr.lower().strip()
    reply_to_addr = reply_to_addr.lower().strip()
    from_domain     = _addr_domain(from_addr)
    reply_to_domain = _addr_domain(reply_to_addr)

    auth_results = (
        msg.get('Authentication-Results', '')
        or msg.get('ARC-Authentication-Results', '')
        or ''
    )
    spf  = _parse_spf(auth_results, msg)
    dkim = _parse_dkim(auth_results)
    received = msg.get_all('Received') or []

    reply_to_mismatch = (
        bool(reply_to_addr) and bool(from_domain)
        and bool(reply_to_domain) and from_domain != reply_to_domain
    )

    return {
        'from_raw':          from_raw,
        'from_addr':         from_addr,
        'from_domain':       from_domain,
        'reply_to':          reply_to_addr,
        'reply_to_domain':   reply_to_domain,
        'reply_to_mismatch': reply_to_mismatch,
        'spf':               spf,
        'dkim':              dkim,
        'received':          received,
        'subject':           msg.get('Subject', '(no subject)'),
        'date':              msg.get('Date', ''),
        'message_id':        msg.get('Message-ID', ''),
        'x_mailer':          msg.get('X-Mailer', ''),
        'x_originating_ip':  msg.get('X-Originating-IP', ''),
    }


def _addr_domain(addr):
    if '@' in addr:
        return addr.split('@', 1)[-1].strip('<>').strip()
    return ''


def _parse_spf(auth_results, msg):
    if auth_results:
        m = re.search(r'spf=(\w+)', auth_results, re.IGNORECASE)
        if m:
            return m.group(1).lower()
    received_spf = msg.get('Received-SPF', '')
    if received_spf:
        m = re.match(r'(\w+)', received_spf.strip())
        if m:
            return m.group(1).lower()
    return 'none'


def _parse_dkim(auth_results):
    if auth_results:
        m = re.search(r'dkim=(\w+)', auth_results, re.IGNORECASE)
        if m:
            return m.group(1).lower()
    return 'none'
