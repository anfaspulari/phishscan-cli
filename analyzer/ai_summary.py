"""
Claude AI narrative summary for PhishScan.

Generates a 3-5 sentence analyst-grade summary from the full result dict.
Requires ANTHROPIC_API_KEY in .env. Fails gracefully if absent or if the
anthropic package is not installed.
"""

import os

_SYSTEM_PROMPT = (
    "You are a senior threat analyst at a Security Operations Centre (SOC). "
    "Your task is to analyse the structured output of an automated phishing-detection "
    "tool and write a concise, analyst-grade threat assessment that can be pasted "
    "directly into a security ticket or incident report.\n\n"
    "Guidelines:\n"
    "- Write 3 to 5 complete sentences.\n"
    "- Open with the overall risk verdict and score.\n"
    "- Describe the most significant technical indicators (authentication failures, "
    "suspicious URLs, impersonation tactics, threat-intelligence hits).\n"
    "- Use precise, actionable language — avoid vague hedging.\n"
    "- Do not repeat every bullet point; synthesise into a coherent narrative.\n"
    "- End with a clear recommended action (e.g. quarantine, block sender domain, "
    "escalate to IR).\n"
    "- Output plain text only — no markdown headers, no bullet points, no bold."
)

_CLIENT = None


def _get_client():
    global _CLIENT
    if _CLIENT is not None:
        return _CLIENT
    try:
        import anthropic as _anthropic
    except ImportError:
        return None
    key = os.environ.get('ANTHROPIC_API_KEY', '')
    if not key:
        return None
    _CLIENT = _anthropic.Anthropic(api_key=key)
    return _CLIENT


def _build_prompt(r: dict) -> str:
    h    = r.get('headers', {})
    u    = r.get('url_analysis', {})
    c    = r.get('content', {})
    htm  = r.get('html', {})
    imp  = r.get('impersonation', {})
    ti   = r.get('threat_intel', {})
    iocs = r.get('iocs', {})

    lines = [
        'AUTOMATED PHISHING ANALYSIS RESULTS',
        '====================================',
        '',
        'File:     {}'.format(r.get('file', 'unknown')),
        'Subject:  {}'.format(h.get('subject') or '(none)'),
        'From:     {}'.format(h.get('from_addr') or '(none)'),
        'Date:     {}'.format(h.get('date') or '(unknown)'),
        '',
        '--- AUTHENTICATION ---',
        'SPF:   {}'.format((h.get('spf') or 'none').upper()),
        'DKIM:  {}'.format((h.get('dkim') or 'none').upper()),
        'DMARC: {}{}'.format(
            (h.get('dmarc') or 'none').upper(),
            '  [WEAK — no enforcement]' if h.get('dmarc_weak') else '',
        ),
    ]

    if h.get('reply_to_mismatch'):
        lines.append('Reply-To mismatch: sender={} reply-to={}'.format(
            h.get('from_domain', ''), h.get('reply_to_domain', '')))
    if h.get('return_path_mismatch'):
        lines.append('Return-Path mismatch: {}'.format(h.get('return_path', '')))

    lines += [
        '',
        '--- URL ANALYSIS ---',
        'Total URLs: {}'.format(u.get('count', 0)),
    ]
    if u.get('lookalikes'):
        lines.append('Lookalike URLs: {}'.format([e['url'] for e in u['lookalikes']]))
    if u.get('homoglyphs'):
        lines.append('Homoglyph URLs: {}'.format([e['url'] for e in u['homoglyphs']]))
    if u.get('shorteners'):
        lines.append('URL shorteners: {}'.format(u['shorteners']))
    if u.get('bad_tld'):
        lines.append('Suspicious TLDs: {}'.format(u['bad_tld']))
    if u.get('ip_urls'):
        lines.append('IP-based URLs: {}'.format(u['ip_urls']))

    lines += [
        '',
        '--- CONTENT SIGNALS ---',
        'Urgency language:           {}'.format(c.get('has_urgency', False)),
        'Credential harvesting cues: {}'.format(c.get('has_cred_harvest', False)),
        'BEC pattern:                {}'.format(c.get('has_bec', False)),
        'Brand impersonation claim:  {}'.format(c.get('has_impersonation', False)),
        'Attachment lure:            {}'.format(c.get('has_attachment_lure', False)),
        '',
        '--- HTML STRUCTURE ---',
        'Link display/destination mismatch: {}'.format(htm.get('has_url_mismatch', False)),
        'Hidden HTML elements:              {}'.format(htm.get('has_hidden_content', False)),
        'Credential form:                   {}'.format(htm.get('has_credential_form', False)),
        'Inline scripts:                    {}'.format(htm.get('has_inline_script', False)),
    ]

    primary = imp.get('primary')
    if primary:
        lines += [
            '',
            '--- IMPERSONATION ---',
            'Sender domain:  {}'.format(imp.get('sender_domain', '')),
            'Resembles brand: {}'.format(
                primary.get('matched_domain') or primary.get('matched_sld', '?')),
            'Edit distance:  {}'.format(primary.get('distance', '?')),
            'Tactic:         {}'.format(primary.get('tactic', 'Typosquatting')),
            'Risk:           {}'.format(primary.get('risk', 'HIGH')),
        ]

    if ti.get('vt_enabled') or ti.get('ismal_enabled') or ti.get('abipdb_enabled'):
        lines += [
            '',
            '--- THREAT INTELLIGENCE ---',
            'VirusTotal max malicious detections: {}'.format(ti.get('vt_max_malicious', 0)),
            'isMalicious flagged:                 {}'.format(ti.get('ismal_flagged', False)),
            'AbuseIPDB high confidence:           {}'.format(ti.get('abipdb_high', False)),
        ]

    if iocs.get('domains') or iocs.get('ips') or iocs.get('hashes'):
        lines += [
            '',
            '--- EXTRACTED IOCs ---',
            'Domains: {}'.format(iocs.get('domains', [])),
            'IPs:     {}'.format(iocs.get('ips', [])),
            'Hashes:  {}'.format([h_['value'] for h_ in iocs.get('hashes', [])]),
        ]

    hits = r.get('hits', [])
    if hits:
        lines += ['', '--- DETECTION RULE HITS ---']
        for hit in hits:
            lines.append('+{:>2}  [{}]  {}'.format(
                hit['score'], hit['category'].upper(), hit['reason']))

    lines += [
        '',
        '--- FINAL VERDICT ---',
        'Score:   {}/100'.format(r.get('score', 0)),
        'Verdict: {}'.format(r.get('verdict', 'UNKNOWN')),
        '',
        'Write your analyst narrative now:',
    ]

    return '\n'.join(lines)


def generate_summary(r: dict) -> str:
    """
    Call Claude to produce a 3-5 sentence analyst narrative.
    Returns an empty string if ANTHROPIC_API_KEY is absent, the anthropic
    package is not installed, or the API call fails for any reason.
    """
    client = _get_client()
    if client is None:
        return ''

    try:
        response = client.messages.create(
            model='claude-opus-4-7',
            max_tokens=512,
            system=[
                {
                    'type': 'text',
                    'text': _SYSTEM_PROMPT,
                    'cache_control': {'type': 'ephemeral'},
                }
            ],
            messages=[
                {
                    'role': 'user',
                    'content': _build_prompt(r),
                }
            ],
        )
        for block in response.content:
            if block.type == 'text':
                return block.text.strip()
    except Exception:
        pass
    return ''
