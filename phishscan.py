#!/usr/bin/env python3
"""
phishscan — Phishing Email Analyzer
CLI tool for SOC analysts to analyze .eml files and extract threat indicators.

Usage:
    python phishscan.py <email.eml> [--json] [--verbose] [--no-api]
"""

import sys
import json
import email
import argparse
from pathlib import Path

from analyzers.headers import parse_headers
from analyzers.urls import extract_urls, analyze_urls
from analyzers.iocs import extract_iocs
from analyzers.rules import apply_rules
from analyzers.scoring import calculate_score
from reporters.report import print_report, print_step, print_error


def load_email(path):
    try:
        with open(path, 'rb') as f:
            return email.message_from_bytes(f.read())
    except FileNotFoundError:
        print_error('File not found: {}'.format(path))
        sys.exit(1)
    except Exception as e:
        print_error('Failed to parse email: {}'.format(e))
        sys.exit(1)


def run_analysis(eml_path, verbose=False, quiet=False):
    def step(msg):
        if not quiet:
            print_step(msg)

    msg = load_email(eml_path)
    step('Parsing email headers...')
    headers = parse_headers(msg)
    step('Extracting URLs...')
    urls = extract_urls(msg)
    url_analysis = analyze_urls(urls)
    step('Extracting IOCs...')
    iocs = extract_iocs(msg, urls, headers)
    step('Running detection rules...')
    rule_hits = apply_rules(headers, url_analysis, iocs)
    step('Calculating risk score...')
    score, verdict = calculate_score(rule_hits)

    return {
        'file':         str(eml_path),
        'subject':      headers['subject'],
        'sender':       headers['from_addr'],
        'reply_to':     headers['reply_to'],
        'spf':          headers['spf'],
        'dkim':         headers['dkim'],
        'urls':         urls,
        'url_analysis': url_analysis,
        'iocs':         iocs,
        'score':        score,
        'verdict':      verdict,
        'reasons':      [h['reason'] for h in rule_hits if h['score'] > 0],
        'rule_hits':    rule_hits,
        'headers':      headers,
        'verbose':      verbose,
    }


def to_json(result):
    return {
        'file':     result['file'],
        'subject':  result['subject'],
        'sender':   result['sender'],
        'reply_to': result['reply_to'],
        'spf':      result['spf'],
        'dkim':     result['dkim'],
        'urls':     result['url_analysis']['defanged'],
        'iocs':     result['iocs'],
        'score':    result['score'],
        'verdict':  result['verdict'],
        'reasons':  result['reasons'],
    }


def build_parser():
    parser = argparse.ArgumentParser(
        prog='phishscan',
        description='PhishScan — Phishing Email Analyzer for SOC analysts',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            'Examples:\n'
            '  python phishscan.py email.eml\n'
            '  python phishscan.py email.eml --json\n'
            '  python phishscan.py email.eml --verbose\n'
            '  python phishscan.py email.eml --no-api --json'
        ),
    )
    parser.add_argument('eml_file', help='Path to the .eml file to analyze')
    parser.add_argument('--json',    action='store_true', help='Output results as JSON')
    parser.add_argument('--no-api',  action='store_true', help='Skip VirusTotal API lookup')
    parser.add_argument('--verbose', '-v', action='store_true', help='Show rule-by-rule score breakdown')
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    eml_path = Path(args.eml_file)
    if not eml_path.exists():
        print_error('File not found: {}'.format(args.eml_file))
        sys.exit(1)
    result = run_analysis(eml_path, verbose=args.verbose, quiet=args.json)
    if args.json:
        print(json.dumps(to_json(result), indent=2))
    else:
        print_report(result)


if __name__ == '__main__':
    main()
