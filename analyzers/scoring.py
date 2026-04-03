_THRESHOLDS = [
    (61, 'HIGH RISK PHISHING'),
    (31, 'SUSPICIOUS'),
    (0,  'LOW RISK'),
]


def calculate_score(rule_hits):
    raw = sum(h['score'] for h in rule_hits)
    score = min(raw, 100)
    for threshold, verdict in _THRESHOLDS:
        if score >= threshold:
            return score, verdict
    return 0, 'LOW RISK'
