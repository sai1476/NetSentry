"""DNS anomaly detection rule using transparent, explainable heuristics.

Note: Suspicious DNS patterns indicate anomalies worth investigating — they are
NOT proof of malware or DNS tunneling on their own.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from typing import Any

from backend.models.schemas import PacketMetadata


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


class DnsAnomalyDetector:
    """Detects high DNS query rates and unusual domain characteristics."""

    RULE_NAME = "dns_heuristic_anomaly"
    CATEGORY = "dns_anomaly"
    DISCLAIMER = (
        "Heuristic indicator only: unusual domain structure or query rate warrants "
        "investigation and does not confirm malware or data exfiltration."
    )

    def __init__(
        self,
        window_seconds: int = 60,
        query_freq_threshold: int = 25,
        domain_len_threshold: int = 50,
        entropy_threshold: float = 3.5,
        subdomain_depth_threshold: int = 4,
    ) -> None:
        self.window_seconds = max(1, int(window_seconds))
        self.query_freq_threshold = max(3, int(query_freq_threshold))
        self.domain_len_threshold = max(20, int(domain_len_threshold))
        self.entropy_threshold = float(entropy_threshold)
        self.subdomain_depth_threshold = max(2, int(subdomain_depth_threshold))

        # src_ip -> deque of (timestamp, domain)
        self._queries: dict[str, deque[tuple[float, str]]] = defaultdict(deque)

    def reset(self) -> None:
        self._queries.clear()

    def update_config(
        self,
        window_seconds: int | None = None,
        query_freq_threshold: int | None = None,
        domain_len_threshold: int | None = None,
        entropy_threshold: float | None = None,
        subdomain_depth_threshold: int | None = None,
    ) -> None:
        if window_seconds is not None:
            self.window_seconds = max(1, int(window_seconds))
        if query_freq_threshold is not None:
            self.query_freq_threshold = max(3, int(query_freq_threshold))
        if domain_len_threshold is not None:
            self.domain_len_threshold = max(20, int(domain_len_threshold))
        if entropy_threshold is not None:
            self.entropy_threshold = float(entropy_threshold)
        if subdomain_depth_threshold is not None:
            self.subdomain_depth_threshold = max(2, int(subdomain_depth_threshold))

    def _prune(self, dq: deque, cutoff: float) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def analyze_domain(self, domain: str) -> dict[str, Any]:
        """Compute transparent lexical heuristics for a queried domain name."""
        clean = domain.strip().rstrip(".").lower()
        labels = [lbl for lbl in clean.split(".") if lbl]
        subdomain_labels = labels[:-2] if len(labels) > 2 else []
        longest_label = max((len(lbl) for lbl in labels), default=0)
        subdomain_text = ".".join(subdomain_labels)
        target_for_entropy = subdomain_text if len(subdomain_text) >= 10 else (labels[0] if labels else "")
        entropy = calculate_shannon_entropy(target_for_entropy)
        alnum_chars = [ch for ch in target_for_entropy if ch.isalnum()]
        digit_ratio = (
            sum(1 for ch in alnum_chars if ch.isdigit()) / len(alnum_chars)
            if alnum_chars
            else 0.0
        )

        indicators: list[str] = []
        if len(clean) >= self.domain_len_threshold:
            indicators.append(f"domain length {len(clean)} >= {self.domain_len_threshold}")
        if len(subdomain_labels) >= self.subdomain_depth_threshold:
            indicators.append(
                f"subdomain depth {len(subdomain_labels)} >= {self.subdomain_depth_threshold}"
            )
        if len(target_for_entropy) >= 12 and entropy >= self.entropy_threshold:
            indicators.append(
                f"high label entropy {entropy:.2f} >= {self.entropy_threshold:.2f}"
            )
        if len(target_for_entropy) >= 12 and digit_ratio >= 0.4:
            indicators.append(f"high digit ratio {digit_ratio:.0%}")
        if longest_label >= 30:
            indicators.append(f"long DNS label ({longest_label} chars)")

        return {
            "domain": clean,
            "length": len(clean),
            "label_count": len(labels),
            "subdomain_depth": len(subdomain_labels),
            "longest_label": longest_label,
            "entropy": round(entropy, 3),
            "digit_ratio": round(digit_ratio, 3),
            "indicators": indicators,
        }

    def evaluate(self, packet: PacketMetadata) -> list[dict[str, Any]]:
        """Evaluate a DNS query packet for frequency or lexical anomalies."""
        if not packet.dns_query or packet.dns_is_response:
            return []

        now = packet.timestamp
        cutoff = now - self.window_seconds
        src_ip = packet.src_ip
        domain = packet.dns_query.strip().rstrip(".")
        if not domain:
            return []

        findings: list[dict[str, Any]] = []

        # Track query volume per source
        dq = self._queries[src_ip]
        dq.append((now, domain))
        self._prune(dq, cutoff)

        # 1. Domain lexical heuristic check
        metrics = self.analyze_domain(domain)
        if metrics["indicators"]:
            indicator_count = len(metrics["indicators"])
            severity = "high" if indicator_count >= 3 else "medium"
            findings.append(
                {
                    "rule_name": "dns_suspicious_domain_pattern",
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": packet.dst_ip,
                    "reason": (
                        f"Unusual DNS domain pattern queried by {src_ip}: '{domain}' "
                        f"({', '.join(metrics['indicators'])}). {self.DISCLAIMER}"
                    ),
                    "evidence": {
                        **metrics,
                        "qtype": packet.dns_qtype or "A",
                        "disclaimer": self.DISCLAIMER,
                    },
                    "cooldown_key": f"dns_domain:{src_ip}:{metrics['domain']}",
                }
            )

        # 2. High query frequency check
        if len(dq) >= self.query_freq_threshold:
            unique_domains = len({d for _, d in dq})
            severity = "high" if len(dq) >= self.query_freq_threshold * 2 else "medium"
            findings.append(
                {
                    "rule_name": "dns_high_query_frequency",
                    "category": self.CATEGORY,
                    "severity": severity,
                    "source_ip": src_ip,
                    "destination_ip": packet.dst_ip,
                    "reason": (
                        f"Elevated DNS query frequency from {src_ip}: {len(dq)} queries "
                        f"({unique_domains} unique domains) within {self.window_seconds}s "
                        f"(threshold: {self.query_freq_threshold}). {self.DISCLAIMER}"
                    ),
                    "evidence": {
                        "query_count_in_window": len(dq),
                        "unique_domains": unique_domains,
                        "sample_domains": sorted({d for _, d in dq})[:10],
                        "window_seconds": self.window_seconds,
                        "threshold": self.query_freq_threshold,
                        "disclaimer": self.DISCLAIMER,
                    },
                    "cooldown_key": f"dns_freq:{src_ip}",
                }
            )

        return findings
