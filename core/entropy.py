"""Shannon entropy calculation for domain labels."""
import collections
import math


def calculate_shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = collections.Counter(text.lower())
    length = len(text)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 3)
