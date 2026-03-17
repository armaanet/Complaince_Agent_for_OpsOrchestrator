import math
import re
from app.models.schemas import Violation

# Known secret patterns — extend this list as needed
SECRET_PATTERNS = [
    (r"sk-[a-zA-Z0-9]{32,}", "OpenAI API Key"),
    (r"sk-ant-[a-zA-Z0-9\-]{40,}", "Anthropic API Key"),
    (r"glpat-[a-zA-Z0-9\-_]{20}", "GitLab Personal Access Token"),
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub Personal Access Token"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"(?i)(password|passwd|pwd)\s*=\s*['\"][^'\"]{8,}['\"]", "Hardcoded Password"),
    (r"(?i)(api_key|apikey|api-key)\s*=\s*['\"][^'\"]{8,}['\"]", "Hardcoded API Key"),
    (r"-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----", "Private Key"),
]

ENTROPY_THRESHOLD = 4.5
MIN_TOKEN_LENGTH = 20


def _shannon_entropy(s: str) -> float:
    """
    Shannon entropy measures randomness.
    High entropy (>4.5) in a long string usually means a secret.
    Range: 0 (all same chars) to log2(charset_size) (perfectly random).
    """
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


async def scan_secrets(diffs: list, strict_mode: bool = False) -> list[Violation]:
    violations = []

    for diff_obj in diffs:
        diff_text = diff_obj.get("diff", "")
        file_path = diff_obj.get("new_path", "unknown")

        for line_num, line in enumerate(diff_text.splitlines(), 1):
            if not line.startswith("+"):
                continue  # only check added lines
            clean_line = line[1:]  # remove leading '+'

            # Pattern-based detection
            for pattern, label in SECRET_PATTERNS:
                if re.search(pattern, clean_line):
                    violations.append(Violation(
                        type="secret_leak",
                        severity="critical",
                        file=file_path,
                        line=clean_line.strip(),
                        line_number=line_num,
                        detail=f"{label} detected in added code"
                    ))

            # Entropy-based detection for unknown secrets
            tokens = re.findall(r"[A-Za-z0-9+/=]{%d,}" % MIN_TOKEN_LENGTH, clean_line)
            current_threshold = 4.0 if strict_mode else ENTROPY_THRESHOLD
            for token in tokens:
                if _shannon_entropy(token) > current_threshold:
                    # Skip common false positives (base64 image data, long URLs)
                    if "http" not in clean_line and "data:" not in clean_line:
                        violations.append(Violation(
                            type="secret_leak",
                            severity="high",
                            file=file_path,
                            line=clean_line.strip(),
                            line_number=line_num,
                            detail=f"High-entropy token detected (entropy={_shannon_entropy(token):.2f}): {token[:12]}..."
                        ))

    return violations
