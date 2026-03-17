import math
import re
import os
import json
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

    # Load custom patterns
    custom_patterns_raw = os.getenv("CUSTOM_SECRET_PATTERNS")
    custom_patterns = []
    if custom_patterns_raw:
        try:
            parsed = json.loads(custom_patterns_raw)
            for item in parsed:
                if "pattern" in item:
                    custom_patterns.append((item["pattern"], item.get("label", "Custom Secret")))
        except Exception:
            pass

    all_patterns = SECRET_PATTERNS + custom_patterns
    use_ai_validation = os.getenv("AI_SECRET_VALIDATION", "false").lower() == "true"

    for diff_obj in diffs:
        diff_text = diff_obj.get("diff", "")
        file_path = diff_obj.get("new_path", "unknown")

        for line_num, line in enumerate(diff_text.splitlines(), 1):
            if not line.startswith("+"):
                continue  # only check added lines
            clean_line = line[1:]  # remove leading '+'

            # Pattern-based detection
            for pattern, label in all_patterns:
                if pattern and re.search(pattern, clean_line):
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
                        is_secret = True
                        detail_msg = f"High-entropy token detected (entropy={_shannon_entropy(token):.2f}): {token[:12]}..."

                        if use_ai_validation:
                            try:
                                import litellm
                                prompt = f"Analyze if this string is a likely secret/API key or just random data/hash: '{token}'. Reply with JUST 'YES' or 'NO'."
                                response = await litellm.acompletion(
                                    model=os.getenv("AI_MODEL", "claude-3-5-sonnet-20240620"),
                                    api_key=os.getenv("AI_API_KEY"),
                                    messages=[{"role": "user", "content": prompt}],
                                    max_tokens=10
                                )
                                result_text = response.choices[0].message.content.strip().upper()
                                if "NO" in result_text:
                                    is_secret = False
                            except Exception:
                                pass

                        if is_secret:
                            violations.append(Violation(
                                type="secret_leak",
                                severity="high",
                                file=file_path,
                                line=clean_line.strip(),
                                line_number=line_num,
                                detail=detail_msg
                            ))

    return violations
