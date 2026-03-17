from app.models.schemas import Violation

# Lazy-load Presidio — it takes ~2s to initialise the NLP model
# Loading at module level means it only happens once at startup
_analyzer = None


def _get_analyzer():
    global _analyzer
    if _analyzer is None:
        from presidio_analyzer import AnalyzerEngine
        _analyzer = AnalyzerEngine()
    return _analyzer


# PII entity types to flag
PII_ENTITIES = [
    "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER",
    "CREDIT_CARD", "IBAN_CODE", "US_SSN",
    "IP_ADDRESS", "US_PASSPORT", "MEDICAL_LICENSE"
]

CONFIDENCE_THRESHOLD = 0.7


async def scan_pii(diffs: list, strict_mode: bool = False) -> list[Violation]:
    violations = []
    analyzer = _get_analyzer()

    for diff_obj in diffs:
        diff_text = diff_obj.get("diff", "")
        file_path = diff_obj.get("new_path", "unknown")

        # Skip binary files and non-code files unlikely to have PII
        if file_path.endswith((".png", ".jpg", ".gif", ".svg", ".ico", ".woff")):
            continue

        for line_num, line in enumerate(diff_text.splitlines(), 1):
            if not line.startswith("+"):
                continue
            clean_line = line[1:].strip()
            if not clean_line:
                continue

            results = analyzer.analyze(
                text=clean_line,
                entities=PII_ENTITIES,
                language="en"
            )

            for result in results:
                current_threshold = 0.5 if strict_mode else CONFIDENCE_THRESHOLD
                if result.score >= current_threshold:
                    violations.append(Violation(
                        type="pii_exposure",
                        severity="high",
                        file=file_path,
                        line=clean_line,
                        line_number=line_num,
                        entity_type=result.entity_type,
                        detail=f"{result.entity_type} detected in source code (confidence: {result.score:.0%})"
                    ))

    return violations
