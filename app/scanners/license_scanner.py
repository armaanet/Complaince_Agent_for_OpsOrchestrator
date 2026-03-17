import subprocess
import json
from app.models.schemas import Violation

# Licenses that are incompatible with commercial/proprietary use
RESTRICTED_LICENSES = {
    "GPL-2.0", "GPL-3.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0",
    "AGPL-3.0", "GPL-2.0-only", "GPL-3.0-only", "LGPL-3.0-only"
}

# Licenses that are safe for commercial use
ALLOWED_LICENSES = {
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Python-2.0", "Unlicense", "CC0-1.0"
}


async def scan_licenses(project, mr) -> list[Violation]:
    """
    Runs pip-licenses in the project environment to detect license violations.
    For hackathon: scans the current Python environment.
    Production: run inside the project's Docker container.
    """
    violations = []

    try:
        result = subprocess.run(
            ["pip-licenses", "--format=json", "--with-license-file", "--no-license-path"],
            capture_output=True, text=True, timeout=30
        )
        packages = json.loads(result.stdout)

        for pkg in packages:
            license_name = pkg.get("License", "UNKNOWN").strip()

            # Flag restricted licenses
            for restricted in RESTRICTED_LICENSES:
                if restricted.lower() in license_name.lower():
                    violations.append(Violation(
                        type="license_conflict",
                        severity="high",
                        file="requirements.txt",
                        detail=f"Package '{pkg['Name']}' uses license '{license_name}' which may conflict with commercial use"
                    ))
                    break

            # Flag completely unknown licenses
            if license_name in ("UNKNOWN", "", "NOASSERTION"):
                violations.append(Violation(
                    type="license_conflict",
                    severity="medium",
                    file="requirements.txt",
                    detail=f"Package '{pkg['Name']}' has no license declared — cannot verify compliance"
                ))

    except Exception as e:
        # Non-blocking — log but don't fail the whole scan
        print(f"[LicenseScanner] Warning: could not run pip-licenses: {e}")

    return violations
