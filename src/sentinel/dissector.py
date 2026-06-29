import sys
import json
import os

# Try to import yara
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False


MAX_READ_SIZE = 5 * 1024 * 1024  # 5 MB safety limit


def analyze_file(file_path, rules_path):

    findings = []

    try:

        # --- Validate file path ---
        if not file_path or not os.path.exists(file_path):
            raise ValueError("Invalid file path")

        if not os.path.isfile(file_path):
            raise ValueError("Target is not a file")

        # --- Safe file read ---
        try:
            with open(file_path, "rb") as f:
                content = f.read(MAX_READ_SIZE)
        except Exception:
            content = b""

        # --- EICAR detection ---
        if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in content:
            findings.append("EICAR_TEST_SIGNATURE")

        # --- Disguised executable detection ---
        if content.startswith(b"MZ") and not file_path.lower().endswith(
            (".exe", ".dll", ".sys")
        ):
            findings.append("DISGUISED_EXE")

        # --- YARA scan ---
        if (
            YARA_AVAILABLE
            and rules_path
            and os.path.exists(rules_path)
        ):
            try:
                rules = yara.compile(filepath=rules_path)
                matches = rules.match(file_path)

                for m in matches:
                    if m.rule not in findings:
                        findings.append(m.rule)

            except Exception:
                pass

        report = {
            "safe": len(findings) == 0,
            "findings": findings,
            "score": min(len(findings) * 60, 100)
        }

        sys.stdout.write(json.dumps(report))
        sys.stdout.flush()

    except Exception as e:

        # Always return valid JSON so Node never crashes
        fallback = {
            "safe": True,
            "findings": [],
            "score": 0,
            "error": str(e)
        }

        sys.stdout.write(json.dumps(fallback))
        sys.stdout.flush()


if __name__ == "__main__":

    try:

        file_path = sys.argv[1] if len(sys.argv) > 1 else None
        rules_path = sys.argv[2] if len(sys.argv) > 2 else None

        analyze_file(file_path, rules_path)

    except Exception as e:

        sys.stdout.write(json.dumps({
            "safe": True,
            "findings": [],
            "score": 0,
            "error": str(e)
        }))
        sys.stdout.flush()



