
import re


def analyze_reentrancy_patterns(solidity_code):
    """
    Heuristic reentrancy pattern analysis.

    Flags external calls followed by possible state updates
    within the same Solidity function.

    This is not a complete security analysis.
    """

    findings = []
    lines = solidity_code.splitlines()

    function_pattern = re.compile(
        r"\bfunction\s+(\w+)\s*\("
    )

    call_pattern = re.compile(
        r"\.call\s*(?:\{|\()|\.send\s*\(|\.transfer\s*\("
    )

    state_pattern = re.compile(
        r"\b(?:delete\s+\w+|\w+(?:\[[^\]]+\])?\s*(?:=|\+=|-=|\*=|/=))"
    )

    def remove_comments_and_strings(line):
        line = re.sub(r"//.*", "", line)
        line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        line = re.sub(r"'(?:\\.|[^'\\])*'", "''", line)
        return line

    def extract_functions():
        functions = []
        current = None
        brace_depth = 0

        for index, line in enumerate(lines):
            clean = remove_comments_and_strings(line)

            if current is None:
                match = function_pattern.search(clean)

                if match:
                    current = {
                        "name": match.group(1),
                        "start": index + 1,
                        "body": []
                    }

                    brace_depth = 0

            if current is not None:
                current["body"].append((index + 1, clean))

                brace_depth += clean.count("{")
                brace_depth -= clean.count("}")

                if brace_depth == 0 and "{" in "".join(
                    item[1] for item in current["body"]
                ):
                    functions.append(current)
                    current = None

        return functions

    for function in extract_functions():
        external_calls = []
        state_updates = []

        for line_number, code in function["body"]:

            if call_pattern.search(code):
                external_calls.append((line_number, code.strip()))

            if state_pattern.search(code):
                state_updates.append((line_number, code.strip()))

        for call_line, call_code in external_calls:

            later_updates = [
                (number, code)
                for number, code in state_updates
                if number > call_line
            ]

            if later_updates:
                findings.append({
                    "function": function["name"],
                    "call_line": call_line,
                    "call_code": call_code,
                    "later_state_updates": later_updates,
                    "severity": "Suspicious pattern",
                    "message": (
                        "External call appears before a later "
                        "state update. Review for reentrancy."
                    )
                })

    return findings
