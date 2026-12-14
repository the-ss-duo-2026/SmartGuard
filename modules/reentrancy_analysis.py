import re


def analyze_reentrancy_patterns(solidity_code):
    """
    Basic pattern-based reentrancy analysis.

    Flags functions where an external call appears before
    a subsequent state update.

    This is a heuristic warning, not a security proof.
    """

    lines = solidity_code.splitlines()
    findings = []

    function_pattern = re.compile(
        r"\bfunction\s+(\w+)\s*\("
    )

    call_pattern = re.compile(
        r"\.call\s*(?:\{|\()|\.send\s*\(|\.transfer\s*\("
    )

    state_pattern = re.compile(
        r"\b(?:delete\s+\w+|\w+(?:\[[^]]+\])?\s*(?:=|\+=|-=|\*=|/=))"
    )

    current_function = None
    function_start = 0
    function_lines = []

    def inspect_function(name, start, body):
        external_calls = []
        state_updates = []

        for offset, line in enumerate(body):
            line_number = start + offset
            clean_line = line.strip()

            if not clean_line or clean_line.startswith("//"):
                continue

            if call_pattern.search(clean_line):
                external_calls.append((line_number, clean_line))

            if state_pattern.search(clean_line):
                state_updates.append((line_number, clean_line))

        for call_line, call_code in external_calls:
            later_updates = [
                (number, code)
                for number, code in state_updates
                if number > call_line
            ]

            if later_updates:
                findings.append({
                    "function": name,
                    "call_line": call_line,
                    "call_code": call_code,
                    "later_state_updates": later_updates,
                    "severity": "Suspicious pattern",
                    "message": (
                        "External call appears before a later "
                        "state update. Review for reentrancy."
                    )
                })

    for index, line in enumerate(lines):
        match = function_pattern.search(line)

        if match:
            if current_function is not None:
                inspect_function(
                    current_function,
                    function_start,
                    function_lines
                )

            current_function = match.group(1)
            function_start = index + 1
            function_lines = [line]

        elif current_function is not None:
            function_lines.append(line)

    if current_function is not None:
        inspect_function(
            current_function,
            function_start,
            function_lines
        )

    return findings
