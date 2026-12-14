
import re


def extract_security_features(code_line):

    line = code_line.lower()

    assignment_pattern = (
        r"(?<![=!<>])(?:\+=|-=|\*=|/=|%=|=(?!=))"
    )

    arithmetic_pattern = (
        r"(?:\+=|-=|\*=|/=|%=|(?<![=!<>])[\+\-\*/%](?![=>]))"
    )

    features = {

        "has_call": int(bool(re.search(r"\.call\s*(\{|\()", line))),

        "has_delegatecall": int("delegatecall" in line),

        "has_staticcall": int("staticcall" in line),

        "has_tx_origin": int("tx.origin" in line),

        "has_msg_sender": int("msg.sender" in line),

        "has_timestamp": int("block.timestamp" in line),

        "has_block_number": int("block.number" in line),

        "has_state_write": int(bool(re.search(
            r"\b(delete|push|pop)\b|" + assignment_pattern,
            line
        ))),

        "has_access_modifier": int(bool(re.search(
            r"\bonly(owner|admin|role|operator)\b",
            line
        ))),

        "has_arithmetic": int(bool(re.search(
            arithmetic_pattern,
            line
        ))),

        "has_selfdestruct": int("selfdestruct" in line),

        "has_transfer": int(bool(re.search(
            r"\b(transfer|send)\s*\(",
            line
        ))),

        "has_validation": int(bool(re.search(
            r"\b(require|assert|revert)\b",
            line
        )))
    }

    return features
