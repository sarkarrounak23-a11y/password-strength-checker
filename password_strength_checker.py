"""
Password Strength Checker
==========================

A regex-based utility that evaluates password strength against:
  1. Length requirements
  2. Character complexity (uppercase, lowercase, digits, special characters)
  3. Common weak patterns (sequences, repeated characters, keyboard walks,
     dictionary-style common passwords)

Usage:
    python password_strength_checker.py
    (or import and call `check_password_strength("MyP@ssw0rd")`)
"""

import re
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Common weak patterns / passwords used for penalty checks
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "letmein",
    "admin", "welcome", "monkey", "dragon", "iloveyou", "football",
    "password1", "123456789", "12345", "111111", "sunshine", "master",
}

SEQUENTIAL_PATTERNS = [
    "0123456789", "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
]

# Regex patterns for complexity checks
RE_LOWER = re.compile(r"[a-z]")
RE_UPPER = re.compile(r"[A-Z]")
RE_DIGIT = re.compile(r"\d")
RE_SPECIAL = re.compile(r"[^\w\s]")
RE_REPEATED_CHAR = re.compile(r"(.)\1{2,}")          # e.g. "aaa", "111"
RE_ONLY_DIGITS = re.compile(r"^\d+$")
RE_ONLY_LETTERS = re.compile(r"^[A-Za-z]+$")
RE_WHITESPACE = re.compile(r"\s")


@dataclass
class StrengthResult:
    score: int
    max_score: int
    rating: str
    passed_checks: list = field(default_factory=list)
    issues: list = field(default_factory=list)

    def __str__(self) -> str:
        lines = [
            f"Score: {self.score}/{self.max_score}  ->  Rating: {self.rating}",
            "",
        ]
        if self.passed_checks:
            lines.append("Passed:")
            lines += [f"  + {c}" for c in self.passed_checks]
        if self.issues:
            lines.append("Issues:")
            lines += [f"  - {i}" for i in self.issues]
        return "\n".join(lines)


def _contains_sequential_pattern(password: str, min_run: int = 4) -> bool:
    """Detects ascending/descending runs from common keyboard/alphabet/digit sequences."""
    lowered = password.lower()
    for pattern in SEQUENTIAL_PATTERNS:
        for i in range(len(pattern) - min_run + 1):
            run = pattern[i:i + min_run]
            if run in lowered or run[::-1] in lowered:
                return True
    return False


def check_password_strength(password: str) -> StrengthResult:
    """
    Evaluates a password and returns a StrengthResult with a numeric score,
    a qualitative rating, and human-readable feedback.
    """
    score = 0
    max_score = 8
    passed = []
    issues = []

    if not password or RE_WHITESPACE.search(password):
        issues.append("Password is empty or contains whitespace.")
        return StrengthResult(0, max_score, "Invalid", passed, issues)

    # --- Length checks -----------------------------------------------------
    length = len(password)
    if length >= 12:
        score += 2
        passed.append("Length is 12+ characters.")
    elif length >= 8:
        score += 1
        passed.append("Length is at least 8 characters.")
        issues.append("Consider using 12+ characters for stronger protection.")
    else:
        issues.append("Too short: use at least 8 characters (12+ recommended).")

    # --- Complexity checks ---------------------------------------------------
    has_lower = bool(RE_LOWER.search(password))
    has_upper = bool(RE_UPPER.search(password))
    has_digit = bool(RE_DIGIT.search(password))
    has_special = bool(RE_SPECIAL.search(password))

    complexity_count = sum([has_lower, has_upper, has_digit, has_special])

    if has_lower:
        passed.append("Contains lowercase letters.")
    else:
        issues.append("Add lowercase letters.")

    if has_upper:
        passed.append("Contains uppercase letters.")
    else:
        issues.append("Add uppercase letters.")

    if has_digit:
        passed.append("Contains digits.")
    else:
        issues.append("Add digits.")

    if has_special:
        passed.append("Contains special characters (e.g. !@#$%).")
    else:
        issues.append("Add special characters (e.g. !@#$%^&*).")

    if complexity_count == 4:
        score += 3
    elif complexity_count == 3:
        score += 2
    elif complexity_count == 2:
        score += 1

    # --- Common weak-pattern checks -----------------------------------------
    if password.lower() in COMMON_PASSWORDS:
        issues.append("This is a very common password — easily guessed.")
        score -= 3
    else:
        score += 1
        passed.append("Not found in common-password list.")

    if RE_REPEATED_CHAR.search(password):
        issues.append("Contains repeated characters (e.g. 'aaa', '111').")
        score -= 1
    else:
        score += 1
        passed.append("No excessive repeated characters.")

    if _contains_sequential_pattern(password):
        issues.append("Contains a sequential pattern (e.g. '1234', 'abcd', 'qwerty').")
        score -= 1

    if RE_ONLY_DIGITS.match(password) or RE_ONLY_LETTERS.match(password):
        issues.append("Avoid using only letters or only digits.")
        score -= 1

    score = max(0, min(score, max_score))

    # --- Rating --------------------------------------------------------------
    if score >= 7:
        rating = "Very Strong"
    elif score >= 5:
        rating = "Strong"
    elif score >= 3:
        rating = "Moderate"
    elif score >= 1:
        rating = "Weak"
    else:
        rating = "Very Weak"

    return StrengthResult(score, max_score, rating, passed, issues)


def _demo():
    samples = [
        "password",
        "Password1",
        "P@ssw0rd123",
        "correct horse battery staple",
        "Tr0ub4dor&3xtra!",
        "qwerty123",
        "Xk9#mQ2$vL7@pR4!",
    ]
    for pwd in samples:
        print(f"\nPassword: {pwd!r}")
        print(check_password_strength(pwd))


if __name__ == "__main__":
    _demo()
