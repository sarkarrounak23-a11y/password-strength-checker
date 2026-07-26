# Password Strength Checker

A regex-based Python utility that evaluates password strength against:

- **Length** requirements (8+ minimum, 12+ recommended)
- **Complexity** (uppercase, lowercase, digits, special characters)
- **Common weak patterns** (common passwords, repeated characters, sequential runs like `1234`/`qwerty`, all-digit or all-letter passwords)

## Usage

```bash
python password_strength_checker.py
```

Or import it directly:

```python
from password_strength_checker import check_password_strength

result = check_password_strength("MyP@ssw0rd123")
print(result)
```

Returns a `StrengthResult` with a numeric score (0–8), a qualitative rating (Very Weak → Very Strong), and specific pass/fail feedback.
