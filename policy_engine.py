"""Čita strogo definisanu JSON politiku i primenjuje dozvoljena pravila."""

import hashlib
import json
import re
import secrets
from datetime import date, timedelta
from pathlib import Path
from dataset import STUDENT_FIELDS, GRADE_FIELDS

POLICY_DIR = Path(__file__).resolve().parent / "policies"


def no_duplicate_keys(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError(f"Duplicate JSON key: {key}")
        document[key] = value
    return document


def read_policy(path=None):
    if path is None:
        path = POLICY_DIR / "legacy.json"
    path = Path(path)
    if path.stat().st_size > 65536:
        raise ValueError("Policy is too large")
    policy = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=no_duplicate_keys)
    validate_policy(policy)
    return policy


def validate_policy(policy):
    if not isinstance(policy, dict) or set(policy) != {"version", "name", "students", "grades"}:
        raise ValueError("Unexpected policy structure")
    if type(policy["version"]) is not int or policy["version"] != 1:
        raise ValueError("Unsupported policy version")
    name = policy["name"]
    if not isinstance(name, str) or not name or len(name) > 60:
        raise ValueError("Invalid policy name")
    for character in name:
        if character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-":
            raise ValueError("Policy name must contain letters, numbers, - or _")
    for table, fields in [("students", STUDENT_FIELDS), ("grades", GRADE_FIELDS)]:
        rules = policy[table]
        if not isinstance(rules, dict) or set(rules) != set(fields):
            raise ValueError(f"Every {table} column needs an explicit rule")
    allowed = {
        "student_id": {"random_token": {"method"}, "hmac_token": {"method", "scope"}, "numeric_token": {"method"}},
        "first_name": {"constant": {"method", "value"}, "synthetic_first_name": {"method"}, "redact": {"method"}},
        "last_name": {"sequence": {"method", "width"}, "synthetic_last_name": {"method"}, "redact": {"method"}},
        "email": {"test_email": {"method"}, "drop": {"method"}},
        "date_of_birth": {"synthetic_date": {"method"}, "year": {"method"}, "year_band": {"method", "width"}, "drop": {"method"}},
    }
    for field, methods in allowed.items():
        rule = policy["students"][field]
        if not isinstance(rule, dict) or not isinstance(rule.get("method"), str):
            raise ValueError(f"Unsupported method for students.{field}")
        if rule["method"] not in methods:
            raise ValueError(f"Unsupported method for students.{field}")
        if set(rule) != methods[rule["method"]]:
            raise ValueError(f"Unexpected rule options for students.{field}")
        if "scope" in rule:
            scope = rule["scope"]
            if not isinstance(scope, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", scope):
                raise ValueError("Invalid HMAC scope")
        if "width" in rule:
            maximum = 8 if field == "last_name" else 100
            if type(rule["width"]) is not int or not 1 <= rule["width"] <= maximum:
                raise ValueError("Invalid rule width")
        if "value" in rule:
            value = rule["value"]
            if not isinstance(value, str) or not value.strip() or len(value) > 80:
                raise ValueError("Invalid replacement value")
    for field in GRADE_FIELDS:
        expected = {"method": "keep"}
        if field == "student_id":
            expected = {"method": "reference", "table": "students", "column": "student_id"}
        if policy["grades"][field] != expected:
            raise ValueError("Grade values and the student reference must be preserved")


def create_faker(policy):
    for rule in policy["students"].values():
        if rule["method"].startswith("synthetic_"):
            try:
                from faker import Faker
            except ImportError:
                raise ValueError("This policy needs Faker. Install requirements.txt.") from None
            # Faker služi samo imenima, nikada tokenima ili kriptografskim ključevima.
            return Faker("en_US")
    return None


def transform_student(student, number, token, policy, fake):
    rules = policy["students"]
    result = {"student_id": token}
    if rules["first_name"]["method"] == "constant":
        result["first_name"] = rules["first_name"]["value"]
    elif rules["first_name"]["method"] == "redact":
        result["first_name"] = "[REDACTED]"
    else:
        result["first_name"] = fake.first_name()
    if rules["last_name"]["method"] == "sequence":
        result["last_name"] = str(number).zfill(rules["last_name"]["width"])
    elif rules["last_name"]["method"] == "redact":
        result["last_name"] = "[REDACTED]"
    else:
        result["last_name"] = fake.last_name()
    if rules["email"]["method"] == "test_email":
        result["email"] = f"student{number:03d}@example.test"
    birthday = date.fromisoformat(student["date_of_birth"])
    birth_rule = rules["date_of_birth"]
    if birth_rule["method"] == "year":
        result["birth_year"] = birthday.year
    elif birth_rule["method"] == "year_band":
        width = birth_rule["width"]
        start = max(1, birthday.year // width * width)
        end = min(9999, start + width - 1)
        result["birth_year_band"] = f"{start}-{end}"
    elif birth_rule["method"] == "synthetic_date":
        # Nova opcija: pun ISO datum, isti uzrasni kontekst, drugi dan u godini.
        start = date(birthday.year, 1, 1)
        days = (date(birthday.year, 12, 31) - start).days + 1
        original_day = (birthday - start).days
        selected = secrets.randbelow(days - 1)
        if selected >= original_day:
            selected += 1
        result["date_of_birth"] = (start + timedelta(days=selected)).isoformat()
    # drop znači da kolonu uopšte ne upisujemo u rezultat.
    return result


def policy_fingerprint(policy):
    content = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(content).hexdigest()


def audit_rules(policy, student_count, grade_count):
    operations = []
    for table, count in [("students", student_count), ("grades", grade_count)]:
        for column, rule in policy[table].items():
            operations.append({"table": table, "column": column, "method": rule["method"], "records": count})
    return operations
