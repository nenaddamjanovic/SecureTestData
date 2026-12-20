"""Jednostavan dogovor formata: proveravamo šemu i poslovno potrebne oblike."""

import json
import re
from contextlib import closing
from datetime import date
from pathlib import Path

CONTRACT = Path(__file__).resolve().parent / "contracts" / "school.json"


def load_contract():
    contract = json.loads(CONTRACT.read_text(encoding="utf-8"))
    from dataset import STUDENT_FIELDS, GRADE_FIELDS
    if not isinstance(contract, dict) or contract.get("version") != 1:
        raise ValueError("Unsupported format contract")
    if not isinstance(contract.get("tables"), dict) or set(contract["tables"]) != {"students", "grades"}:
        raise ValueError("Contract requires the supported school tables")
    for table, fields in [("students", STUDENT_FIELDS), ("grades", GRADE_FIELDS)]:
        rules = contract["tables"][table]
        if not isinstance(rules, dict) or list(rules) != fields:
            raise ValueError("Contract columns must match the supported school schema")
        for rule in rules.values():
            if not isinstance(rule, dict) or rule.get("type") not in ["text", "date", "integer"]:
                raise ValueError("Invalid contract field type")
            if set(rule) - {"type", "max_length", "pattern", "values"}:
                raise ValueError("Unsupported contract option")
            if type(rule.get("max_length")) is not int or not 1 <= rule["max_length"] <= 4096:
                raise ValueError("Invalid contract maximum length")
            if "pattern" in rule:
                if not isinstance(rule["pattern"], str) or len(rule["pattern"]) > 512:
                    raise ValueError("Invalid contract pattern")
                try:
                    re.compile(rule["pattern"])
                except re.error:
                    raise ValueError("Invalid contract pattern") from None
            if "values" in rule and (not isinstance(rule["values"], list) or not rule["values"] or not all(isinstance(value, str) for value in rule["values"])):
                raise ValueError("Invalid allowed values")
    return contract


def check_contract(students, grades, originals=None, mapping=None):
    # Pravila su u posebnom JSON-u; konkretan dogovor potvrđuje programer aplikacije.
    contract = load_contract()
    checks = []
    for table, rows in [("students", students), ("grades", grades)]:
        rules = contract["tables"][table]
        fields = list(rules)
        columns_ok = bool(rows) and all(list(row) == fields for row in rows)
        values_ok = columns_ok
        if columns_ok:
            for row in rows:
                for field, rule in rules.items():
                    value = str(row[field])
                    if not value.strip() or len(value) > rule["max_length"]:
                        values_ok = False
                    if "pattern" in rule and re.fullmatch(rule["pattern"], value) is None:
                        values_ok = False
                    if rule.get("type") == "integer" and re.fullmatch(r"-?(0|[1-9][0-9]*)", value) is None:
                        values_ok = False
                    if rule.get("type") == "date":
                        try:
                            parsed = date.fromisoformat(value)
                            if parsed.isoformat() != value:
                                values_ok = False
                        except ValueError:
                            values_ok = False
                    if "values" in rule and value not in rule["values"]:
                        values_ok = False
        checks.append({"name": table + "_contract_columns", "passed": columns_ok,
                       "message": "Column names and order match the developer format contract."})
        checks.append({"name": table + "_contract_values", "passed": values_ok,
                       "message": "Required types, lengths, patterns and allowed values are valid."})
    if originals is not None and mapping is not None:
        by_token = {str(row["student_id"]): row for row in students}
        lengths_ok = True
        dates_ok = True
        for original in originals:
            token = mapping.get(original["student_id"])
            actual = by_token.get(token)
            if actual is None:
                lengths_ok = dates_ok = False
                continue
            if len(str(token)) != len(str(original["student_id"])):
                lengths_ok = False
            # Sintetički datum čuva godinu za ovaj demo, ali menja dan/mesec.
            if actual.get("date_of_birth") == original["date_of_birth"]:
                dates_ok = False
            if str(actual.get("date_of_birth", ""))[:4] != original["date_of_birth"][:4]:
                dates_ok = False
        checks.append({"name": "id_width_preserved", "passed": lengths_ok,
                       "message": "Each numeric student ID keeps its source width, including leading zeros."})
        checks.append({"name": "synthetic_birth_dates_valid", "passed": dates_ok,
                       "message": "Full ISO date retained; source birthday replaced; birth year retained by agreement."})
    return checks


def require_contract(students, grades, originals=None, mapping=None):
    checks = check_contract(students, grades, originals, mapping)
    if not all(item["passed"] for item in checks):
        raise ValueError("Developer format contract failed; no compatible export created")
    return checks


def sqlite_schema_matches(source_path, output_path):
    import sqlite3
    # Čuvamo i stvarne SQLite tipove/ograničenja iz podržane školske šeme.
    # Windows fix: zatvaramo obe read-only veze i pri ranom return/izuzetku.
    with closing(sqlite3.connect(Path(source_path).resolve().as_uri() + '?mode=ro', uri=True)) as source:
        with closing(sqlite3.connect(Path(output_path).resolve().as_uri() + '?mode=ro', uri=True)) as output:
            for table in ['students', 'grades']:
                for pragma in ['table_info', 'foreign_key_list']:
                    sql = 'PRAGMA ' + pragma + '(' + table + ')'
                    if source.execute(sql).fetchall() != output.execute(sql).fetchall():
                        return False
    return True
