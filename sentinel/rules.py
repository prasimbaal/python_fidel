"""Small declarative rule engine. Rules never evaluate Python or execute commands."""
import ipaddress
import json
from pathlib import Path
from .models import Finding, Observation

OPERATORS = {"eq", "gt", "gte", "in", "contains", "endswith", "cidr"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}


class RuleEngine:
    def __init__(self, rules: list[dict], disabled=()):
        self.rules = []
        seen = set()
        if not isinstance(rules, list):
            raise ValueError("Rules must be a JSON array")
        for rule in rules:
            required = {"id", "kind", "severity", "category", "title", "explanation", "recommendation", "all"}
            if not isinstance(rule, dict) or not required <= rule.keys():
                raise ValueError("Each rule needs id, kind, severity, category, title, explanation, recommendation and all")
            if any(not isinstance(rule[key], str) or not rule[key] for key in required - {"all"}):
                raise ValueError("Rule text fields must be nonempty strings")
            if rule["id"] in seen or rule["severity"] not in SEVERITIES:
                raise ValueError(f"Duplicate ID or invalid severity: {rule['id']}")
            seen.add(rule["id"])
            if rule["kind"] not in {"process", "binary", "packet", "proxy", "connection"}:
                raise ValueError(f"Invalid observation kind: {rule['kind']}")
            if not isinstance(rule.get("enabled", True), bool):
                raise ValueError("Rule enabled must be true or false")
            if not isinstance(rule["all"], list) or not rule["all"]:
                raise ValueError("Rule conditions must be a nonempty list")
            for condition in rule["all"]:
                if not isinstance(condition, dict) or not {"field", "op", "value"} <= condition.keys():
                    raise ValueError("Conditions need field, op and value")
                if not isinstance(condition["field"], str) or not isinstance(condition["op"], str) or condition["op"] not in OPERATORS:
                    raise ValueError("Invalid field or condition operator")
                op, value = condition["op"], condition["value"]
                if op in {"gt", "gte"} and (isinstance(value, bool) or not isinstance(value, (int, float))):
                    raise ValueError("Numeric comparisons require a number")
                if op == "in" and not isinstance(value, list):
                    raise ValueError("in requires a list")
                if op in {"contains", "endswith", "cidr"} and not isinstance(value, str):
                    raise ValueError(f"{op} requires a string")
                if op == "cidr":
                    ipaddress.ip_network(value, strict=False)
            if rule["id"] not in disabled and rule.get("enabled", True):
                self.rules.append(rule)

    @classmethod
    def load(cls, path="", disabled=()):
        source = Path(path) if path else Path(__file__).with_name("default_rules.json")
        return cls(json.loads(source.read_text(encoding="utf-8")), disabled)

    @staticmethod
    def matches(data, condition):
        actual = data.get(condition["field"])
        if actual is None:
            return False
        expected, op = condition["value"], condition["op"]
        try:
            if op == "eq": return actual == expected
            if op == "gt": return actual > expected
            if op == "gte": return actual >= expected
            if op == "in": return actual in expected
            if op == "contains": return expected.casefold() in str(actual).casefold()
            if op == "endswith": return str(actual).casefold().endswith(expected.casefold())
            if op == "cidr": return ipaddress.ip_address(actual) in ipaddress.ip_network(expected, strict=False)
        except (ValueError, TypeError):
            return False
        return False

    def evaluate(self, observation: Observation) -> list[Finding]:
        return [Finding(rule["id"], rule["severity"], rule["category"], rule["title"],
                        rule["explanation"], rule["recommendation"], observation)
                for rule in self.rules if rule["kind"] == observation.kind
                and all(self.matches(observation.data, c) for c in rule["all"])]
