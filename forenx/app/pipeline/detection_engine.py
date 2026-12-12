"""Pipeline stage 5 wrapper — loads rule configuration from the database."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import DetectionRule
from .detection_rules import BUILTIN_RULES, EVALUATORS, build_context, evaluate_rules, get_rule_definition


def rule_overrides(db: Session) -> dict[str, dict]:
    overrides: dict[str, dict] = {}
    for rule in db.scalars(select(DetectionRule)).all():
        overrides[rule.rule_key] = {
            "enabled": rule.enabled,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "conditions": rule.conditions or {},
        }
    return overrides


def evaluate_detection(
    db: Session,
    artifacts: list[dict],
    relationships: list[dict],
) -> tuple[list[dict], list[str]]:
    return evaluate_rules(artifacts, relationships, rule_overrides(db))


def test_single_rule(db: Session, rule_key: str, artifacts: list[dict], relationships: list[dict]) -> dict:
    definition = get_rule_definition(rule_key)
    if not definition:
        raise ValueError(f"Unknown rule: {rule_key}")
    evaluator = EVALUATORS.get(rule_key)
    if not evaluator:
        raise ValueError(f"No evaluator registered for rule: {rule_key}")
    overrides = rule_overrides(db)
    rule = dict(definition)
    rule.setdefault("rule_name", rule.get("name", rule_key))
    override = overrides.get(rule_key, {})
    if override.get("severity"):
        rule["severity"] = override["severity"]
    if override.get("confidence") is not None:
        rule["confidence"] = override["confidence"]
    if override.get("conditions"):
        rule["conditions"] = {**(rule.get("conditions") or {}), **override["conditions"]}
    context = build_context(artifacts, relationships)
    drafts = evaluator(context, rule)
    return {
        "rule": {
            "rule_key": definition["rule_key"],
            "name": definition["name"],
            "severity": rule["severity"],
            "conditions": rule.get("conditions", {}),
            "enabled": override.get("enabled", True),
        },
        "matches": [draft.as_dict() for draft in drafts],
        "match_count": len(drafts),
    }


def builtin_rule_definitions() -> list[dict]:
    return BUILTIN_RULES
