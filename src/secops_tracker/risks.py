from pathlib import Path

import yaml

BANDS = [(15, "Critical"), (10, "High"), (5, "Medium"), (1, "Low")]


def rating(score: int) -> str:
    return next(name for threshold, name in BANDS if score >= threshold)


def load_register(path: str = "risk_register.yaml") -> list[dict]:
    return yaml.safe_load(Path(path).read_text())["risks"]


def risk_for_service(service: str, register: list[dict]) -> dict | None:
    return next((r for r in register if service in r["services"]), None)


def current_likelihood(inherent: int, target: int, open_actions: int, breached: int) -> int:
    """Breached fixes keep risk at inherent level; open fixes reduce it by one; no open fixes reach target."""
    if breached:
        return inherent
    if open_actions:
        return max(target, inherent - 1)
    return target


def assess(risk: dict, open_actions: int, breached: int, appetite: int) -> dict:
    lik, imp = risk["inherent"]["likelihood"], risk["inherent"]["impact"]
    cur_lik = current_likelihood(lik, risk["target"]["likelihood"], open_actions, breached)
    current = cur_lik * imp
    return {
        "id": risk["id"], "title": risk["title"], "owner": risk["risk_owner"],
        "inherent": lik * imp, "inherent_rating": rating(lik * imp),
        "current": current, "current_rating": rating(current),
        "target": risk["target"]["likelihood"] * imp,
        "open_actions": open_actions, "breached": breached,
        "above_appetite": current > appetite,
    }