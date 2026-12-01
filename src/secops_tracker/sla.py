from datetime import date


def sla_status(due: date, today: date, done: bool, done_on: date | None,
               at_risk_days: int) -> tuple[str, int]:
    """Return (status, days). Days = days left, or days overdue if breached/missed."""
    if done:
        if done_on and done_on <= due:
            return "Met", 0
        return "Missed", (done_on - due).days if done_on else 0
    days_left = (due - today).days
    if days_left < 0:
        return "Breached", -days_left
    if days_left <= at_risk_days:
        return "At risk", days_left
    return "On track", days_left