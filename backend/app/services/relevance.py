"""Literal profile terms. A mention is a triage signal, never proof of exposure."""
import re
from sqlalchemy import case, func, literal, or_, any_


def aliases(lines):
    return {term.strip().casefold(): line.split("|")[0].strip()
            for line in lines for term in line.split("|") if term.strip()}


def pattern(terms):
    return "(" + "|".join(re.escape(term).replace(r"\ ", " ") for term in sorted(terms, key=len, reverse=True)) + ")"


def matched(lines, text):
    """(label, matched term) pairs, with labels exactly as configured."""
    terms = aliases(lines)
    if not terms:
        return set()
    found = re.findall(r"(?<!\w)" + pattern(terms) + r"(?!\w)", text.casefold())
    return {(terms[key], key) for key in found}


def mentions(lines, text):
    return sorted({f"{label} ({key})" if label.casefold() != key else label for label, key in matched(lines, text)})


def sql_mentions(lines, text):
    terms = aliases(lines)
    if not terms:
        return literal(False)
    lower = func.lower(text)
    # Cheap substring prefilter before word-boundary verification.
    candidates = ["%" + term.replace("\\", "\\\\") + "%" for term in terms]
    return case((lower.like(any_(candidates)), lower.op("~")(r"(?<!\w)" + pattern(terms) + r"(?!\w)")), else_=False)


def cve_rank(profile, cve, context):
    text = func.concat_ws(" ", cve.description, func.array_to_string(cve.affected_products, " "))
    product = sql_mentions(profile.stack, text)
    package = context.terms.op("&&")(profile.technologies)
    score = (case((package, 50), else_=30)
             + case((cve.kev_status, 30), else_=0)
             + case((context.epss >= 0.5, 20), else_=0))
    return or_(product, package), score


def assess_cve(result, context, profile):
    exact = sorted(set(context.terms or []) & set(profile.technologies)) if context else []
    products = mentions(profile.stack, " ".join([result.description or "", *(result.affected_products or [])]))
    result.matches = exact + products
    if not result.matches:
        return
    result.reasons = {"OSV package" if exact else "Product mention": 50 if exact else 30}
    if result.kev_status:
        result.reasons["CISA KEV"] = 30
    if context and context.epss is not None and context.epss >= 0.5:
        result.reasons["EPSS ≥ 50%"] = 20
    result.priority = sum(result.reasons.values())
