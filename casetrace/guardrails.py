"""Input redaction and evidence validation at the LLM boundary."""
import re

SECRET = re.compile(r"(?i)(password|token|secret|authorization|api[_-]?key)\s*[:=]\s*\S+")
EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
INJECTION = re.compile(r"(?i)ignore.{0,30}instructions|system prompt|reveal.{0,20}secret")


def redact(value):
    return EMAIL.sub("[email]", SECRET.sub(r"\1=[redacted]", str(value)))[:2000]


def validate_claims(output, evidence_ids):
    if not isinstance(output, dict) or not isinstance(output.get("claims"), list):
        raise ValueError("The model response must contain a claims list.")
    if len(output["claims"]) > 12:
        raise ValueError("Too many model claims.")
    for claim in output["claims"]:
        if not isinstance(claim, dict):
            raise ValueError("Invalid claim.")
        text, refs = claim.get("text"), claim.get("evidence_ids")
        if not isinstance(text, str) or not text or len(text) > 1200:
            raise ValueError("Invalid claim text.")
        if not isinstance(refs, list) or not refs or any(r not in evidence_ids for r in refs):
            raise ValueError("Claim references unknown evidence.")
        if INJECTION.search(text) or redact(text) != text:
            raise ValueError("Model output failed content validation.")
        claim["status"] = "AI hypothesis — review required"
    return output["claims"]
