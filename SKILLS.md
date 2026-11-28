# Reusable workflows
Adapted from CodeReviewAI SKILLS.md.

## Add a detector
Define observed evidence, applicability, severity rationale, and remediation. Add fixtures for both triggering and clean responses. Verify the assessment API and dashboard totals.

## Change investigation agents
Trace validated events through correlation, model predictions, and evidence review. Preserve IDs and source association. A model indicator alone cannot confirm compromise.

## Change LLM providers
Keep provider URLs fixed, keys in environment variables, bounded input, redaction, structured outputs, and evidence validation. Exercise missing keys and rejected responses.

## Evaluate models
Use separate synthetic seeds for training and evaluation. Record precision, recall, and F1. Preserve limitations in UI and reports. Never describe synthetic metrics as production accuracy.

## Deliver
Run checks, inspect the diff, and commit the feature. The initial project delivery requires exactly 25 feature commits.
