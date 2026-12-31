# Pre-specified detector comparison and selection rule

**Freeze date printed on poster:** 31 December 2026  
**Status:** Date-stamped research rule. The Git commit timestamp is the evidence that this rule was committed before primary test results were examined; do not claim public preregistration until that commit exists.

## Comparator selection

Select the higher-AUPRC B3 model (Logistic Regression or shallow LightGBM) on clean validation and freeze it. Compare B1 and B2 separately.

## Selection rule — exactly as printed on the poster

One fixed baseline must, in EVERY evasion condition, satisfy ALL:

1. (B3 AUPRC − baseline AUPRC) ≤ 0.02;
2. (B3 TPR@1% FPR − baseline TPR@1% FPR) ≤ 3 percentage points;
3. baseline CPU < 25% of B3; and
4. baseline peak RAM < 25% of B3.

No post-hoc switching.

## Interpretation and implementation constraints

- The B3 comparator is selected once using clean-validation AUPRC; that selected B3 model is frozen before primary evasion-test results are examined.
- B1 and B2 are each compared independently against the same frozen B3 comparator.
- A candidate baseline must meet all four criteria in every pre-specified evasion condition. Passing only one metric or condition is insufficient.
- AUPRC and TPR@1% FPR differences are computed as B3 minus the candidate baseline under the same condition.
- The primary test must not be used to select B3, alter thresholds, switch baselines, or revise the rule.
- Operational TPR and realised FPR at clean-validation-frozen thresholds are reported separately, as specified in the poster methodology.

A result in which neither B1 nor B2 qualifies is a valid outcome. The rule does not guarantee that a deterministic detector will win.
