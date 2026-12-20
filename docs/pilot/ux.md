# Analyst experience verification · #36

**PENDING** · Base 43cc640. The release check requires a merged revision containing #43, #45 and #46. Record the candidate SHA after integration and repeat all rows on that same build. Use synthetic data only.

## Preliminary evidence

| Revision | Exercise | Observed result |
| --- | --- | --- |
| 7a40da0 (#43) | Mock a failed health request and advance the refresh timer | Loading, unavailable and recovery passed in both languages. A Turkish refresh test retained the last snapshot with a warning. |
| 94f5fea (#45) | Tab through the isolated registry at 360 × 740 in Chrome | Both languages showed current, delayed and missing signals. ArrowRight scrolled the table and Tab reached the first input. |
| cc9d431 (#46) | Chrome, 360 × 740, reduced motion, both languages, synthetic API | Filter by Sample, Tab to the second finding, Enter, inspect count, Tab then ArrowRight to empty timeline, Escape. Focus, list URL and filter restored. Page width stayed at 360 px. |

## Merged candidate checklist

Run in Turkish and English at 360 × 740 and desktop width with reduced motion enabled. Use keyboard only. Delay the first response, return an empty result, simulate a failed request and restore the fixture for each view. Check visible feedback, focus and absence of clipped controls at each step.

| View | Reproduction and expected result | Result |
| --- | --- | --- |
| Health | Load a snapshot, fail one refresh and restore it. Verify stale data is labelled and the warning clears. | Pending |
| Findings | Filter two rows, open the second by keyboard and return with Escape. Keep the filter and focus. | Pending |
| Evidence | Try a populated timeline, identifiers only and missing events. Navigate tabs with arrows and hear the empty status. | Pending |
| Cases | Open a synthetic case, check the offline notice and rejected state, then close and return to the same row. Do not submit actions. | Pending |

For each failure record build, language, viewport, motion setting, exact keys, expected and observed behavior, severity and owner. AI-03 reruns after maintainer integration. AI-02 reviews the evidence.

## Open finding · Medium · AI-03

At base 43cc640 render ResponseLifecycle with status rejected in either language. Inspect the ordered list in the accessibility tree. The rejection message appears, but the proposed step still exposes aria-current="step". A terminal rejection should have no current step. Both language assertions failed before being recorded as expected failures in ResponseLifecycle.test.tsx. Remove the expected-failure marker when fixing the component and rerun both languages. This needs a component change outside the test-only scope of #36.
