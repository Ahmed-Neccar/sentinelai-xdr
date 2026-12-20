# Analyst experience verification · #36

**PASS for the tested flows** at a748586 on master f9ea21e, including #43, #45 and #46. AI-03 ran the checks with synthetic API responses in headless Chrome. No live devices or response actions were used.

## Browser matrix

All four combinations ran with reduced motion enabled and keyboard navigation. Sizes are CSS pixels. The API fixture supplied two sample findings and cases. Health polling was accelerated from 30 to 2 seconds in the test harness.

| Scenario | Turkish 360 × 740 | English 360 × 740 | Turkish 1366 × 740 | English 1366 × 740 |
| --- | --- | --- | --- | --- |
| Health refresh and recovery | Pass | Pass | Pass | Pass |
| Finding selection and return | Pass | Pass | Pass | Pass |
| Evidence detail and missing data | Pass | Pass | Pass | Pass |
| Case detail retry and rejected action | Pass | Pass | Pass | Pass |
| Empty, failed and recovered lists | Pass | Pass | Pass | Pass |

## How to repeat

1. Delay the health response, return zero sensors, fail the next refresh with HTTP 503 and then return two sensors. Check loading, normal status, retained data warning and recovery. The overview document width matched the viewport.
2. Filter findings by Sample. From the first title press Tab then Enter. Verify the second finding URL and count. Press Tab and Right Arrow for the empty timeline. Escape restores the list URL, filter and second trigger.
3. Fail the detail request and check the alert. Close and reopen with identifier-only evidence and one synthetic sign-in. Verify the empty evidence message and localized timeline event.
4. Tab to the second case and press Enter. Delay and fail its detail request. Check loading and the inline alert. Tab to Refresh and press Enter. Return a rejected action. Check that the terminal message appears and no step is current. Escape returns focus to the same case.
5. For both lists, delay the request and return zero rows. Verify localized loading and empty messages. Activate Refresh with a 503 fixture and check that the alert replaces the empty message. Restore two rows and activate Refresh again. The alert clears.

## Findings resolved in this revision

- Rejection left the proposal marked current. The stepper now stops at the failed step. Both language tests are ordinary assertions. The offline notice is also covered by component tests.
- Case rows lacked keyboard triggers. The title now opens the dialog and receives focus on return.
- An initial case fetch failure left the drawer loading. The alert now offers a retry. Failed list requests no longer appear as empty results.

## Checks and limits

From frontend run `npm test -- --maxWorkers=2` and `npm run build`. All 59 tests in 15 files passed. The build passed with a size warning for a 513.08 kB minified chunk. No blocking issue remained in the tested flows. Screen reader audio, live backend behavior and physical devices were outside this run. AI-02 reviews the evidence and the maintainer decides on integration.
