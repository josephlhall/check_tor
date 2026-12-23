# Release Witness alerts by email and Signal

When you get a message such as “The check G1 Renewal is DOWN,” open the check’s event log in Healthchecks and find the entry that triggered the alert. A **failure** means the sender reported a problem. A **timeout** means Healthchecks waited through the grace period without hearing from the sender. The subject line alone won’t tell you which happened.

Pause new approvals and publication while you investigate. **If Withdrawal is down, check it first.**

| Alert | Check first | Why an UP message is insufficient by itself |
| --- | --- | --- |
| G1 Withdrawal | Saved incidents, the Stop notice and both validating DNS responses | A quiet endpoint cannot undo a remembered incident. |
| G1 Renewal | Actual approval time, Tuesday window and earliest signed expiry | Check the specific signed decision and deadline. |
| G1 Observation | Latest scheduled run, observer clock, service and connectivity | A completed check can still lack a valid approval. |
| G1 Pending | Local operation, journal, continuity record, claim and reservation | An empty local queue does not establish external delivery. |

- [G1 Withdrawal](#g1-withdrawal-is-down) — Is there an emergency hold or a signed order to stop?
- [G1 Renewal](#g1-renewal-is-down) — Is approval overdue or about to expire?
- [G1 Observation](#g1-observation-is-down) — Is the observer running and keeping time?
- [G1 Pending](#g1-pending-is-down) — Did the publisher finish its last operation?

## Who sends these reports?

[Release Witness](VERIFYING.md#why-i-built-release-witness) is the software signing system for `check_tor`. These alerts go to the maintainer even when nobody is running a Tor scan. **G1** identifies the first generation of signing keys and release rules, which can cover many versions of the scanner.

The **publisher** reports Pending as it tracks the maintainer’s decisions through publication. The other three reports come from the **observer**, a separate computer that checks the published approvals and watches for withdrawals from another network. The observer is operated by the same maintainer. Its network path supplies an additional public view, not a second approval authority.

Healthchecks sends both the email and the Signal message, so a problem there can silence both channels. An **UP** message means a success report arrived. Reports can arrive out of order. Check the latest records on the sending computer before resuming work. Keep the logs and history, and never send a success ping by hand to clear an alert.

For example, at 09:00, a last observation stamped 08:17 is 43 minutes old. That is an illustrative calculation, not an alert threshold. Check the expected interval, grace period and sender's latest run before deciding what happened.

## G1 Withdrawal is DOWN

**Stop routine releases and renewals immediately.** This check covers emergencies that affect every release in G1.

- **Failure.** The observer recorded a hold in DNS or verified a signed Stop notice. A hold blocks new installations while you investigate. A verified Stop permanently retires G1, even if the notice later disappears.
- **Timeout.** A missing report alone doesn’t establish a withdrawal. Check [Observation](#g1-observation-is-down). Even a working observer can go quiet on this check. For example, if one DNS resolver fails to answer and there’s no known hold or Stop, the observer can’t give the all-clear.

Compare the saved incident history with a fresh check of the public Stop notice and both DNS answers. Follow the [withdrawal and recovery procedure](RELEASING.md#resume-withdraw-and-recover). Never reset history to make verification work again.

**Withdrawal UP** means the observer reported normal answers from both resolvers and found no public Stop notice. It cannot undo a withdrawal already recorded.

## G1 Renewal is DOWN

**Check when the last verified approval expires.** A missed renewal can trigger this alert while readers can still verify the release. For example, you might get the alert at 10:05 on Tuesday even though last week’s approval runs until Thursday morning.

The maintainer renews approval on Tuesdays between **08:00 and 10:00 New York time**. During those two hours the observer withholds success reports for an otherwise valid older approval. On the first check at or after 10:00, it reports a missed renewal unless it can verify an approval made since 08:00 that Tuesday.

- **Failure.** Check the actual approval time, the observer’s clock and whether it could verify the signed list of approved releases. Even if you renewed on time, the observer reports a problem if verification fails, its clock moves backwards, the deadline has passed or **24 hours or less** remain. If a signed record needed for verification expires before the approval does, use that earlier deadline.
- **Timeout.** Check [Observation](#g1-observation-is-down) and the notification log. A gap during the Tuesday window can be normal. Investigate a timeout even if you know you renewed on time.

Follow [Renew and monitor](RELEASING.md#renew-and-monitor) once you can verify the evidence. If you can’t renew safely, let verification lapse. Publishing a new timestamp alone cannot extend an approval.

**Renewal UP** means the observer verified an approval that met the timing requirements. Confirm the approval time and deadline in the signed records.

> **Setting up Release Witness for the first time?** If the observer starts before you publish the first signed approval, expect Renewal to be DOWN. Observation can be UP because the observer is already doing its job.

## G1 Observation is DOWN

**Check the observer’s clock and last scheduled run.** If Renewal and Withdrawal have also gone quiet, look for a problem that affects all three, such as a stopped service or a network outage.

- **Failure.** The observer saw its clock move backwards. Check clock synchronization and compare the time with the last recorded observation.
- **Timeout.** Check whether the timer fired and the service finished. Look up any [errors in the service journal](release_lab/OBSERVER.md#scheduled-alerts), then check connectivity and whether Healthchecks accepted the reports.

**Observation UP** means the observer finished a check without detecting a backwards jump in time. It can do that even if it can’t verify an approval. Check Renewal and Withdrawal to see what it found.

## G1 Pending is DOWN

**Don’t start another publication.** Find out whether a release or renewal is already in progress. The publisher records its intent before it writes anything publicly, so this check can catch a normal operation partway through.

- **Failure.** The publisher found unfinished work or couldn’t confirm that its records were complete. Check that the publisher can access the independent record (the *continuity witness*). Compare that record with the publisher’s journal, any claim or reservation for the operation, and the private archive.
- **Timeout.** Check that the publisher is available and its scheduled monitoring job can run. Review the last run, whether the job could read the required records and whether Healthchecks received its report.

If a publication was interrupted, follow the [recovery procedure](release_b2/OPERATIONS.md#interruption-and-recovery) to find out what reached the remote services before retrying. Don’t resume if the approval expired or you’re unsure which writes succeeded.

**Pending UP** means the local check found no outstanding work. You still need to verify what was published remotely before declaring success or approving another release.
