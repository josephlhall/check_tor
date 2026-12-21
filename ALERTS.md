# Release Witness alerts by email and Signal

Search for the check name in the message. **G1** means the first generation
of release trust. These alerts go to the maintainer. They describe release
verification and publication, independently of whether a Tor scan works.

**First, open the check's event log in Healthchecks.** Match the time of
the message to a reported failure or a timeout. A failure means the sender
reported a problem. A timeout means Healthchecks stopped hearing from it
within the configured period and grace. The email or Signal subject alone
can't tell you why. Both channels depend on the same provider.

If several checks are down, start with [Withdrawal](#g1-withdrawal-is-down).
Pause new approvals and publication until you understand the evidence.
Preserve the logs and local history. Never send a manual success ping to
clear an alarm.

## G1 Renewal is DOWN

**The observer can't confirm a timely, healthy approval, or its report is
overdue.** Before the first release, this is expected when the observer
runs and finds no approved policy. Observation can be UP at the same time.

1. Check Observation, the observer's clock and the last verified policy.
   Look at the actual approval time and the earliest effective expiry.
   A failed sample can mean verification failed, the clock moved backwards,
   the approval expired or it has **24 hours or less** left.
2. Check the Tuesday renewal window, 08:00–10:00 New York time. During
   the window the observer can withhold a success ping for a still-valid
   older approval. At the cutoff it reports failure if it hasn't verified
   an approval from the new window onward. Missing Tuesday doesn't by
   itself invalidate an unexpired approval.
3. Follow [Renew and monitor](RELEASING.md#renew-and-monitor). If you can't
   verify the evidence, let verification lapse. A new timestamp alone
   cannot renew an approval.

**UP** means Healthchecks received a successful renewal sample. Check the
approval time and deadline before relying on it.

## G1 Observation is DOWN

**The observer reported a clock regression or its heartbeat is overdue.**
Check the observer's clock, timer, last service result and journal, then
network access and notification delivery. If all three observer checks go
quiet together, check the shared service and delivery path first.

**UP** means an evaluation completed without a reported clock regression.
Even an inconclusive evaluation can send this heartbeat. Check Renewal
and Withdrawal separately.

## G1 Withdrawal is DOWN

**Stop routine release work immediately.** A failure means the observer
has recorded a hold or withdrawal. A timeout can also mean that it
couldn't establish a clear result or that delivery failed.

Compare retained incident evidence with the signed Stop location and
both validating DNS answers. Follow [Resume, withdraw and recover](RELEASING.md#resume-withdraw-and-recover).
A validated hold blocks installation while unresolved. A verified Stop
permanently retires G1, even if the public copy disappears.

**UP** means the sender reported both DNS answers clear and the Stop absent.
It cannot undo a remembered withdrawal. Never reset history to resume.

## G1 Pending is DOWN

**The publisher has unfinished work, can't establish that its records
are clear, or missed a report.** During a release, a reservation may
still be in progress. Don't start another publication.

Check that the publisher is awake, the operator is logged in, the scheduled
job is running and the independent witness volume is mounted. Compare the
journal, reservation, claim, witness and private history. Follow
[Interruption and recovery](release_b2/OPERATIONS.md#interruption-and-recovery)
before retrying. Keep expired or uncertain work blocked.

**UP** means the local check found no pending work. It doesn't prove
remote publication succeeded or authorize a new release.
