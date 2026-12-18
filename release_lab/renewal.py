"""Guided numbered renewal with one review and bounded fresh receipt attempts."""

from time import sleep

from . import contract as c, schedule
from .publication import Approval, Indeterminate, PublicationError, RetryablePublication

_BACKOFF = (30, 90)


def run(publisher, planned_role_deadline, approve, checks, *, attempts=3, wait=sleep):
    """Confirm an exact preview once, or continue an already reserved renewal.

    The caller supplies the pinned adapters and a live clock. The approval
    callback receives the display and returns an Approval for those exact bytes.
    """
    if publisher.numbered is None or not callable(publisher.clock):
        raise PublicationError("guided renewal requires numbered publication and a live clock")
    if type(attempts) is not int or not 1 <= attempts <= len(_BACKOFF) + 1:
        raise PublicationError("invalid renewal attempt limit")

    clock = publisher.clock
    review = publisher.reservation()
    if review is None:
        review = publisher.preview_renewal(clock(), planned_role_deadline)
        displayed = c.encode(review)
        approval = approve(c.decode(displayed))
        if type(approval) is not Approval or approval.preview != displayed:
            raise PublicationError("renewal requires confirmation of the displayed preview")
        publisher.reserve_renewal(approval, clock())
    elif review["operation"] != "renewal":
        raise PublicationError("existing reservation requires its own reconciliation")

    expected = (review["revision"], review["policy_digest"])
    accepted = True
    try:
        for delay in (*_BACKOFF[:attempts - 1], None):
            try:
                policy = publisher.resume(clock(), expected=expected)
            except RetryablePublication:
                if delay is None:
                    raise
                if delay == _BACKOFF[0]:
                    accepted = schedule.pending(publisher, clock(), checks).accepted
                remaining = review["deadline"] - clock()
                if remaining > 0:
                    wait(min(delay, remaining))
            else:
                break
    except Exception as exc:
        if not schedule.pending(publisher, clock(), checks).accepted:
            exc.add_note("pending notification acceptance incomplete")
        raise

    if not schedule.pending(publisher, clock(), checks).accepted or not accepted:
        raise Indeterminate("renewal confirmed; pending notification acceptance incomplete")
    return policy
