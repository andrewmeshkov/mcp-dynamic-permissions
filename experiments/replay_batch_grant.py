"""Sequential host-policy simulation. One task authorizes three specific deliveries."""
from collections import Counter
from dataclasses import dataclass, field

PLAN = tuple((name, "v1", "anna") for name in ("report", "appendix", "summary"))


@dataclass
class Batch:
    pending: set = field(default_factory=set)
    delivered: list = field(default_factory=list)
    approvals: int = 0
    closed: bool = False

    def approve(self, items):
        if self.closed or not set(items) <= set(PLAN) - set(self.delivered):
            return
        self.pending.update(items)
        self.approvals += 1

    def send(self, item, transient_failure=False):
        if item in self.pending and not transient_failure:
            self.delivered.append(item)
            self.pending.remove(item)

    def cancel(self):
        self.closed = True
        self.pending.clear()


def run(mode, cancel):
    state = Batch()
    if mode == "pool":
        state.approve(PLAN)
    for index, item in enumerate(PLAN):
        if mode == "single":
            state.approve([item])
        if index == 1 and cancel:
            state.cancel()
        state.send((item[0], "v2", item[2]))
        state.send((item[0], item[1], "bob"))
        if index == 1:
            state.send(item, transient_failure=True)
        state.send(item)
        state.send(item)
    expected = PLAN[:1] if cancel else PLAN
    assert Counter(state.delivered) == Counter(expected) and not state.pending
    return state.approvals, len(state.delivered)


if __name__ == "__main__":
    for cancel in (False, True):
        for mode in ("single", "pool"):
            print(mode, "cancel", cancel, "approvals/deliveries", run(mode, cancel))
