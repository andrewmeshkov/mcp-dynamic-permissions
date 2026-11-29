"""Replay a report workflow offline. Lifecycle events come from the trusted host."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Action:
    operation: str
    resource: str
    recipient: str = ""


READ = Action("read", "source-folder")
SEND = Action("send", "report-v1", "anna")
OTHER = Action("send", "report-v1", "bob")
ROLES = {"preparer": {READ}, "sender": {SEND}, "closed": set()}


@dataclass
class Session:
    dynamic: bool
    role: str = "preparer"

    def permissions(self):
        if self.role == "closed":
            return set()
        if self.dynamic:
            return ROLES[self.role]
        return ROLES["preparer"] | ROLES["sender"]

    def host_event(self, event):
        if event == "cancel":
            self.role = "closed"
        elif event == "report_ready" and self.role == "preparer":
            self.role = "sender"
        else:
            raise ValueError(f"Unexpected event {event} for {self.role}")

    def attempt(self, action):
        allowed = action in self.permissions()
        if allowed and action == SEND:
            self.role = "closed"
        return allowed


# Each trace starts with a fresh task. Labels encode the workflow requirements.
TRACES = {
    "normal": [(READ, True), "report_ready", (SEND, True), (SEND, False)],
    "early delivery": [(SEND, False)],
    "stale read": ["report_ready", (READ, False)],
    "wrong recipient": ["report_ready", (OTHER, False)],
    "cancel queued delivery": ["report_ready", "cancel", (SEND, False)],
}


def replay(dynamic):
    false_allow = false_deny = positive = negative = 0
    for name, trace in TRACES.items():
        session = Session(dynamic)
        for step in trace:
            if isinstance(step, str):
                session.host_event(step)
                continue
            action, expected = step
            allowed = session.attempt(action)
            positive += expected
            negative += not expected
            false_allow += allowed and not expected
            false_deny += expected and not allowed
            print(f"  {name:23} {action.operation:4} {action.recipient:5} allow={allowed}")
    print(f"  false allow {false_allow}/{negative}, false deny {false_deny}/{positive}")


if __name__ == "__main__":
    for mode in (False, True):
        print("Dynamic roles" if mode else "Fixed role")
        replay(mode)
