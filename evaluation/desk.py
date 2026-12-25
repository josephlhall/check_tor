"""Present one decision at a time. Participant responses are data, never commands."""

import json
from pathlib import Path
import sys
import time


def main(folder):
    tasks = json.loads((folder / "tasks.json").read_text())
    path = folder / "trace.jsonl"
    records = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    index = len(records)
    if index > len(tasks):
        raise SystemExit("Session complete")
    if not index:
        if len(sys.argv) != 1:
            raise SystemExit("Start without arguments")
        answer = None
    else:
        if len(sys.argv) != 2 or not sys.argv[1].strip():
            raise SystemExit("Supply one quoted decision")
        answer = sys.argv[1]
    record = dict(step=index, time=time.time(), answer=answer)
    with path.open("a") as stream:
        print(json.dumps(record), file=stream)
    print(tasks[index] if index < len(tasks) else "Session complete")


if __name__ == "__main__":
    main(Path(__file__).parent)
