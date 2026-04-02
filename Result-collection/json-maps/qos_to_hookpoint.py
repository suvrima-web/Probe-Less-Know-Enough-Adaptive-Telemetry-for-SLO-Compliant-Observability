#!/usr/bin/env python3
import json
import sys
from pathlib import Path

def load_json(path):
    with open(path, "r") as f:
        return json.load(f)

def main(qos_events_path, hookpoint_events_path, output_path):
    qos_to_events = load_json(qos_events_path)
    hookpoint_to_events = load_json(hookpoint_events_path)

    qos_to_hookpoints = {}

    # Pre-convert hookpoint events to sets for fast intersection
    hookpoint_event_sets = {
        hp: set(events)
        for hp, events in hookpoint_to_events.items()
    }

    for qos, qos_events in qos_to_events.items():
        qos_event_set = set(qos_events)
        matching_hookpoints = []

        for hookpoint, hp_event_set in hookpoint_event_sets.items():
            if qos_event_set & hp_event_set:  # intersection exists
                matching_hookpoints.append(hookpoint)

        if matching_hookpoints:
            qos_to_hookpoints[qos] = matching_hookpoints

    with open(output_path, "w") as f:
        json.dump(qos_to_hookpoints, f, indent=2)

    print(f"Generated {output_path}")

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(
            "Usage: python qos_to_hookpoint.py "
            "<qos_to_events.json> <hookpoint_to_events.json> <output.json>"
        )
        sys.exit(1)

    main(sys.argv[1], sys.argv[2], sys.argv[3])
