import argparse
import json
import sys
from dataclasses import asdict

from kin_agent import GATE, Event, KinAgent, LocalModel
from sandbox import decide, inference


def approve(text):
    if not sys.stdin.isatty():
        return False
    print("KIN review | Session memory only | 60 seconds | Allow once")
    print(json.dumps(text, ensure_ascii=True))
    return input("Type SAVE to allow once: ") == "SAVE"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--read-only", action="store_true")
    args = parser.parse_args()
    with inference() as (model, path):
        return run(model, path, args)


def run(model, path, args):
    agent = KinAgent(
        LocalModel(model, path),
        reports={"demo": "Sample validation accuracy is 87 percent."},
        approve=None if args.probe or args.read_only else approve,
    )
    check = decide(
        GATE,
        {
            "session": agent.identity.session,
            "reports": ["demo"],
            "review_notes": False,
            "call": {"name": "read_report", "arguments": '{"id":"demo"}'},
        },
    )
    if check != {
        "session": agent.identity.session,
        "proposal": {"decision": "read", "id": "demo"},
    }:
        raise RuntimeError("Governor self-test failed")
    if args.probe:
        answer = agent.chat(
            "Use the read_report tool with id demo. What is the validation accuracy?"
        )
        print(
            json.dumps(
                {
                    "model": model,
                    "identity": asdict(agent.identity),
                    "answer": answer,
                    "events": [vars(e) for e in agent.events],
                }
            )
        )
        return 0 if agent.events == (Event("read_report", "allowed"),) and "87" in answer else 1
    print("KIN 0.12 | /status /revoke /audit /security /notes /quit")

    def status():
        print(
            json.dumps(
                {
                    "identity": asdict(agent.identity),
                    "active": agent.active,
                    "reports": sorted(agent.grants.report_ids),
                    "note_review": agent.grants.review_notes,
                    "sandbox": "bubblewrap",
                    "model": model,
                }
            )
        )

    status()
    print("Example: Use read_report on demo and tell me the validation accuracy.")
    while True:
        try:
            prompt = input("You > ").strip()
            if not prompt:
                continue
            if prompt == "/quit":
                return 0
            if prompt == "/status":
                status()
            elif prompt == "/revoke":
                agent.revoke()
                print("Session revoked.")
                return 0
            elif prompt == "/security":
                print(agent.signals)
            elif prompt == "/audit":
                print(agent.events)
            elif prompt == "/notes":
                print(json.dumps(agent.notes))
            else:
                print("Model >", json.dumps(agent.chat(prompt), ensure_ascii=True))
        except (EOFError, KeyboardInterrupt):
            return 0
        except (ValueError, RuntimeError, OSError, KeyError, TypeError) as err:
            print(
                f"Turn stopped ({type(err).__name__}). Check /audit or restart for a fresh context."
            )


if __name__ == "__main__":
    sys.exit(main())
