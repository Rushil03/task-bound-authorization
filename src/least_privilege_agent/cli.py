"""Fail-closed entry points reserved for later phase implementations."""

import argparse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pilot", "evaluate", "analyze", "service"))
    parser.add_argument("--manifest")
    parser.add_argument(
        "--component", choices=("agent", "gateway", "tools", "controller", "approver")
    )
    args = parser.parse_args()
    if args.command == "service":
        parser.error(
            f"{args.component or 'application'} service is not implemented; no listener opened"
        )
    parser.error(
        f"{args.command} is not implemented; no manifest, credentials or provider were accessed"
    )


if __name__ == "__main__":
    main()
