"""Explicit service startup and fail-closed commands for later phases."""

import argparse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pilot", "evaluate", "analyze", "service"))
    parser.add_argument("--manifest")
    parser.add_argument("--config")
    parser.add_argument(
        "--component", choices=("agent", "gateway", "tools", "controller", "approver")
    )
    args = parser.parse_args()
    if args.command == "service" and args.component == "tools":
        if not args.config or args.manifest:
            parser.error("tools service requires --config and does not accept --manifest")
        from pathlib import Path

        import uvicorn

        from .tools.runtime import load_runtime

        try:
            app, settings = load_runtime(Path(args.config))
        except OSError, ValueError:
            parser.error("invalid tools runtime configuration; no listener opened")
        uvicorn.run(
            app,
            host=settings.host,
            port=settings.port,
            workers=1,
            access_log=False,
            proxy_headers=False,
            server_header=False,
        )
        return
    if args.command == "service":
        parser.error(
            f"{args.component or 'application'} service is not implemented; no listener opened"
        )
    parser.error(
        f"{args.command} is not implemented; no manifest, credentials or provider were accessed"
    )


if __name__ == "__main__":
    main()
