"""``pydpop-gateway`` command line: init / serve / verify-audit."""

from __future__ import annotations

import argparse
import sys

from .audit import AuditLog
from .config import EXAMPLE_CONFIG, load_config
from .tokens import IssuerKeys


def _cmd_init(args: argparse.Namespace) -> int:
    config_path = args.config
    try:
        cfg = load_config(config_path)
    except FileNotFoundError:
        with open(config_path, "w", encoding="utf-8") as fh:
            fh.write(EXAMPLE_CONFIG)
        print(f"wrote example config to {config_path}; edit it, then re-run init")
        return 0
    keys = IssuerKeys.generate(cfg.allowed_algs)
    keys.save(cfg.issuer_keys_file)
    print(f"generated issuer keys for {keys.algs()} -> {cfg.issuer_keys_file} (0600)")
    print(f"config: {config_path}; start with: pydpop-gateway serve --config {config_path}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .app import create_app

    cfg = load_config(args.config)
    app = create_app(cfg)
    print(
        f"pydpop-gateway listening on {cfg.host}:{cfg.port} "
        f"(default_alg={cfg.default_alg}, upstream={cfg.upstream_url})"
    )
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    log = AuditLog(args.log)
    ok, bad_seq = log.verify_chain()
    if ok:
        print(f"audit chain OK ({len(log)} entries)")
        return 0
    print(f"audit chain BROKEN at seq {bad_seq}")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pydpop-gateway")
    sub = parser.add_subparsers(dest="command", required=True)
    p_init = sub.add_parser("init", help="write example config / generate issuer keys")
    p_init.add_argument("--config", default="gateway.toml")
    p_init.set_defaults(func=_cmd_init)
    p_serve = sub.add_parser("serve", help="run the gateway")
    p_serve.add_argument("--config", default="gateway.toml")
    p_serve.set_defaults(func=_cmd_serve)
    p_audit = sub.add_parser("verify-audit", help="verify an audit log hash chain")
    p_audit.add_argument("--log", required=True)
    p_audit.set_defaults(func=_cmd_verify_audit)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
