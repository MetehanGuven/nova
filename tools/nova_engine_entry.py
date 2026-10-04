"""Entrypoint for the bundled, single-purpose Nova Python engine."""

from bugbounty_ai.app.desktop_backend import main


def browser_startup_check():
    """Blank-page diagnostic using the same bundled bridge; no profile DB."""
    import json
    from bugbounty_ai.tools.browser_bridge import ControlledBrowserBridge, ChromeStartupError
    bridge = ControlledBrowserBridge(port=0)
    try:
        bridge.start()
        print(json.dumps({"status": "ready", "stage": bridge.startup_stage}))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "failed", "stage": getattr(bridge, "startup_stage", "unknown"),
            "error": type(exc).__name__, "reason": bridge.startup_diagnostic or "startup_failed"}))
        return 1
    finally:
        bridge.stop()


if __name__ == "__main__":
    import sys
    raise SystemExit(browser_startup_check() if sys.argv[1:] == ["--browser-startup-check"] else main())
