"""Allow ``python -m agent_skill_security_scanner scan ...``."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
