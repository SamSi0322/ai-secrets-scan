"""Allow running as `python -m ai_secrets_scan`."""

import sys
from .cli import main

sys.exit(main())
