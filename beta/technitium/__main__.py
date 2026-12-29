"""Entrypoint of the pinned, opt-in adapter."""
import os
import sys

from policy import Refused

os.umask(0o077)
try:
    args = sys.argv[1:]
    if args == ['bootstrap']:
        from worker import initialize
        initialize()
    elif args == ['worker']:
        from worker import start
        start()
    elif args in (['watch'], ['detach']):
        from supervisor import watch, detach
        watch() if args == ['watch'] else detach()
    else:
        from manager import main
        main(args)
except Refused as exc:
    sys.exit('Technitium · ' + str(exc))
except Exception as exc:
    # Setup, status and vendor API errors can include credentials. Never echo them.
    sys.exit('Technitium · Could not complete this operation (' + type(exc).__name__ + '). Check the beta status.')
