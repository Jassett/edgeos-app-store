"""Private zipapp. The installed gateway manager authenticates the whole archive."""
import os
import sys

os.umask(0o077)
if sys.argv[1:] == ['worker']:
    from worker import supervise
    from policy import Refused
    try:
        supervise()
    except Refused as exc:
        sys.exit('ZeroTier · ' + str(exc))
else:
    from manager import main
    main(sys.argv[1:])
