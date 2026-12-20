"""Time, in whole seconds and calendar days (UTC)."""

import time


DAY = 86400


def now():
    return int(time.time())


def day(stamp):
    return time.strftime('%Y-%m-%d', time.gmtime(stamp))
