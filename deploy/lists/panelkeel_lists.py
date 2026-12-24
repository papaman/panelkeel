"""Three changes to how Mailman runs, named in mailman.cfg.

Mail comes in over a Unix socket that only Exim may open: over TCP, every
account of this server could hand in posts past all checks. And one process
works on all queues, because Mailman's own nine take 600 MB of memory. It also
forgets people who have left every list, whom Mailman would keep for ever.
"""

import time
from contextlib import suppress
from datetime import timedelta

from aiosmtpd.controller import UnixSocketController
from mailman.config import config
from mailman.core.runner import Runner
from mailman.database.transaction import dbconnection, transactional
from mailman.interfaces.runner import RunnerInterrupt
from mailman.interfaces.usermanager import IUserManager
from mailman.model.address import Address
from mailman.model.member import Member
from mailman.runners import lmtp
from mailman.utilities.datetime import now
from mailman.utilities.modules import find_name
from sqlalchemy import or_, select
from zope.component import getUtility

QUEUES = ('in', 'pipeline', 'out', 'virgin', 'command', 'bounces', 'retry', 'digest', 'task')
DAY = 24 * 60 * 60


@transactional
@dbconnection
def forget(store, days=30):
    """Younger ones can be people who still have to confirm that they join."""
    here = select(Member.id).where(or_(Member.address_id == Address.id, Member.user_id == Address.user_id))
    old = Address.registered_on < now() - timedelta(days=days)
    people = getUtility(IUserManager)
    for address in store.query(Address).filter(old, ~here.exists()).all():
        if address.user is not None and len(list(address.user.addresses)) == 1:
            people.delete_user(address.user)
        else:
            people.delete_address(address)


class Controller(UnixSocketController):
    factory = lmtp.LMTPController.factory


class LMTPRunner(lmtp.LMTPRunner):
    def __init__(self, name, slice=None):
        Runner.__init__(self, name, slice)
        self.lmtp = Controller(lmtp.LMTPHandler(), unix_socket=config.mta.lmtp_host)


class QueuesRunner(Runner):
    is_queue_runner = False

    def __init__(self, name, slice=None):
        super().__init__(name, slice)
        # Each with the time when it is due.
        self.due = {find_name(getattr(config, 'runner.' + q)['class'])(q, 0): 0 for q in QUEUES}
        self.forget_at = 0

    def run(self):
        with suppress(KeyboardInterrupt, RunnerInterrupt):
            while not self._stop:
                for runner, due in self.due.items():
                    if time.monotonic() < due:
                        continue
                    if not runner._one_iteration():
                        self.due[runner] = time.monotonic() + runner.sleep_float
                    runner._do_periodic()
                if time.monotonic() >= self.forget_at:
                    self.forget_at = time.monotonic() + DAY
                    forget()
                time.sleep(max(0, min(self.due.values()) - time.monotonic()))
