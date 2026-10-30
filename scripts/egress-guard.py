#!/usr/bin/env python3
"""Runs the VM egress core and ties its life to the entry: when the entry exits for any reason, including SIGKILL,
the core is stopped too. Usage: egress-guard.py <entry pid> <core> [core arguments...]"""
import os
import select
import signal
import subprocess
import sys

entry=int(sys.argv[1])
core=subprocess.Popen(sys.argv[2:],stdin=subprocess.DEVNULL)
def stop(*_):
    if core.poll() is None:
        core.terminate()
        try:core.wait(timeout=2)
        except subprocess.TimeoutExpired:core.kill();core.wait()
    os._exit(0)
for number in (signal.SIGTERM,signal.SIGHUP,signal.SIGINT):signal.signal(number,stop)
queue=select.kqueue()
try:queue.control([select.kevent(pid,select.KQ_FILTER_PROC,select.KQ_EV_ADD,select.KQ_NOTE_EXIT) for pid in (entry,core.pid)],0)
except ProcessLookupError:stop()
if os.getppid()!=entry:stop()
while True:
    for event in queue.control(None,2):
        if event.ident==entry:stop()
        if event.ident==core.pid:os._exit(core.wait() or 1)
