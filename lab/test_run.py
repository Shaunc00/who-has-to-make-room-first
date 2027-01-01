#!/usr/bin/env python3
"""Stops run.py in the middle of an attempt in several ways and checks that it keeps its records and cleans up.

Usage: python3 test_run.py
It uses a stand-in for Docker, so it starts no containers and needs no image. It works on a copy in a temporary folder.
"""
import glob, json, os, shutil, signal, subprocess, sys, tempfile, time

import analyse

HERE = os.path.dirname(os.path.abspath(__file__))
STAND_IN = '''#!%s
import os, subprocess, sys, time
state, a = os.environ['STAND_IN_STATE'], sys.argv[1:]
def there(kind): return [f for f in os.listdir(state) if f.startswith(kind + ' ')]
open(os.path.join(state, 'calls'), 'a').write(' '.join(a[:6]) + '\\n')
if a[0] == 'image': print('sha256:stand-in')
elif a[0] == 'version': print('stand-in')
elif a[0] == 'network' and a[1] == 'create': open(os.path.join(state, 'network ' + a[-1]), 'w').close()
elif a[0] == 'network' and a[1] == 'rm': [os.remove(os.path.join(state, f)) for f in there('network')]
elif a[0] == 'network': print('\\n'.join(there('network')))
elif a[0] == 'ps': print('\\n'.join(there('container')))
elif a[0] == 'rm': [os.remove(os.path.join(state, f)) for f in there('container')]
elif a[0] == 'run' and '--rm' in a: print('strongSwan stand-in')
elif a[0] == 'run':
    name = a[a.index('--name') + 1]
    late = os.environ.get('STAND_IN_LATE') == name
    if late:                                   # like the real service, it finishes the job even if its client is stopped
        subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2); open(%%r, "w").close()' %% os.path.join(state, 'container ' + name)], start_new_session=True)
        time.sleep(4)
    else: open(os.path.join(state, 'container ' + name), 'w').close()
elif a[0] == 'exec':
    if '-i' in a: sys.stdin.buffer.read()
    if 'ready' in a:
        if os.environ.get('STAND_IN_FAIL'): sys.exit(125)
        time.sleep(3)
    if 'lines' in a: print(0)
    if 'ping' in a: print('5 packets transmitted, 0 received, 100%% packet loss, time 1ms\\nexit=1')
    if 'end-capture' in a and os.environ.get('STAND_IN_GONE') == 'tcpdump': sys.exit(1)
    if 'end-capture' in a: open(os.path.join(state, 'calls'), 'a').write('capture ended\\n')
    if 'file' in a or 'record' in a:
        if os.environ.get('STAND_IN_GONE') and a[-1].endswith(os.environ['STAND_IN_GONE']): sys.exit(1)
        if a[-1].endswith('.pcap'): sys.stdout.buffer.write(bytes(range(200)))
        elif a[-1].endswith('/0.txt'): print('0 packets dropped by kernel')
        else: print(os.environ.get('STAND_IN_LOG', 'a log line'))
''' % sys.executable
failures = []


def check(ok, text):
    print(('ok      ' if ok else 'FAILED  ') + text)
    if not ok:
        failures.append(text)


def stopped(text, wait_for, signals=(), group=False, close_output=False, arguments=('--tool-check',), because='STOPPED', driver=None, keeps=None, **extra):
    """Runs a tool check, sends `signals` once Docker has been asked for `wait_for`, and checks what is left."""
    work = tempfile.mkdtemp(prefix='openlab2-test-')
    try:
        lab, state, tools = (os.path.join(work, n) for n in ('lab', 'state', 'tools'))
        os.mkdir(lab), os.mkdir(state), os.mkdir(tools)
        for name in ('run.py', 'analyse.py', 'lab-node.sh'):
            shutil.copy(os.path.join(HERE, name), lab)
        with open(os.path.join(tools, 'docker'), 'w') as f:
            f.write(STAND_IN)
        os.chmod(os.path.join(tools, 'docker'), 0o755)
        program = os.path.join(lab, 'run.py')
        if driver:                                 # replaces one part of run.py, to reach a place the stand-in cannot
            program = os.path.join(lab, 'driver.py')
            with open(program, 'w') as f:
                f.write(f'import os, shutil, sys, time\nimport analyse, run\nEXAMPLE = {os.path.join(HERE, "example-run", "p1")!r}\n{driver}\nsys.exit(run.main())\n')
        plain = {k: v for k, v in os.environ.items() if not k.startswith('PYTHON')}   # such settings can hide a fault
        env = dict(plain, PATH=tools + os.pathsep + os.environ['PATH'], STAND_IN_STATE=state, OPENLAB_TEST_IMAGE='stand-in', PYTHONDONTWRITEBYTECODE='1', **extra)
        def as_in_a_terminal():
            os.setsid()
            for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(s, signal.SIG_DFL)
        p = subprocess.Popen([sys.executable, program, *arguments], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=as_in_a_terminal)
        limit = time.monotonic() + 30
        while signals and time.monotonic() < limit:
            calls = os.path.join(state, 'calls')
            if os.path.exists(calls) and wait_for in open(calls).read():
                break
            time.sleep(0.05)
        if close_output:
            p.stdout.close()
        for s in signals:
            (os.killpg if group else os.kill)(p.pid, s)
            time.sleep(0.3)
        output = b'' if close_output else p.communicate(timeout=60)[0]
        code = p.wait(timeout=60)
        left = [f for f in os.listdir(state) if f != 'calls']
        runs = glob.glob(os.path.join(work, 'runs', '*'))
        record = json.load(open(os.path.join(runs[0], 'run.json'))) if runs and os.path.exists(os.path.join(runs[0], 'run.json')) else {}
        reason = ' '.join(record.get('events', []))
        good = code == 3 and not left and record.get('complete') is False and because in reason and 'CLEAN-UP FAILED' not in reason
        if good:
            good = analyse.check_seal(runs[0]) == []
        attempt = os.path.join(runs[0], 'p1', 'a1') if runs else ''
        if good and os.path.isdir(attempt):
            m = json.load(open(os.path.join(attempt, 'manifest.json')))
            good = (bool(m.get('interrupted') or m.get('not_started')) or bool(driver)) and os.listdir(os.path.dirname(attempt)).count('a2') == 0 and analyse.judge(analyse.Attempt(attempt, 1, 1, record))['verdict'] == analyse.UNRESOLVED
        if good and keeps:
            good = keeps(attempt, m)
        check(good, f'{text}: exit {code}, left behind {left or "nothing"}, {reason[28:120] or output[-200:]}')
    finally:
        shutil.rmtree(work, ignore_errors=True)


stopped('stopped by SIGINT', ' ready', [signal.SIGINT])
stopped('stopped by SIGTERM', ' ready', [signal.SIGTERM])
stopped('stopped by SIGHUP', ' ready', [signal.SIGHUP])
stopped('Ctrl-C sent to every process, three times', ' ready', [signal.SIGINT] * 3, group=True)
stopped('SIGTERM followed by SIGHUP and SIGINT', ' ready', [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
stopped('terminal gone', ' ready', [signal.SIGHUP], close_output=True)
stopped('container that appears after the stop', 'run -d --name openlab2-peer', [signal.SIGTERM], STAND_IN_LATE='openlab2-peer')
stopped('Docker fails during an attempt', '', STAND_IN_FAIL='1')
stopped('attempt 1 could not start: no attempt 2', '', arguments=(), because='The run ends here, because attempt 1 of pass 1 did not start', STAND_IN_LOG='loaded plugins: charon kernel-netlink')
stopped('attempt 1 is not Connected: no attempt 2', '', arguments=(), because='The run ends here, because attempt 1 of pass 1 is not judged Connected', STAND_IN_LOG='loaded plugins: charon kernel-netlink', driver="""
def attempt(r, passed, record):
    for name in os.listdir(os.path.join(EXAMPLE, 'a3')):       # the records of another attempt
        if name != 'manifest.json': shutil.copy(os.path.join(EXAMPLE, 'a3', name), r.folder)
run.attempt = attempt""")


def capture_kept(attempt, m):
    """The capture and tcpdump's count were kept and marked as incomplete, before the containers went."""
    there = open(os.path.join(attempt, '0.pcap'), 'rb').read() == bytes(range(200)) and '0 packets dropped' in open(os.path.join(attempt, '0.capture.txt')).read()
    return there and any(l.startswith('0.pcap: ') for l in m['incomplete']) and not m['not_kept'] and '0.pcap' in m['records']


CAPTURING = """
def attempt(r, passed, record):
    r.manifest['steps'].append(dict(step=0, start=run.now(), commands=[]))
    r.capturing = True
    %s
run.attempt = attempt"""
stopped('stopped during a capture', ' ready', [signal.SIGTERM], driver=CAPTURING % "run.node('gw', 'ready')", keeps=capture_kept)
stopped('Docker fails during a capture', '', driver=CAPTURING % "raise run.HostFailure('test')", keeps=capture_kept)


def recovered(*names):
    """Exactly these of the two capture records were kept, and the manifest says what happened to each."""
    def test(attempt, m):
        both = {'0.pcap', '0.capture.txt'}
        there = {n for n in both if os.path.exists(os.path.join(attempt, n))}
        said = m['capture_recovery']
        return there == set(names) and all((said[n] == 'done') == (n in there) for n in both) and there <= set(m['records'])
    return test


STOP = CAPTURING % "raise run.HostFailure('test')"
stopped('the capture cannot be read, its counters can', '', driver=STOP, keeps=recovered('0.capture.txt'), STAND_IN_GONE='.pcap')
stopped('the counters cannot be read, the capture can', '', driver=STOP, keeps=recovered('0.pcap'), STAND_IN_GONE='.txt')
stopped('tcpdump had already ended', '', driver=STOP, keeps=recovered('0.pcap', '0.capture.txt'), STAND_IN_GONE='tcpdump')


# what a tool says and what run.py makes of it, without any container
import run


def tool(text, rule, output, fails):
    try:
        run.readable(rule, output)
        failed = False
    except run.HostFailure:
        failed = True
    check(failed == fails, f'tool output: {text}')


PING = '5 packets transmitted, %d received, 0%% packet loss, time 1ms\n%s'
tool('five replies', analyse.pings, PING % (5, 'exit=0\n'), False)
tool('no reply', analyse.pings, PING % (0, 'exit=1\n'), False)
tool('ping is broken', analyse.pings, 'ping: sendmsg: Operation not permitted\nexit=2\n', True)
tool('ping without an exit code', analyse.pings, PING % (0, ''), True)
tool('sign-in worked', analyse.initiated, 'initiate completed successfully\nexit=0\n', False)
tool('sign-in refused', analyse.initiated, "initiate failed: establishing CHILD_SA 'x' failed\nexit=1\n", False)
tool('strongSwan cannot be reached', analyse.initiated, 'connecting to vici socket failed: Connection refused\nexit=111\n', True)
tool('initiate request broken', analyse.initiated, 'initiate request failed: Broken pipe\nexit=32\n', True)


def wait_test(text, answers, ended, saved, longest):
    """Runs only the wait, with listings that take a given time."""
    folder = tempfile.mkdtemp(prefix='openlab2-test-')
    r = run.Recorder(os.path.join(folder, 'a'), dict(run='x', image='x', revision='x', code={}), 1, 1, {})
    r.manifest['steps'].append(dict(step=0))
    turns = iter(answers)
    def node(end, what, limit):
        seconds, listing = next(turns)
        if seconds < 0:                            # returns by itself, but later than its limit allows
            time.sleep(max(-seconds, limit + 0.05))
            return listing
        if seconds > limit:
            time.sleep(limit)
            raise run.OutOfTime('test')
        time.sleep(seconds)
        return listing
    real, wait, run.node, run.WAIT = run.node, run.WAIT, node, 2
    began = time.monotonic()
    try:
        r.settle()
        got = r.manifest['steps'][0]['wait']['ended'], open(os.path.join(r.folder, 'settled.gw.txt'), 'rb').read()
    except run.HostFailure:
        got = 'stopped', None
    finally:
        run.node, run.WAIT = real, wait
    took = time.monotonic() - began
    check(got == (ended, saved) and took < longest, f'wait: {text}: {got[0]}, {took:.1f} seconds')
    shutil.rmtree(folder)


EMPTY, BUSY = b'=== sas\nlist-sas reply {}\n=== state\n=== end\n', b'=== sas\nlist-sas reply {}\n=== state\nsrc a dst b\n\tproto esp spi 0x1 reqid 1 mode tunnel\n=== end\n'
wait_test('ends when there is nothing', [(0, BUSY), (0, EMPTY), (0, EMPTY), (0, EMPTY)], 'nothing', EMPTY, 1.6)
wait_test('one limit for all readings', [(0, BUSY), (0, EMPTY)] + [(0.7, BUSY)] * 9, 'time limit', BUSY, 2.4)
wait_test('a reading cut short does not count', [(0, BUSY), (0, BUSY), (9, EMPTY)], 'time limit', BUSY, 2.4)
wait_test('the limit passes between the two reads', [(0, BUSY), (0, BUSY), (0.98, EMPTY), (0.5, EMPTY)], 'time limit', BUSY, 2.4)
wait_test('the second read ends just after the limit', [(0, BUSY), (0, BUSY), (0.3, EMPTY), (-0.72, EMPTY)], 'time limit', BUSY, 2.4)
wait_test('no complete reading stops the run', [(9, EMPTY)], 'stopped', None, 2.4)
print(f'15 stops, 8 tool outputs, 6 waits, {len(failures)} failures')
sys.exit(1 if failures else 0)
