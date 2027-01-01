#!/usr/bin/env python3
"""Runs the 18 attempts of the published test plan and records them. It gives no verdicts; analyse.py does that later.

Usage: python3 run.py --approved GIT-REVISION
       python3 run.py --tool-check      attempts 1 and 3 once, to see that the tools work here; it answers no question
It needs Docker, git and the exact image that passed the preflight. It creates two containers and one private network,
all named openlab2-*, and removes them at the end. Records go to runs/RUN-ID, next to this folder. No private key
leaves a container.
"""
import argparse, datetime, hashlib, json, os, platform, secrets, signal, subprocess, sys, time

import analyse
from analyse import CHAINS, CONNECTED, GATEWAY, PEER, GATEWAY_SERVICE, PEER_SERVICE, GATEWAY_NAME, PEER_NAME, PLAN, QUALIFIED_IMAGE, ROOTS, WAIT, Unresolved

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = {'gw': 'openlab2-gateway', 'peer': 'openlab2-peer'}
NETWORK = 'openlab2-net'
NO_NEW_ATTEMPT_AFTER = 55 * 60  # seconds from the start of the run
NODE = '/usr/local/bin/lab-node.sh'


class HostFailure(Exception):
    """Docker, a container or a tool failed. This is never about the result of an attempt."""


class OutOfTime(HostFailure):
    """A command did not end within its limit."""


class CaptureFailure(HostFailure):
    """What could not be done to keep a capture, step by step."""
    def __init__(self, problems):
        super().__init__('; '.join(f'{what}: {why}' for what, why in problems.items()))
        self.problems = problems


class Interrupted(BaseException):
    """Someone or something asked the run to stop."""


SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def ignore_signals(*_):
    for s in SIGNALS:
        signal.signal(s, signal.SIG_IGN)


def interrupt(number, _):
    """The first signal stops the run. Later ones are ignored, so that the records are kept and the containers removed."""
    ignore_signals()
    raise Interrupted(signal.Signals(number).name)


def say(text):
    """Prints, but never fails: after a hang-up there may be no terminal left."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        # Python would try to write the unsent text again when it ends, fail, and change the exit code to 120
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def docker(*args, data=None, limit=90, ok=True):
    try:
        r = subprocess.run(['docker', *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=limit,
                           start_new_session=True)            # a signal sent to run.py must not reach the clean-up commands
    except subprocess.TimeoutExpired:
        raise OutOfTime(f'docker {" ".join(args[:5])} did not end within {limit:.0f} seconds')
    except OSError as e:
        raise HostFailure(f'docker {" ".join(args[:4])}: {type(e).__name__}')
    if ok and r.returncode:
        raise HostFailure(f'docker {" ".join(args[:5])} ended with {r.returncode}: {r.stderr.decode(errors="replace").strip()[-300:]}')
    return r


def node(end, *args, data=None, limit=90):
    """One command of lab-node.sh in a container. Returns its output as bytes."""
    return docker('exec', *(['-i'] if data is not None else []), NAMES[end], 'bash', NODE, *args, data=data, limit=limit).stdout


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def config(end, tag, named):
    me, other, mine, theirs = (GATEWAY, PEER, GATEWAY_SERVICE, PEER_SERVICE) if end == 'gw' else (PEER, GATEWAY, PEER_SERVICE, GATEWAY_SERVICE)
    my_name, other_name = (GATEWAY_NAME, PEER_NAME) if end == 'gw' else (PEER_NAME, GATEWAY_NAME)
    cas = f'\n    cacerts = {", ".join(ca + ".crt" for ca in named)}' if named else ''
    return f'''connections {{ {tag} {{
  version = 2
  local_addrs = {me}
  remote_addrs = {other}
  proposals = aes256gcm16-prfsha384-ecp384
  send_cert = always
  local {{
    auth = pubkey
    certs = own.crt
    id = {my_name} }}
  remote {{
    auth = pubkey
    id = {other_name}{cas} }}
  children {{ {tag} {{
    local_ts = {mine}/32
    remote_ts = {theirs}/32
    esp_proposals = aes256gcm16-ecp384 }} }} }} }}
'''


# ---- one pass: new containers and new certificates ----

def remove_everything(looks=1):
    """Removes the containers and the network. After an interruption, a container may still appear, so it looks several times."""
    problems, clean = [], 0
    for _ in range(looks + 4):
        problems = []
        try:
            docker('rm', '-f', *NAMES.values(), ok=False)
            docker('network', 'rm', NETWORK, ok=False)
            if docker('ps', '-aq', '--filter', 'name=openlab2-').stdout.strip() or docker('network', 'ls', '-q', '--filter', 'name=openlab2-').stdout.strip():
                problems = ['containers or a network named openlab2-* are still there']
        except HostFailure as e:
            problems = [str(e)]
        clean = 0 if problems else clean + 1
        if clean == looks:
            return []
        time.sleep(1)
    return problems


def start_pass(image):
    """Returns the public certificates of this pass."""
    docker('network', 'create', '--internal', '--subnet', '10.77.0.0/24', NETWORK)
    for end, address in (('gw', GATEWAY), ('peer', PEER)):
        docker('run', '-d', '--name', NAMES[end], '--network', NETWORK, '--ip', address, '--cap-add', 'NET_ADMIN', image, 'sleep', 'infinity')
        with open(os.path.join(HERE, 'lab-node.sh'), 'rb') as f:
            docker('exec', '-i', NAMES[end], 'bash', '-c', f'cat > {NODE}', data=f.read())
    node('gw', 'address', GATEWAY_SERVICE, PEER_SERVICE)
    node('peer', 'address', PEER_SERVICE, GATEWAY_SERVICE)
    node('gw', 'make-cas')
    today = datetime.datetime.now(datetime.timezone.utc)
    dates = [(today + datetime.timedelta(hours=h)).strftime('%Y%m%d%H%M%SZ') for h in (-1, 48)]
    certs = {ca: node('gw', 'ca', ca) for ca in ('gateway-ca', 'old-root', 'old-inter', 'new-root', 'new-inter')}
    certs['gateway'] = node('gw', 'sign', 'gateway-ca', *dates, data=node('gw', 'request', GATEWAY_NAME, 'P-256', 'own'))
    node('gw', 'use', 'own')
    asked = {'old': node('peer', 'request', PEER_NAME, 'P-256', 'old'),          # one key and one request for each algorithm
             'new': node('peer', 'request', PEER_NAME, 'ML-DSA-65', 'new')}
    for chain, c in CHAINS.items():
        certs[f'peer-{chain}'] = node('gw', 'sign', c['issuer'], *dates, data=asked[c['key']])
    for ca in ROOTS:                                       # both roots always installed at the gateway, and no intermediate
        node('gw', 'put', f'/etc/swanctl/x509ca/{ca}.crt', data=certs[ca])
    node('gw', 'put', '/etc/swanctl/x509/own.crt', data=certs['gateway'])
    return certs


# ---- one attempt ----

class Recorder:
    def __init__(self, folder, record, passed, n, certs):
        os.makedirs(folder)
        self.folder, self.n, self.certs, self.step, self.capturing, self.capture_ended = folder, n, certs, 0, False, False
        self.tag = f'p{passed}a{n}-{secrets.token_hex(4)}'
        self.manifest = dict(attempt=n, tag=self.tag, setup=[], steps=[], records={}, **{k: record[k] for k in ('run', 'image', 'revision', 'code')})
        self.manifest['pass'] = passed

    def save(self, name, data):
        path = os.path.join(self.folder, name)
        if os.path.exists(path):
            raise RuntimeError(f'{name} would be written twice')
        with open(path + '.part', 'wb') as f:                  # an interruption cannot leave half a record under its real name
            f.write(data)
        os.replace(path + '.part', path)
        return data

    def read(self, moment):
        for end in ('gw', 'peer'):
            self.save(f'{moment}.{end}.txt', node(end, 'read'))

    def configuration(self, moment):
        for end in ('gw', 'peer'):
            self.save(f'{moment}.{end}.conf', node(end, 'record', '/etc/swanctl/swanctl.conf'))
            self.save(f'{moment}.{end}.settings', node(end, 'record', '/etc/strongswan.conf'))

    def ping(self, moment):
        text = self.save(f'{moment}.ping', node('peer', 'ping', PEER_SERVICE, GATEWAY_SERVICE)).decode(errors='replace')
        readable(analyse.pings, text)

    def own(self, moment):
        self.save(f'{moment}.own.txt', node('peer', 'own'))

    def ledger(self, end, *command):
        """Notes a command when it is really run, so that the analysis can compare it with the plan and strongSwan's log."""
        (self.manifest['steps'][-1]['commands'] if self.manifest['steps'] else self.manifest['setup']).append([end, *command])

    def load(self, end):
        self.ledger(end, '--load-all', '--clear')
        node(end, 'load')

    def begin(self, step):
        self.step = step
        lines = {f'{end}_log_line': int(node(end, 'lines')) for end in ('gw', 'peer')}
        self.manifest['steps'].append(dict(step=step, start=now(), commands=[], **lines))
        self.capturing, self.capture_ended = True, False
        docker('exec', '-d', NAMES['gw'], 'bash', NODE, 'capture', str(step))
        end = time.monotonic() + WAIT
        while len(node('gw', 'file', f'/captures/{step}.pcap', limit=left(end, 'the start of the packet capture'))) < 24:
            time.sleep(0.2)
        if not self.mark(2):
            raise HostFailure('the marker did not reach the packet capture')

    def mark(self, packets):
        """Sends the marker ping and waits until its reply is the last packet that can be read from the capture."""
        text = f'{self.tag}.{self.step}'
        node('peer', 'marker', GATEWAY, text)
        end = time.monotonic() + WAIT
        while True:
            try:
                seen = analyse.frames(node('gw', 'file', f'/captures/{self.step}.pcap', limit=left(end)))
                if len(seen) >= packets and analyse.marker(seen[-2], text, False) and analyse.marker(seen[-1], text, True):
                    return time.monotonic() < end
            except OutOfTime:
                return False
            except Unresolved:
                pass                                       # the last packet is still being written
            time.sleep(0.2)

    def finish(self):
        complete = self.mark(4)
        self.keep_capture()
        if not complete:
            raise HostFailure('the end marker did not reach the packet capture')
        self.manifest['steps'][-1]['end'] = now()

    def keep_capture(self):
        """Stops the capture and keeps it, and tcpdump's own count of lost packets. Each step is tried even if another one fails."""
        problems = {}
        def attempt_to(what, action):
            try:
                action()
            except Exception as e:
                problems[what] = f'{type(e).__name__}: {e}'
        def end_it():
            node('gw', 'end-capture')
            self.capture_ended = True
        if not self.capture_ended:                             # a second try need not end it again
            attempt_to('end of the capture', end_it)
        for name, path in ((f'{self.step}.pcap', f'/captures/{self.step}.pcap'), (f'{self.step}.capture.txt', f'/captures/{self.step}.txt')):
            if not os.path.exists(os.path.join(self.folder, name)):
                attempt_to(name, lambda: self.save(name, node('gw', 'record', path)))
        if problems:
            raise CaptureFailure(problems)
        self.capturing = False

    def do(self, name, template):
        command = [word.format(tag=self.tag) for word in template]
        self.ledger('peer', *command)
        text = self.save(f'{name}.cmd', node('peer', 'do', *command, limit=analyse.INITIATE_LIMIT + 60)).decode(errors='replace')
        readable(analyse.initiated, text)                      # a refused sign-in is a result. A broken command is not

    def settle(self):
        """B: once the initiate has ended, reads both ends once a second until they show one tunnel or nothing. All reads share one limit of 20 seconds."""
        began = time.monotonic()
        end, last, ended, looks = began + WAIT, None, 'time limit', 0
        while True:
            started = time.monotonic()
            try:
                reading = {e: node(e, 'quick', limit=left(end)) for e in ('gw', 'peer')}
                left(end)                                      # a pair counts only if both readings ended in time
            except OutOfTime:                                  # so the last complete pair before it counts
                break
            last, looks = reading, looks + 1
            for e in ('gw', 'peer'):
                readable(analyse.sections, last[e].decode(errors='replace'))
            gw, peer = (analyse.sections(last[e].decode(errors='replace')) for e in ('gw', 'peer'))
            if holds(analyse.fresh_tunnel, gw, peer):
                ended = 'one tunnel'
                break
            if holds(analyse.nothing, gw, peer):
                ended = 'nothing'
                break
            time.sleep(max(0, min(1 - (time.monotonic() - started), end - time.monotonic())))
        if not last:
            raise HostFailure('no complete reading of both ends within the time limit')
        for e in ('gw', 'peer'):
            self.save(f'settled.{e}.txt', last[e])
        self.manifest['steps'][-1]['wait'] = dict(ended=ended, seconds=round(time.monotonic() - began, 1), readings=looks)

    def close(self):
        """Logs and final configurations."""
        for end in ('gw', 'peer'):
            self.save(f'{end}.log', node(end, 'record', '/var/log/lab-charon.log'))
        self.configuration('after')

    def write_manifest(self):
        records = {}
        for name in sorted(os.listdir(self.folder)):
            with open(os.path.join(self.folder, name), 'rb') as f:
                records[name] = sha256(f.read())
        self.manifest['records'] = records
        self.save('manifest.json', json.dumps(self.manifest, indent=1).encode())


def left(end, what='the wait'):
    """The time left until a shared limit. It raises once there is none."""
    seconds = end - time.monotonic()
    if seconds <= 0:
        raise OutOfTime(f'{what} was not over within {WAIT} seconds')
    return seconds


def readable(rule, text):
    """Stops the run if a tool did not work. What the tool found plays no part here."""
    try:
        rule(text)
    except Unresolved as e:
        raise HostFailure(str(e))


def holds(rule, gw, peer):
    try:
        return rule(gw, peer) or True
    except Unresolved:
        return False


def ready_to_start(folder, n, passed, record):
    """B: the conditions before an attempt. Returns why it may not start, or None."""
    a = analyse.Attempt(folder, n, passed, record)
    try:
        analyse.before(a)
    except Unresolved as e:
        return str(e)


def keep_interrupted(r, reason):
    """Keeps what there is of an attempt that did not finish, before the containers go. Returns what could not be kept."""
    lost = []
    if not r or os.path.exists(os.path.join(r.folder, 'manifest.json')):
        return lost
    def keep(what, action):
        try:
            action()
        except Exception as e:
            lost.append(f'{what}: {type(e).__name__}: {e}')
    recovered = {}
    if r.capturing:
        try:
            r.keep_capture()
        except CaptureFailure as e:
            recovered = e.problems
            lost += [f'{what}: {why}' for what, why in e.problems.items()]
        recovered = {what: recovered.get(what, 'done') for what in ('end of the capture', f'{r.step}.pcap', f'{r.step}.capture.txt')}
    incomplete = [f'{s["step"]}.pcap: the attempt was stopped before its capture was complete' for s in r.manifest['steps'] if 'end' not in s]
    for end in ('gw', 'peer'):
        if not os.path.exists(os.path.join(r.folder, f'{end}.log')):
            keep(f'{end} log', lambda: r.save(f'{end}.log', node(end, 'record', '/var/log/lab-charon.log')))
            incomplete.append(f'{end}.log: the attempt was stopped before its end')
    incomplete += [f'{n}: writing it was cut short' for n in sorted(os.listdir(r.folder)) if n.endswith('.part')]
    r.manifest.update(interrupted=reason, incomplete=incomplete, not_kept=lost, capture_recovery=recovered)
    r.write_manifest()
    return lost


def attempt(r, passed, record):
    """Records one attempt."""
    chain, gateway_limit, peer_limit = PLAN[r.n]
    for end, limit in (('gw', gateway_limit), ('peer', peer_limit)):
        node(end, 'stop')
        node(end, 'settings', limit)
        node(end, 'put', '/etc/swanctl/swanctl.conf', data=config(end, r.tag, ['gateway-ca'] if end == 'peer' else []).encode())
    c = CHAINS[chain]
    node('peer', 'use', c['key'])
    node('peer', 'put', '/etc/swanctl/x509/own.crt', data=r.certs[f'peer-{chain}'])
    node('peer', 'clear-cas')
    for ca in ['gateway-ca'] + ([c['issuer']] if c['issuer'] != c['root'] else []):
        node('peer', 'put', f'/etc/swanctl/x509ca/{ca}.crt', data=r.certs[ca])
    r.configuration('before')
    for end in ('gw', 'peer'):
        docker('exec', '-d', NAMES[end], '/opt/ss/libexec/ipsec/charon')
        node(end, 'ready')
        r.load(end)
    r.own('before')
    r.ping('before')
    r.read('before')
    problem = ready_to_start(r.folder, r.n, passed, record)
    if problem:
        r.manifest['not_started'] = problem
        r.close()
        return
    r.begin(0)
    r.do('0', analyse.INITIATE)
    r.settle()
    r.ping('0')
    r.read('0')
    r.finish()
    r.close()


# ---- the run ----

def approved_revision(wanted):
    """The exact approved version, with nothing changed since."""
    def git(*args):
        r = subprocess.run(['git', '-C', HERE, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode:
            sys.exit('NOT STARTED: this folder is not in a git repository')
        return r.stdout.decode().strip()
    head = git('rev-parse', 'HEAD')
    if wanted != head:
        sys.exit(f'NOT STARTED: the approved revision is {wanted}, but this is {head}')
    if git('status', '--porcelain', '--', HERE):
        sys.exit('NOT STARTED: files in this folder differ from the approved revision')
    return head


def seal(root):
    lines = []
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            with open(path, 'rb') as f:
                lines.append(f'{sha256(f.read())}  {os.path.relpath(path, root).replace(os.sep, "/")}\n')
    data = ''.join(sorted(lines, key=lambda l: l.split('  ', 1)[1])).encode()
    with open(os.path.join(root, 'SHA256SUMS'), 'xb') as f:
        f.write(data)
    return sha256(data)


def main():
    p = argparse.ArgumentParser(description='Runs the 18 attempts of the published test plan.')
    p.add_argument('--approved', metavar='GIT-REVISION', help='the revision the Principal approved')
    p.add_argument('--tool-check', action='store_true', help='run only attempts 1 and 3, marked TEST ONLY')
    options = p.parse_args()
    test_image = os.environ.get('OPENLAB_TEST_IMAGE')      # for trying the code elsewhere; one pass, marked TEST ONLY
    if bool(options.approved) == bool(options.tool_check or test_image):
        sys.exit('NOT STARTED: give either --approved GIT-REVISION or --tool-check, and unset OPENLAB_TEST_IMAGE for a formal run')
    test_only = not options.approved
    revision = 'not checked, test only' if test_only else approved_revision(options.approved)
    passes, attempts = ([1] if test_only else [1, 2, 3]), ([1, 3] if options.tool_check else list(PLAN))

    try:
        image = docker('image', 'inspect', '--format', '{{.Id}}', test_image or QUALIFIED_IMAGE).stdout.decode().strip()
        if not test_image and image != QUALIFIED_IMAGE:
            sys.exit('NOT STARTED: this is not the image that passed the preflight')
        if docker('ps', '-aq', '--filter', 'name=openlab2-').stdout.strip() or docker('network', 'ls', '-q', '--filter', 'name=openlab2-').stdout.strip():
            sys.exit('NOT STARTED: containers or a network named openlab2-* already exist')
        versions = docker('run', '--rm', '-i', image, 'bash', '-s', 'versions', data=open(os.path.join(HERE, 'lab-node.sh'), 'rb').read()).stdout.decode()
        engine = docker('version', '--format', '{{.Server.Version}} on {{.Server.Os}}/{{.Server.Arch}}, kernel {{.Server.KernelVersion}}').stdout.decode().strip()
    except HostFailure as e:
        sys.exit(f'NOT STARTED: {e}')

    began, started = time.monotonic(), now()
    run = 'openlab2-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    root = os.path.join(os.path.dirname(HERE), 'runs', run)
    os.makedirs(root)
    record = dict(run=run, test_only=test_only, revision=revision, started=started, image=image, docker=engine,
                  host=f'{platform.system()} {platform.machine()}', software=versions.splitlines(), plugins={}, events=[],
                  code={n: sha256(open(os.path.join(HERE, n), 'rb').read()) for n in ('run.py', 'analyse.py', 'lab-node.sh')})
    say(f'{run}{" (TEST ONLY)" if test_only else ""}: {len(passes) * len(attempts)} attempts')

    def event(text):
        record['events'].append(f'{now()} {text}')
        say(text)

    complete, r = True, None

    def recorded_passes():
        nonlocal complete, r
        for passed in passes:
            os.makedirs(os.path.join(root, f'p{passed}'))
            certs = start_pass(image)
            for name, pem in certs.items():
                with open(os.path.join(root, f'p{passed}', f'{name}.crt'), 'xb') as f:
                    f.write(pem)
            for n in attempts:
                if time.monotonic() - began > NO_NEW_ATTEMPT_AFTER:
                    raise HostFailure('the time limit for starting attempts has passed')
                r = Recorder(os.path.join(root, f'p{passed}', f'a{n}'), record, passed, n, certs)
                attempt(r, passed, record)
                r.write_manifest()
                if n == 1:
                    for end in ('gw', 'peer'):
                        with open(os.path.join(r.folder, f'{end}.log')) as f:
                            loaded = [l.split('loaded plugins: ')[1].strip() for l in f if 'loaded plugins: ' in l]
                        record['plugins'][f'p{passed} {end}'] = loaded
                        if len(loaded) != 1 or 'kernel-netlink' not in loaded[0].split() or 'kernel-libipsec' in loaded[0].split():
                            raise HostFailure('strongSwan is not using the Linux kernel for IPsec')
                event(f'Pass {passed}, attempt {n}: recorded' + (f', but it did not start: {r.manifest["not_started"]}' if r.manifest.get('not_started') else ''))
                folder, problem, r = r.folder, r.manifest.get('not_started'), None
                if problem:                                # the host was not in the state that every attempt needs
                    event(f'The run ends here, because attempt {n} of pass {passed} did not start')
                    complete = False
                    return
                if n == 1:                                 # the plan's stop rule. The analysis after sealing judges attempt 1 again
                    v = analyse.judge(analyse.Attempt(folder, 1, passed, record))
                    if v['verdict'] != CONNECTED:
                        event(f'The run ends here, because attempt 1 of pass {passed} is not judged Connected: {v["reason"] or v["verdict"]}')
                        complete = False
                        return
            problems = remove_everything()
            if problems:
                raise HostFailure('; '.join(problems))

    for number in SIGNALS:
        if signal.getsignal(number) != signal.SIG_IGN:         # started with nohup: a hang-up stays ignored
            signal.signal(number, interrupt)
    stopped = None
    try:
        try:
            recorded_passes()
        finally:
            ignore_signals()                                   # from here on, nothing may cut the clean-up short
    except BaseException as e:
        stopped = f'{type(e).__name__}: {e}'
    if stopped:
        complete = False
        event(f'STOPPED: {stopped}')
        try:
            for problem in keep_interrupted(r, stopped):
                event(f'PROBLEM KEEPING RECORDS: {problem}')
        except Exception as e:
            event(f'RECORDS NOT COMPLETE: {type(e).__name__}: {e}')
    for problem in remove_everything(looks=4 if stopped else 1):
        event(f'CLEAN-UP FAILED: {problem}')
        complete = False
    record.update(ended=now(), complete=complete)
    with open(os.path.join(root, 'run.json'), 'x') as f:
        json.dump(record, f, indent=1)
    if options.tool_check:
        for n, wanted in ((1, CONNECTED), (3, analyse.TOO_LARGE)):
            v = analyse.judge(analyse.Attempt(os.path.join(root, 'p1', f'a{n}'), n, 1, record))
            say(f'Tool check: attempt {n} is judged {v["verdict"]}{". Reason: " + v["reason"] if v["reason"] else ""}')
            complete = complete and v['verdict'] == wanted
    say(f'Seal of this run: {seal(root)}')
    say(f'{"COMPLETE" if complete else "NOT COMPLETE"}: records are in {root}')
    return 0 if complete else 3


if __name__ == '__main__':
    sys.exit(main())
