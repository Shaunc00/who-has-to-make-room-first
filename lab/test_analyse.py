#!/usr/bin/env python3
"""Tries analyse.py on one recorded pass and on deliberately wrong copies of it.

Usage: python3 test_analyse.py [example-run]
Every wrong copy must be caught for the reason given in the table. The hashes are renewed after each change, so the
rules themselves have to catch it, not only the hash. The example run is a trial of one pass, not evidence.
"""
import datetime, json, os, random, re, shutil, struct, sys, tempfile

import analyse
from analyse import Attempt, CONNECTED, NO_REASON, TO_READ, TOO_LARGE, UNRESOLVED
from run import sha256, seal

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'example-run')
work = tempfile.mkdtemp(prefix='openlab2-test-')
with open(os.path.join(SOURCE, 'run.json')) as f:
    RUN = json.load(f)
# The example may be older than the code next to it, so the copies get the hashes of the present code
RUN['code'] = {name: sha256(open(os.path.join(HERE, name), 'rb').read()) for name in RUN['code']}
ROOT = os.path.join(work, RUN['run'])
EXPECTED = {1: CONNECTED, 2: CONNECTED, 3: TOO_LARGE, 4: TOO_LARGE, 5: CONNECTED, 6: CONNECTED}
failures = []


def path(n, name=''):
    return os.path.join(ROOT, 'p1', f'a{n}', name)

def get(n, name):
    with open(path(n, name), 'rb') as f:
        return f.read()

def put(n, name, data):
    with open(path(n, name), 'wb') as f:
        f.write(data)

def manifest(n, change=None):
    m = json.loads(get(n, 'manifest.json'))
    if change:
        change(m)
    m['records'] = {f: sha256(get(n, f)) for f in sorted(os.listdir(path(n))) if f != 'manifest.json'}
    put(n, 'manifest.json', json.dumps(m).encode())
    return m

def tag(n):
    return json.loads(get(n, 'manifest.json'))['tag']

def edit(n, name, old, new, times=1):
    data = get(n, name)
    assert old.encode() in data, f'{name} of attempt {n} has no {old!r}'
    put(n, name, data.replace(old.encode(), new.encode(), times))

def line(n, name, text, copies, last=False):
    """Repeats a log line `copies` times; 0 removes it."""
    lines = get(n, name).decode().splitlines(True)
    at = [i for i, l in enumerate(lines) if text in l]
    assert at, f'{name} of attempt {n} has no line with {text!r}'
    i = at[-1 if last else 0]
    lines[i:i + 1] = [lines[i]] * copies
    put(n, name, ''.join(lines).encode())

def swap_lines(n, name, first, second):
    lines = get(n, name).decode().splitlines(True)
    i, j = (next(k for k, l in enumerate(lines) if t in l) for t in (first, second))
    lines[i], lines[j] = lines[j], lines[i]
    put(n, name, ''.join(lines).encode())

def copy(source, target, *names):
    for name in names:
        put(target, name, get(source, name))

def relabel(source, target):
    """Copies a whole attempt and rewrites its number and tag everywhere, as a careless relabel would."""
    old, new = tag(source).encode(), tag(target).encode()
    shutil.rmtree(path(target))
    shutil.copytree(path(source), path(target))
    for name in os.listdir(path(target)):
        put(target, name, get(target, name).replace(old, new))
    manifest(target, lambda m: m.update(attempt=target))

# captures: each record is a 16-byte header, then Ethernet (14), IPv4 (20), UDP (8), then IKE, after four zero bytes on port 4500

def records(data):
    at, out = 24, []
    while at < len(data):
        size = struct.unpack('<I', data[at + 8:at + 12])[0]
        out.append(data[at:at + 16 + size])
        at += 16 + size
    return out

def ike(record):
    """Offset of the IKE header in a record, or None."""
    f = record[16:]
    if len(f) < 74 or f[12:14] != b'\x08\0' or f[23] != 17:
        return None
    ports = struct.unpack('>HH', f[34:38])
    if 4500 in ports:
        return 16 + 46 if f[42:46] == b'\0\0\0\0' else None
    return 16 + 42 if 500 in ports else None

def capture(n, step, change):
    data = get(n, f'{step}.pcap')
    put(n, f'{step}.pcap', data[:24] + b''.join(b''.join(change(r)) for r in records(data)))

def exchange(record, number, response=None):
    at = ike(record)
    return at is not None and record[at + 18] == number and (response is None or bool(record[at + 19] & 0x20) == response)

def altered(record, offset, value=None, flip=0):
    r = bytearray(record)
    at = ike(record) + offset
    r[at] = (r[at] if value is None else value) ^ flip
    return bytes(r)

def reversed_direction(record):
    """The same message sent by the other end: Ethernet, IPv4 and UDP addresses swapped, and the flag that goes with it."""
    r = bytearray(record)
    f = 16
    r[f:f + 6], r[f + 6:f + 12] = record[f + 6:f + 12], record[f:f + 6]
    r[f + 26:f + 30], r[f + 30:f + 34] = record[f + 30:f + 34], record[f + 26:f + 30]
    at = ike(record)
    r[at + 19] ^= 0x08
    r[-1] ^= 1                                                 # another message, so its content differs too
    return bytes(r)

def spi(n, moment, key, ike_level=False):
    s = analyse.sessions(analyse.sections(get(n, f'{moment}.peer.txt').decode())['sas'])[0]
    return s[key] if ike_level else s['children'][0][key]

def drop_section(n, name, section):
    text = get(n, name).decode()
    put(n, name, re.sub(r'=== %s\n.*?(?==== )' % section, '', text, flags=re.S).encode())

def take_section(source, moment, target, name, section):
    """Replaces one section of a listing by the same section of another listing."""
    new = analyse.sections(get(source, moment).decode())[section]
    old = analyse.sections(get(target, name).decode())
    old[section] = new
    put(target, name, (''.join(f'=== {k}\n{v}' for k, v in old.items()) + '=== end\n').encode())

def set_section(n, name, section, text):
    parts = analyse.sections(get(n, name).decode())
    parts[section] = text
    put(n, name, (''.join(f'=== {k}\n{v}' for k, v in parts.items()) + '=== end\n').encode())

def command(n, change):
    manifest(n, lambda m: change(m['steps'][0]['commands']))

def insert(n, name, text, after=None, last=False):
    """Adds a log line behind the first (or last) line that holds `after`, or at the start of the step."""
    lines = get(n, name).decode().splitlines(True)
    if after is None:
        at = json.loads(get(n, 'manifest.json'))['steps'][0][name[:-4] + '_log_line']
    else:
        at = [i for i, l in enumerate(lines) if after in l][-1 if last else 0] + 1
    stamp = re.match(r'\S+', lines[at - 1])[0]
    lines.insert(at, f'{stamp} 09{text}\n')
    put(n, name, ''.join(lines).encode())

def logged_request(n, name, request, setup=False):
    """Adds a request to strongSwan's log, in the step or before it."""
    end = name[:-4]
    insert(n, name, f'[CFG] vici client 99 requests: {request}')
    if setup:
        manifest(n, lambda m: m['steps'][0].update({f'{end}_log_line': m['steps'][0][f'{end}_log_line'] + 1}))

def peer_says(n, text, after='giving up after 5'):
    insert(n, 'peer.log', f'[IKE] <{tag(n)}|1> {text}', after)

def piece(record):
    """The number of a piece of an IKE_AUTH request, or None."""
    at = ike(record)
    return struct.unpack('>H', record[at + 32:at + 34])[0] if at is not None and record[at + 16] == 53 and record[at + 18] == 35 else None

def first_only(change, number=5):
    """Applies a change to the first arrival of one piece only."""
    seen = []
    def one(r):
        if piece(r) == number and not seen:
            seen.append(1)
            return change(r)
        return [r]
    return one

def later_request(n):
    """Moves the first piece of the IKE_AUTH request behind the response, and the rest with it."""
    data = get(n, '0.pcap')
    found = records(data)
    request = [r for r in found if piece(r)]
    found = [r for r in found if not piece(r)]
    at = next(i for i, r in enumerate(found) if exchange(r, 35, True)) + 1
    put(n, '0.pcap', data[:24] + b''.join(found[:at] + request + found[at:]))

def late(n, number=5):
    """The first copy of one piece arrives only after the first retry, so the first send was not complete in time."""
    data, held, out = get(n, '0.pcap'), [], []
    for r in records(data):
        if piece(r) == number and not held:
            held.append(r)
            continue
        out.append(r)
        if piece(r) == number and len(held) == 1:
            out.append(r[:16] + held[0][16:])
            held.append(None)
    put(n, '0.pcap', data[:24] + b''.join(out))

def is_esp(record):
    return len(record) > 60 and record[28:30] == b'\x08\0' and record[16 + 23] == 50

def esp_from_gateway(record):
    return is_esp(record) and record[42:46] == bytes([10, 77, 0, 11])

def borrowed_esp(n):
    """Puts an ESP packet of attempt 1 into the capture of a refusal."""
    packet = next(r for r in records(get(1, '0.pcap')) if is_esp(r))
    capture(n, 0, first_only(lambda r: [r, packet]))


GATEWAY_LOG, PEER_LOG = 'gw.log', 'peer.log'
INTER = 'O=open-lab, CN=new-inter'
WRONG = [  # (what is wrong, attempt to judge, how to make it, part of the reason it must give)
    # A: tags and records
    ('attempt 3 filed as attempt 4', 4, lambda: (shutil.rmtree(path(4)), shutil.copytree(path(3), path(4))), 'tag is not for this attempt'),
    ('attempt 1 log inside attempt 5', 5, lambda: copy(1, 5, GATEWAY_LOG), 'log names another connection'),
    ('attempt 3 capture inside attempt 4', 4, lambda: copy(3, 4, '0.pcap'), 'begin and end with its marker'),
    ('attempt 1 listings inside attempt 5', 5, lambda: copy(1, 5, '0.gw.txt', '0.peer.txt'), 'exactly the tagged connection'),
    ('attempt 1 configuration inside attempt 5', 5, lambda: copy(1, 5, 'before.gw.conf'), 'configuration does not carry the tag'),
    ('two starts in one log', 6, lambda: line(6, GATEWAY_LOG, 'Starting IKE charon daemon', 2), 'one fresh start'),
    ('capture cut short', 6, lambda: put(6, '0.pcap', get(6, '0.pcap')[:-60]), 'cut off'),
    ('end marker missing', 3, lambda: no_end_marker(3), 'begin and end with its marker'),
    ('record missing', 1, lambda: os.remove(path(1, '0.gw.txt')), 'is missing'),
    ('part of a listing missing', 1, lambda: drop_section(1, '0.gw.txt', 'state'), 'is not complete'),
    ('capture program dropped a packet', 3, lambda: edit(3, '0.capture.txt', '0 packets dropped by kernel', '1 packet dropped by kernel'), 'may have lost packets'),
    ('capture statistics missing', 1, lambda: put(1, '0.capture.txt', b''), 'may have lost packets'),
    ('attempt from another run', 1, lambda: manifest(1, lambda m: m.update(run='openlab2-20260101T000000Z')), 'the run in the manifest'),
    ('attempt made with another image', 1, lambda: manifest(1, lambda m: m.update(image='sha256:' + '0' * 64)), 'the image in the manifest'),
    ('attempt made from another revision', 1, lambda: manifest(1, lambda m: m.update(revision='0' * 40)), 'the revision in the manifest'),
    ('attempt made with other code', 1, lambda: manifest(1, lambda m: m['code'].update({'run.py': '0' * 64})), 'the code in the manifest'),
    ('attempt was interrupted', 1, lambda: manifest(1, lambda m: m.update(interrupted='test')), 'was interrupted'),
    ('size limit raised at the gateway in attempt 3', 3, lambda: [edit(3, f'{w}.gw.settings', 'charon {\n', 'charon {\n  max_packet = 20000\n') for w in ('before', 'after')], 'another size limit'),
    ('size limit not raised at the gateway in attempt 6', 6, lambda: [edit(6, f'{w}.gw.settings', '  max_packet = 20000\n', '') for w in ('before', 'after')], 'another size limit'),
    ('size limit raised at the wrong end in attempt 4', 4, lambda: [edit(4, f'{w}.peer.settings', '20000', '10000') for w in ('before', 'after')], 'another size limit'),
    ('settings changed during the attempt', 6, lambda: edit(6, 'after.gw.settings', 'cfg = 2', 'cfg = 1'), 'settings changed'),
    ('settings include another file', 6, lambda: [edit(6, f'{w}.gw.settings', 'swanctl {', 'include other.conf\nswanctl {') for w in ('before', 'after')], 'not the expected file'),
    ('configuration includes another file', 6, lambda: [put(6, f'{w}.gw.conf', get(6, f'{w}.gw.conf') + b'include other.conf\n') for w in ('before', 'after')], 'includes another file'),
    ('gateway configuration names a CA', 1, lambda: [edit(1, f'{w}.gw.conf', 'id = peer.lab.invalid }', 'id = peer.lab.invalid\n    cacerts = old-root.crt }') for w in ('before', 'after')], 'names other CAs'),
    ('configuration changed in another way', 1, lambda: edit(1, 'after.gw.conf', 'version = 2', 'version = 0'), 'changed during the attempt'),
    ('loaded connection changed', 1, lambda: edit(1, '0.gw.txt', 'rekey_time=14400', 'rekey_time=1440'), 'connection changed during'),
    ('a CA file added during the attempt', 6, lambda: take_section(6, '0.peer.txt', 6, '0.gw.txt', 'cafiles'), 'installed CA certificates at the gw changed'),
    ('two sessions in the gateway log of a failure', 3, lambda: insert(3, GATEWAY_LOG, '[IKE] <2> 10.77.0.12 is initiating IKE_SA (unnamed)[2]'), 'exactly one IKE session'),
    # B: commands, counting, waiting, and the state before
    ('session before the attempt', 1, lambda: take_section(1, '0.gw.txt', 1, 'before.gw.txt', 'sas'), 'still listed'),
    ('traffic before the attempt', 1, lambda: put(1, 'before.ping', get(1, '0.ping')), 'before the attempt'),
    ('two initiates recorded', 3, lambda: command(3, lambda c: c.append(c[0])), 'its own commands'),
    ('two initiates in the peer log only', 3, lambda: logged_request(3, PEER_LOG, 'initiate'), 'peer log shows other commands'),
    ('gateway given a new configuration during the attempt', 3, lambda: logged_request(3, GATEWAY_LOG, 'load-conn'), 'gw log shows a command'),
    ('one more certificate loaded at the gateway', 6, lambda: logged_request(6, GATEWAY_LOG, 'load-cert', True), 'gw log shows other commands before step 0'),
    ('one more certificate loaded at the peer', 2, lambda: logged_request(2, PEER_LOG, 'load-cert', True), 'peer log shows other commands before step 0'),
    ('configuration loaded twice', 1, lambda: manifest(1, lambda m: m['setup'].append(m['setup'][0])), 'loaded exactly once'),
    ('a piece missing in every send', 3, lambda: capture(3, 0, lambda r: [] if piece(r) == 5 else [r]), 'piece of an IKE message is missing'),
    ('a piece missing in a sign-in that connected', 6, lambda: capture(6, 0, lambda r: [] if piece(r) == 5 else [r]), 'piece of an IKE message is missing'),
    ('two totals for one message', 3, lambda: capture(3, 0, first_only(lambda r: [altered(r, 35, flip=16)])), 'two totals'),
    ('one message whole and in pieces', 3, lambda: capture(3, 0, first_only(lambda r: [altered(r, 16, value=46)])), 'two forms'),
    ('an impossible piece number', 3, lambda: capture(3, 0, first_only(lambda r: [altered(r, 33, value=99)])), 'impossible number'),
    ('two versions of one piece', 3, lambda: capture(3, 0, first_only(lambda r: [altered(r, 60, flip=1)])), 'share one identity'),
    ('counters had already risen before the pings', 1, lambda: [take_section(1, '0.gw.txt', 1, 'settled.gw.txt', 'sas'), take_section(1, '0.peer.txt', 1, 'settled.peer.txt', 'sas')], 'rose by 0 in'),
    ('no tunnel yet when the pings began', 1, lambda: copy(3, 1, 'settled.gw.txt', 'settled.peer.txt'), 'exactly one established IKE session'),
    ('reason why the wait ended missing', 3, lambda: manifest(3, lambda m: m['steps'][0].pop('wait')), 'why the wait ended'),
    ('the initiate command itself failed', 3, lambda: put(3, '0.cmd', b'connecting to vici socket failed: Connection refused\nexit=111\n'), 'initiate command itself failed'),
    # C: connected
    ('only four pings passed', 1, lambda: edit(1, '0.ping', '5 received', '4 received'), 'not all test pings'),
    ('ping was broken', 3, lambda: put(3, '0.ping', b'ping: sendmsg: Operation not permitted\nexit=2\n'), 'ping output cannot be read'),
    ('ping count and exit code disagree', 3, lambda: edit(3, '0.ping', 'exit=1', 'exit=0'), 'ping output cannot be read'),
    ('counter out by one', 1, lambda: edit(1, '0.gw.txt', 'packets-in=5', 'packets-in=6'), 'rose by 6 in'),
    ('IPsec session not installed', 1, lambda: edit(1, '0.gw.txt', 'state=INSTALLED', 'state=REKEYED'), 'installed IPsec session'),
    ('kernel holds another state', 1, lambda: edit(1, '0.gw.txt', 'spi 0x', 'spi 0x1'), 'kernel at the gateway'),
    ('ends describe different sessions', 1, lambda: edit(1, '0.gw.txt', spi(1, '0', 'ispi', True), '00000000000000aa'), 'IKE identifiers differ'),
    ('capture of another session', 5, lambda: [edit(5, f'{m}.{e}.txt', spi(5, '0', 'ispi', True), '00000000000000aa') for m in ('settled',) for e in ('gw', 'peer')] + [edit(5, f'0.{e}.txt', SPI5, '00000000000000aa') for e in ('gw', 'peer')], 'another IKE session'),
    ('ESP missing from the capture', 6, lambda: capture(6, 0, lambda r: [] if is_esp(r) else [r]), 'five ESP packets each way'),
    ('ESP in one direction only', 6, lambda: capture(6, 0, lambda r: [] if esp_from_gateway(r) else [r]), 'five ESP packets each way'),
    # D: which chain
    ('peer key does not match its certificate', 1, lambda: edit(1, 'before.own.txt', 'private-key=matches', 'private-key=DIFFERENT'), 'does not match its private key'),
    ('certificate without its intermediate used in attempt 6', 6, lambda: copy(2, 6, 'before.own.txt'), 'certificate for this attempt'),
    ('certificate with another algorithm', 6, lambda: edit(6, 'before.own.txt', 'algorithm=ML-DSA-65', 'algorithm=ML-DSA-44'), 'another algorithm'),
    ('another certificate recorded than loaded', 6, lambda: put(6, 'before.own.txt', re.sub(rb'^sha256=.*', b'sha256=' + b'0' * 64, get(6, 'before.own.txt'))), 'not the one recorded'),
    ('certificate received twice', 6, lambda: line(6, GATEWAY_LOG, 'received end entity cert', 2), '2 log lines'),
    ('certificate sent twice', 6, lambda: line(6, PEER_LOG, 'sending end entity cert', 2), '2 log lines'),
    ('intermediate not sent', 6, lambda: line(6, PEER_LOG, 'sending issuer cert', 0), 'exactly the intermediate'),
    ('intermediate not received', 6, lambda: line(6, GATEWAY_LOG, 'received issuer cert', 0), '"received issuer cert"'),
    ('intermediate used twice', 6, lambda: line(6, GATEWAY_LOG, 'using untrusted intermediate', 2), '"using untrusted intermediate certificate"'),
    ('intermediate in the direct chain', 2, lambda: insert(2, GATEWAY_LOG, f'[IKE] <1> received issuer cert "{INTER}"'), '"received issuer cert"'),
    ('gateway did not gain the intermediate', 6, lambda: take_section(6, 'before.gw.txt', 6, '0.gw.txt', 'cas'), 'exactly the intermediate'),
    ('gateway gained no certificate', 6, lambda: take_section(6, 'before.gw.txt', 6, '0.gw.txt', 'certs'), 'exactly the certificates'),
    ('gateway gained an intermediate in the direct chain', 2, lambda: take_section(6, '0.gw.txt', 2, '0.gw.txt', 'cas'), 'exactly the intermediate'),
    ('gateway log names another root', 6, lambda: edit(6, GATEWAY_LOG, 'using trusted ca certificate "O=open-lab, CN=new-root"', 'using trusted ca certificate "O=open-lab, CN=old-root"'), 'another root'),
    ('sign-in with the old algorithm in attempt 6', 6, lambda: edit(6, GATEWAY_LOG, "'peer.lab.invalid' with ML_DSA_65", "'peer.lab.invalid' with ECDSA_WITH_SHA256_DER"), 'expected algorithm'),
    ('signature not successful', 6, lambda: edit(6, GATEWAY_LOG, 'with ML_DSA_65 successful', 'with ML_DSA_65 failed'), 'expected algorithm'),
    ('IKE_AUTH response missing from the capture', 1, lambda: capture(1, 0, lambda r: [] if exchange(r, 35, True) else [r]), 'one IKE_AUTH request and response'),
    ('IKE_SA_INIT response missing from the capture', 1, lambda: capture(1, 0, lambda r: [] if exchange(r, 34, True) else [r]), 'one IKE_SA_INIT request and response'),
    ('IKE_AUTH of another session', 1, lambda: capture(1, 0, lambda r: [altered(r, 0, flip=1)] if exchange(r, 35) else [r]), 'not from one session'),
    ('sign-in messages in another order', 1, lambda: later_request(1), 'another order'),
    ('gateway put together another size', 6, lambda: put(6, GATEWAY_LOG, re.sub(rb'IKE message \(\d+ bytes\)', b'IKE message (999 bytes)', get(6, GATEWAY_LOG))), 'the size the peer logs'),
    ('another number of pieces than the peer logs', 6, lambda: put(6, PEER_LOG, re.sub(rb'into \d+ fragments', b'into 99 fragments', get(6, PEER_LOG))), 'another number of pieces'),
    ('split request without a split line', 6, lambda: line(6, PEER_LOG, 'splitting IKE message', 0), 'does not log one'),
    # E: failed on size
    ('intermediate not sent in a failure', 3, lambda: line(3, PEER_LOG, 'sending issuer cert', 0), 'exactly the intermediate'),
    ('request smaller than the limit', 3, lambda: put(3, PEER_LOG, re.sub(rb'splitting IKE message \(\d+', b'splitting IKE message (9990', get(3, PEER_LOG))), 'larger than the limit'),
    ('no split line in a failure', 3, lambda: line(3, PEER_LOG, 'splitting IKE message', 0), 'larger than the limit'),
    ('a retry missing', 3, lambda: line(3, PEER_LOG, 'retransmit 3 of', 0), '"retransmit 3 of request with message ID 1": 0 log lines'),
    ('a retry logged twice', 3, lambda: line(3, PEER_LOG, 'retransmit 3 of', 2), '"retransmit 3 of request with message ID 1": 2 log lines'),
    ('a sixth retry', 3, lambda: peer_says(3, 'retransmit 6 of request with message ID 1', 'retransmit 5'), 'other retries'),
    ('retries in another order', 3, lambda: swap_lines(3, PEER_LOG, 'retransmit 2 of', 'retransmit 4 of'), 'another order'),
    ('peer did not give up', 3, lambda: line(3, PEER_LOG, 'giving up after 5', 0), '"giving up after 5 retransmits": 0 log lines'),
    ('peer ended for another reason', 3, lambda: line(3, PEER_LOG, 'peer not responding', 0), 'peer not responding": 0 log lines'),
    ('peer logs one piece less in its first send', 3, lambda: first_send_shorter(3), 'each piece of its first send'),
    ('a piece lost in the first send, repeats complete', 3, lambda: capture(3, 0, first_only(lambda r: [])), 'did not reach the gateway complete'),
    ('a piece of the first send arrives after the first retry', 3, lambda: late(3), 'did not reach the gateway complete'),
    ('a piece twice before the first retry', 3, lambda: capture(3, 0, first_only(lambda r: [r, r])), 'did not reach the gateway complete'),
    ('gateway did not read one piece of the first send', 3, lambda: line(3, GATEWAY_LOG, 'parsed IKE_AUTH request 1 [ EF(1/', 0), 'each piece of the first send'),
    ('gateway answered', 3, lambda: capture(3, 0, lambda r: [r, altered(r, 18, value=37)] if exchange(r, 34, True) else [r]), 'one IKE_SA_INIT exchange and one IKE_AUTH request'),
    ('no size line at the gateway', 3, lambda: put(3, GATEWAY_LOG, b''.join(l for l in get(3, GATEWAY_LOG).splitlines(True) if b'maximum packet size' not in l)), 'did not log the size limit'),
    ('size line only after the first retry', 3, lambda: line(3, GATEWAY_LOG, 'maximum packet size', 0), 'did not log the size limit'),
    ('size line with another limit', 3, lambda: edit(3, GATEWAY_LOG, 'size of 10000 bytes', 'size of 20000 bytes', -1), 'another size limit'),
    ('size line that follows no piece of this request', 3, lambda: size_line_alone(3), 'does not follow a piece'),
    ('second cause in the gateway log', 3, lambda: insert(3, GATEWAY_LOG, '[ENC] <1> could not decrypt payloads', 'maximum packet size'), 'something else'),
    ('unfinished session not dropped', 3, lambda: line(3, GATEWAY_LOG, 'deleting half open', 0), 'unfinished session dropped'),
    ('gateway knew the peer', 3, lambda: insert(3, GATEWAY_LOG, '[IKE] <1> received end entity cert "O=open-lab, CN=peer.lab.invalid"', 'sending cert request'), 'received end entity cert'),
    ('traffic passed after a failure', 3, lambda: put(3, '0.ping', get(1, '0.ping')), 'after the failure'),
    ('kernel state left after a failure', 3, lambda: edit(3, '0.peer.txt', '=== state\n', '=== state\nsrc 10.77.0.11 dst 10.77.0.12\n\tproto esp spi 0x1234 reqid 1 mode tunnel\n'), 'still holds'),
    ('ESP packet in a failure', 3, lambda: borrowed_esp(3), 'shows an ESP packet'),
    ('failed session at the gateway carries the tag', 3, lambda: put(3, GATEWAY_LOG, re.sub(rb' <(\d+)> ', b' <' + tag(3).encode() + rb'|\1> ', get(3, GATEWAY_LOG))), 'names a connection, although the sign-in failed'),
    ('one line at the gateway carries the tag', 3, lambda: insert(3, GATEWAY_LOG, f'[NET] <{tag(3)}|1> sending packet: from 10.77.0.11[500] to 10.77.0.12[500] (1 bytes)', 'maximum packet size'), 'names a connection, although the sign-in failed'),
    ('peer line without the tag', 3, lambda: insert(3, PEER_LOG, '[IKE] <1> something'), 'line without the tag'),
    ('split logged in the second of the first retry', 3, lambda: retime(3, PEER_LOG, 'splitting IKE message', 'retransmit 1 of'), 'do not follow each other'),
    ('split logged after the pieces arrived', 3, lambda: later_split(3), 'before the first send'),
    ('gateway read a piece before the first send', 3, lambda: earlier_reading(3), 'before the first send'),
    ('gateway dropped another session', 3, lambda: edit(3, GATEWAY_LOG, 'IKE_SA (unnamed)[1] with', 'IKE_SA (unnamed)[2] with'), 'dropped another session'),
    ('kernel state at the gateway not readable', 3, lambda: set_section(3, '0.gw.txt', 'state', 'RTNETLINK answers: Operation not permitted\n'), 'kernel listing cannot be read'),
    ('kernel state at the peer not readable before the attempt', 3, lambda: set_section(3, 'before.peer.txt', 'state', 'Cannot open netlink socket\n'), 'kernel listing cannot be read'),
    ('kernel policies not readable', 3, lambda: set_section(3, 'before.gw.txt', 'policy', 'RTNETLINK answers: Operation not permitted\n'), 'kernel listing cannot be read'),
    ('session listing empty, without a reply', 3, lambda: set_section(3, '0.gw.txt', 'sas', ''), 'no successful reply'),
    ('session listing with an error reply', 3, lambda: set_section(3, '0.gw.txt', 'sas', 'list-sas reply {success=no errmsg=test}\n'), 'no successful reply'),
    ('session listing cut short', 1, lambda: edit(1, '0.gw.txt', 'list-sas reply {}\n', ''), 'no successful reply'),
    ('listing not completed', 3, lambda: edit(3, '0.gw.txt', '=== end\n', ''), 'listing was not completed'),
    ('reading before the pings not completed', 3, lambda: edit(3, 'settled.peer.txt', '=== end\n', ''), 'listing was not completed'),
    ('gateway learned a certificate in a failure', 3, lambda: take_section(6, '0.gw.txt', 3, '0.gw.txt', 'cas'), 'learned a certificate'),
]

def no_end_marker(n):
    data = get(n, '0.pcap')
    found = records(data)
    echo = [i for i, r in enumerate(found) if r[28:30] == b'\x08\0' and r[16 + 23] == 1]
    put(n, '0.pcap', data[:24] + b''.join(r for i, r in enumerate(found) if i not in echo[-2:]))

def retime(n, name, line_, like):
    """Gives one log line the time of another."""
    lines = get(n, name).decode().splitlines(True)
    a, b = (next(i for i, l in enumerate(lines) if t in l) for t in (line_, like))
    lines[a] = lines[b][:19] + lines[a][19:]
    put(n, name, ''.join(lines).encode())

def later_split(n):
    """The peer's split line two seconds later than it was, still before the first retry."""
    lines = get(n, PEER_LOG).decode().splitlines(True)
    at = next(i for i, l in enumerate(lines) if 'splitting IKE message' in l)
    when = datetime.datetime.strptime(lines[at][:19], '%Y-%m-%dT%H:%M:%S') + datetime.timedelta(seconds=2)
    lines[at] = when.strftime('%Y-%m-%dT%H:%M:%S') + lines[at][19:]
    put(n, PEER_LOG, ''.join(lines).encode())

def earlier_reading(n):
    lines = get(n, GATEWAY_LOG).decode().splitlines(True)
    at = next(i for i, l in enumerate(lines) if 'parsed IKE_AUTH request 1 [ EF(1/' in l)
    when = datetime.datetime.strptime(lines[at][:19], '%Y-%m-%dT%H:%M:%S') - datetime.timedelta(seconds=5)
    lines[at] = when.strftime('%Y-%m-%dT%H:%M:%S') + lines[at][19:]
    put(n, GATEWAY_LOG, ''.join(lines).encode())

def first_send_shorter(n):
    lines = get(n, PEER_LOG).decode().splitlines(True)
    at = next(i for i, l in enumerate(lines) if 'splitting IKE message' in l)
    del lines[next(i for i in range(at, len(lines)) if 'sending packet' in lines[i])]
    put(n, PEER_LOG, ''.join(lines).encode())

def size_line_alone(n):
    """Puts another line of the same worker thread between the piece and the size line."""
    lines = get(n, GATEWAY_LOG).decode().splitlines(True)
    at = next(i for i, l in enumerate(lines) if 'maximum packet size' in l)
    lines.insert(at, re.sub(r'<1> .*', '<1> received duplicate fragment #1', lines[at]))
    put(n, GATEWAY_LOG, ''.join(lines).encode())


CORRECT = [  # changes that must not change the verdict
    ('the wait reached its limit before a failed session was gone', 3, lambda: (copy(1, 3, 'settled.gw.txt'), manifest(3, lambda m: m['steps'][0]['wait'].update(ended='time limit')))),
    ('the tunnel had already carried two packets when the wait ended', 1, lambda: [edit(1, f, f'packets-{d}={old}', f'packets-{d}={new}') for f, old, new in (('settled.gw.txt', 0, 2), ('settled.peer.txt', 0, 2), ('0.gw.txt', 5, 7), ('0.peer.txt', 5, 7)) for d in ('in', 'out')]),
    ('identical repeats of every ESP packet', 1, lambda: capture(1, 0, lambda r: [r, r] if is_esp(r) else [r])),
    ('identical repeats of every IKE message', 6, lambda: capture(6, 0, lambda r: [r, r] if ike(r) else [r])),
    ('a lost piece in a later send', 3, lambda: last_copy(3, lambda r: [])),
    ('a doubled piece in a later send', 3, lambda: last_copy(3, lambda r: [r, r])),
    ('more requests that only read', 3, lambda: [logged_request(3, f, r, s) for f in (GATEWAY_LOG, PEER_LOG) for s in (True, False) for r in ('stats', 'list-sas')]),
]

def last_copy(n, change, number=5):
    data = get(n, '0.pcap')
    found = records(data)
    at = [i for i, r in enumerate(found) if piece(r) == number][-1]
    put(n, '0.pcap', data[:24] + b''.join(found[:at] + change(found[at]) + found[at + 1:]))

REASONS = [  # what the peer log says, and whether a person has to read it. The verdict on the attempt does not change
    ('unchanged', lambda: None, NO_REASON),
    ('refusal by the other end because of size', lambda: peer_says(3, 'peer rejected IKE_AUTH request, message too large'), TO_READ),
    ('own limit while preparing the request', lambda: peer_says(3, 'local IKE_AUTH size limit exceeded while preparing request to remote'), TO_READ),
    ('own max_packet', lambda: peer_says(3, 'own max_packet is 10000'), TO_READ),
    ('size word before the split', lambda: peer_says(3, 'message too large', 'initiating IKE_SA'), TO_READ),
    ('unknown line after the split', lambda: peer_says(3, 'something new'), TO_READ),
]

def cas_of(n, name):
    return re.findall(r'-----BEGIN.*?END CERTIFICATE-----\n', analyse.sections(get(n, name).decode())['cas'], re.S)

def one_ca_less(n, name):
    set_section(n, name, 'cas', ''.join(cas_of(n, name)[1:]))

def one_ca_twice(n, name):
    set_section(n, name, 'cas', ''.join(cas_of(n, name) + cas_of(n, name)[:1]))

def shift(n, name, old, new):
    put(n, name, re.sub(old, new, get(n, name)))

UNFAIR = [  # what must make the six attempts of a pass incomparable
    ('another peer certificate in attempt 4', lambda: shift(4, 'before.own.txt', rb'^sha256=.*', b'sha256=' + b'0' * 64), 'the peer certificate differs'),
    ('another peer certificate in attempt 5', lambda: shift(5, 'before.own.txt', rb'^sha256=.*', b'sha256=' + b'0' * 64), 'the peer certificate differs'),
    ('another intermediate in attempt 6', lambda: shift(6, 'before.peer.txt', rb'[0-9a-f]{64} new-inter', b'0' * 64 + b' new-inter'), 'the intermediate differs'),
    ('another public key in attempt 2', lambda: shift(2, 'before.own.txt', rb'public-key-sha256=.*', b'public-key-sha256=' + b'0' * 64), 'the new public key differs'),
    ('another root at the gateway in attempt 6', lambda: [shift(6, f'{m}.gw.txt', rb'[0-9a-f]{64} new-root', b'0' * 64 + b' new-root') for m in ('before', '0')], 'a root at the gateway differs'),
    ('the intermediate installed at the gateway in every attempt', lambda: [shift(n, f'{m}.gw.txt', rb'=== cafiles\n', b'=== cafiles\n' + b'1' * 64 + b' new-inter.crt\n') for n in EXPECTED for m in ('before', '0')], 'exactly the two roots'),
    ('an intermediate left over at the gateway', lambda: take_section(6, '0.gw.txt', 5, 'before.gw.txt', 'cas'), 'exactly the two roots loaded before attempt 5'),
    ('another learned CA at the gateway', lambda: take_section(1, '0.gw.txt', 6, '0.gw.txt', 'cas'), 'does not have the two roots loaded after attempt 6'),
    ('a root gone from the gateway after attempt 2', lambda: one_ca_less(2, '0.gw.txt'), 'does not have the two roots loaded after attempt 2'),
    ('a root gone from the gateway after attempt 3', lambda: one_ca_less(3, '0.gw.txt'), 'does not have the two roots loaded after attempt 3'),
    ('a root listed twice at the gateway after attempt 2', lambda: one_ca_twice(2, '0.gw.txt'), 'does not have the two roots loaded after attempt 2'),
    ('the size limit raised in attempt 2', lambda: [edit(2, f'{w}.gw.settings', 'charon {\n', 'charon {\n  max_packet = 20000\n') for w in ('before', 'after')], 'another size limit'),
    ('settings changed during attempt 2', lambda: edit(2, 'after.gw.settings', 'cfg = 2', 'cfg = 1'), 'settings changed'),
    ('configuration changed during attempt 2', lambda: edit(2, 'after.gw.conf', 'send_cert = always', 'send_cert = never'), 'the gw configuration differs'),
    ('the installed CAs changed during attempt 2', lambda: shift(2, '0.peer.txt', rb'[0-9a-f]{64} gateway-ca', b'0' * 64 + b' gateway-ca'), 'installed CA certificates at the peer changed'),
    ('the loaded connection changed at the gateway in attempt 2', lambda: edit(2, '0.gw.txt', 'rekey_time=14400', 'rekey_time=1440'), 'connection loaded at the gw changed during attempt 2'),
    ('the loaded connection changed at the peer in attempt 4', lambda: edit(4, '0.peer.txt', 'rekey_time=14400', 'rekey_time=1440'), 'connection loaded at the peer changed during attempt 4'),
    ('another connection loaded in attempt 2, before and after', lambda: [edit(2, f'{m}.gw.txt', 'rekey_time=14400', 'rekey_time=1440') for m in ('before', '0')], 'the connection loaded at the gw differs'),
    ('no connection loaded in attempt 2', lambda: [set_section(2, f'{m}.gw.txt', 'conns', 'list-conns reply {}\n') for m in ('before', '0')], 'connection loaded at the gw changed during attempt 2'),
    ('another certificate at the peer after attempt 2', lambda: take_section(2, '0.gw.txt', 2, '0.peer.txt', 'certs'), 'the peer has other certificates loaded after attempt 2'),
    ('another certificate at the peer before attempt 2', lambda: take_section(3, 'before.peer.txt', 2, 'before.peer.txt', 'certs'), 'the peer has other certificates loaded before attempt 2'),
    ('other code in attempt 2', lambda: manifest(2, lambda m: m['code'].update({'run.py': '0' * 64})), 'the code differs'),
    ('the gateway lost its own certificate in attempt 2', lambda: take_section(2, '0.gw.txt', 2, '0.gw.txt', 'certs') or set_section(2, '0.gw.txt', 'certs', analyse.sections(get(2, '0.gw.txt').decode())['cas']), 'lost its certificate'),
    ('another CA of the gateway at the peer', lambda: shift(3, 'before.peer.txt', rb'[0-9a-f]{64} gateway-ca', b'0' * 64 + b' gateway-ca'), 'the CA of the gateway differs'),
    ('another gateway certificate', lambda: take_section(1, 'before.peer.txt', 4, 'before.gw.txt', 'certs'), 'gateway'),
    ('another image', lambda: manifest(4, lambda m: m.update(image='sha256:' + '0' * 64)), 'the image differs'),
    ('another plugin', lambda: edit(4, GATEWAY_LOG, 'loaded plugins: charon', 'loaded plugins: charon ml'), 'list of plugins at the gw differs'),
    ('another connection setting', lambda: edit(6, 'before.peer.conf', 'send_cert = always', 'send_cert = never'), 'the peer configuration differs'),
    ('another setting next to the limit', lambda: [edit(6, f'{w}.gw.settings', '  max_packet = 20000\n', '  max_packet = 20000\n  fragment_size = 0\n') for w in ('before', 'after')], 'the gw settings differs'),
    ('a record missing', lambda: os.remove(path(2, 'before.own.txt')), 'is missing'),
]


def fresh():
    shutil.rmtree(ROOT, ignore_errors=True)
    os.makedirs(ROOT)
    shutil.copytree(os.path.join(SOURCE, 'p1'), os.path.join(ROOT, 'p1'))
    for n in EXPECTED:
        m = json.loads(get(n, 'manifest.json'))
        put(n, 'manifest.json', json.dumps(dict(m, code=RUN['code'])).encode())

def judged(n):
    return analyse.judge(Attempt(path(n), n, 1, RUN))

def check(ok, text):
    print(('ok      ' if ok else 'FAILED  ') + text)
    if not ok:
        failures.append(text)


try:
    fresh()
    SPI5 = spi(5, '0', 'ispi', True)
    for n, verdict in EXPECTED.items():
        r = judged(n)
        check(r['verdict'] == verdict, f'unchanged attempt {n}: {r["verdict"]} {r["reason"]}')
    for text, n, make, reason in WRONG:
        fresh()
        make()
        if os.path.exists(path(n, 'manifest.json')):
            manifest(n)
        r = judged(n)
        check(r['verdict'] == UNRESOLVED and reason in r['reason'], f'wrong: {text}. {r["verdict"]}: {r["reason"]}')
    fresh()
    edit(5, '0.ping', '5 received', '4 received')
    r = judged(5)
    check('does not match its hash' in r['reason'], f'wrong: record changed after its hash. {r["reason"]}')
    # a sweep: no attempt keeps its verdict if any one of its records is empty, cut in half or replaced by an error message
    swept, kept = 0, []
    fresh()
    for n in EXPECTED:
        for name in sorted(os.listdir(path(n))):
            if name == 'manifest.json':
                continue
            whole_record = get(n, name)
            for how, broken in (('empty', b''), ('cut in half', whole_record[:len(whole_record) // 2]), ('an error', b'Error: Operation not permitted\n')):
                if broken == whole_record:
                    continue
                put(n, name, broken)
                manifest(n)
                swept += 1
                if judged(n)['verdict'] != UNRESOLVED:
                    kept.append(f'attempt {n}, {name}, {how}')
            put(n, name, whole_record)
        manifest(n)
    check(not kept, f'sweep: {swept} broken records. Verdict kept by: {kept}')
    for text, n, make in CORRECT:
        fresh()
        make()
        manifest(n)
        r = judged(n)
        check(r['verdict'] == EXPECTED[n], f'correct: {text}, attempt {n}. {r["verdict"]} {r["reason"]}')
    for text, make, wanted in REASONS:
        fresh()
        make()
        manifest(3)
        r = judged(3)
        check((r['verdict'], r['peer_reason'], bool(r['to_read'])) == (TOO_LARGE, wanted, wanted == TO_READ), f'peer log: {text}. {r["peer_reason"]} {r["reason"]}')
    def comparison():
        return analyse.fair({n: Attempt(path(n), n, 1, RUN) for n in EXPECTED})
    fresh()
    check(comparison() == '', f'comparison: unchanged is fair {comparison()}')
    for text, make, reason in UNFAIR:
        fresh()
        make()
        check(reason in comparison(), f'comparison: {text}. {comparison()}')

    # whole runs: the one recorded pass is copied and relabelled as three passes with their own tags and sessions
    def three_passes():
        fresh()
        for p in (2, 3):
            shutil.copytree(os.path.join(ROOT, 'p1'), os.path.join(ROOT, f'p{p}'))
            for n in EXPECTED:
                folder = os.path.join(ROOT, f'p{p}', f'a{n}')
                with open(os.path.join(folder, 'manifest.json')) as f:
                    m = json.load(f)
                old, new = m['tag'], f'p{p}a{n}-{int(m["tag"][5:], 16) ^ p:08x}'
                spis = {x['ispi'] for s in m['steps'] for x in analyse.ike_messages(Attempt(folder, n, p, RUN).capture(s['step']))}
                for name in os.listdir(folder):
                    with open(os.path.join(folder, name), 'rb') as f:
                        data = f.read()
                    data = data.replace(old.encode(), new.encode())
                    for s in spis:
                        t = f'{int(s, 16) ^ p:016x}'
                        data = data.replace(s.encode(), t.encode()).replace(bytes.fromhex(s), bytes.fromhex(t))
                    with open(os.path.join(folder, name), 'wb') as f:
                        f.write(data)
                with open(os.path.join(folder, 'manifest.json')) as f:
                    m = json.load(f)
                m['pass'] = p
                m['records'] = {name: sha256(open(os.path.join(folder, name), 'rb').read()) for name in os.listdir(folder) if name != 'manifest.json'}
                with open(os.path.join(folder, 'manifest.json'), 'w') as f:
                    json.dump(m, f)
        with open(os.path.join(ROOT, 'run.json'), 'w') as f:
            json.dump(RUN, f)

    def whole(change=None, after_seal=None):
        three_passes()
        if change:
            change()
        if os.path.exists(os.path.join(ROOT, 'SHA256SUMS')):
            os.remove(os.path.join(ROOT, 'SHA256SUMS'))
        seal(ROOT)
        if after_seal:
            after_seal()
        return analyse.analyse(ROOT)

    r = whole()
    check(set(r['answers'].values()) == {'Yes'} and 'TEST ONLY' in analyse.report(r), f'three agreeing passes: {r["answers"]}')
    r = whole(lambda: relabel(3, 4))
    check(all(r['passes'][1][n]['verdict'] == UNRESOLVED and 'shares' in r['passes'][1][n]['reason'] for n in (3, 4)),
          f'wrong: attempt 3 relabelled as attempt 4. {r["passes"][1][4]["reason"]}')
    def reuse(damage):
        """Attempt 2 reuses the session of attempt 1. Only what `damage` leaves of its capture still shows it."""
        old, new = spi(2, '0', 'ispi', True), spi(1, '0', 'ispi', True)
        put(2, '0.pcap', get(2, '0.pcap').replace(bytes.fromhex(old), bytes.fromhex(new)))
        damage()
        manifest(2)
    def short_first():
        """The first frame is shorter than it was on the wire. All later frames are whole."""
        data = get(2, '0.pcap')
        found = records(data)
        kept = 40
        found[0] = found[0][:8] + struct.pack('<II', kept, len(found[0]) - 16) + found[0][16:16 + kept]
        put(2, '0.pcap', data[:24] + b''.join(found))
    def only_part():
        data = get(2, '0.pcap')
        found = records(data)
        first = next(i for i, r in enumerate(found) if ike(r))
        put(2, '0.pcap.part', data[:24] + b''.join(found[:first + 1]) + found[first + 1][:20])
        os.remove(path(2, '0.pcap'))
    def broken_header():
        put(2, '0.pcap', b'?' * 24 + get(2, '0.pcap')[24:])
    for text, damage in (('tail cut off', lambda: put(2, '0.pcap', get(2, '0.pcap')[:-30])), ('short first frame', short_first),
                         ('only a .part file is left', only_part), ('header not readable', broken_header),
                         ('capture under another name', lambda: os.rename(path(2, '0.pcap'), path(2, 'other')))):
        r = whole(lambda: reuse(damage))
        check(all('shares' in r['passes'][1][k]['reason'] for k in (1, 2)) and r['answers'] == {1: UNRESOLVED, 2: 'Yes', 3: 'Yes'} and not r['to_review'], f'wrong: session reused, {text}. {r["passes"][1][1]["reason"]} {r["answers"]}')

    def everywhere(n, old, new):
        """Changes an IKE identifier in all records of an attempt, in the capture and in the listings."""
        for name in os.listdir(path(n, '.')):
            put(n, name, get(n, name).replace(bytes.fromhex(old), bytes.fromhex(new)).replace(old.encode(), new.encode()))
        manifest(n)
    def lines(r):
        return analyse.report(r).count('TO REVIEW:')
    # the same value in two different fields is not a shared session
    for text, n, role, value in (('an unrelated value', 2, 'rspi', lambda: 'a1b2c3d4e5f60718'),
                                 ("attempt 1's initiator identifier", 2, 'rspi', lambda: spi(1, '0', 'ispi', True)),
                                 ("attempt 6's initiator identifier", 1, 'rspi', lambda: spi(6, '0', 'ispi', True)),
                                 ("attempt 1's responder identifier", 2, 'ispi', lambda: spi(1, '0', 'rspi', True))):
        r = whole(lambda: everywhere(n, spi(n, '0', role, True), value()))
        check(set(r['answers'].values()) == {'Yes'} and not r['to_review'] and not any(v['reason'] for v in r['passes'][1].values()),
              f'attempt {n} has {text} as its {role}: nothing is shared. {r["answers"]}')
    r = whole(lambda: everywhere(2, spi(2, '0', 'rspi', True), spi(1, '0', 'rspi', True)))
    check(set(r['answers'].values()) == {'Yes'} and not r['to_review'], f'two attempts with the same responder identifier: the plan does not object. {r["answers"]}')
    r = whole(lambda: everywhere(2, spi(2, '0', 'ispi', True), spi(1, '0', 'ispi', True)))
    check(all('shares' in r['passes'][1][k]['reason'] for k in (1, 2)), 'wrong: session reused in all records, undamaged')

    def left_over(content):
        """Attempt 2 also keeps an unfinished file with this content."""
        return lambda: [put(2, '0.pcap.part', content()), manifest(2)]
    def message(role):
        """A capture that breaks off after its first IKE message, with attempt 1's identifier in one field of that message."""
        data = get(2, '0.pcap')
        first = next(r for r in records(data) if ike(r))
        at = ike(first) + {'ispi': 0, 'rspi': 8}[role]
        return data[:24] + first[:at] + bytes.fromhex(spi(1, '0', 'ispi', True)) + first[at + 8:]
    def broken_off():
        """The same, but it breaks off inside the IKE header."""
        data = message('ispi')
        return data[:24 + ike(data[24:]) + 12]
    def other_length():
        """The same, but one length in front of the IKE header is wrong."""
        data = bytearray(message('ispi'))
        data[24 + 16 + 14 + 3] ^= 1
        return bytes(data)
    r = whole(left_over(lambda: message('rspi')))
    check(r['passes'][1][1]['verdict'] == CONNECTED and not r['to_review'], f'unfinished capture, value in the responder field: nothing is shared. {r["passes"][1][1]}')
    r = whole(left_over(lambda: message('ispi')))
    check('shares' in r['passes'][1][1]['reason'] and not r['to_review'], f'wrong: unfinished capture, value in the initiator field. {r["passes"][1][1]["reason"]}')
    for text, content in (('the header is cut off', broken_off), ('the lengths disagree', other_length),
                          ('bytes only', lambda: b'??' + bytes.fromhex(spi(1, '0', 'ispi', True))),
                          ('text without a label', lambda: spi(1, '0', 'ispi', True).encode())):
        r = whole(left_over(content))
        said = r['to_review']
        check(r['passes'][1][1]['verdict'] == CONNECTED and 'shares' not in r['passes'][1][2]['reason'] and len(said) == lines(r) == 1
              and (said[0]['attempt'], said[0]['file'], said[0]['initiator_in']) == (2, '0.pcap.part', ['p1a1'])
              and 'count only after the reviewer' in analyse.report(r), f'to review: {text}. {said}')

    # IPv4 headers with options, and packets shorter than what follows them in the file
    def with_options(record, size=8):
        """The same record, with do-nothing options in its IPv4 header."""
        f = record[16:]
        if f[12:14] != b'\x08\0':
            return record
        f = f[:14] + bytes([f[14] + size // 4]) + f[15:16] + struct.pack('>H', len(f) - 14 + size) + f[18:34] + b'\x01' * size + f[34:]
        return record[:8] + struct.pack('<II', len(f), len(f)) + f
    def options_in(*attempts):
        for n in attempts:
            capture(n, 0, lambda r: [with_options(r)])
            manifest(n)
    def same_session(n, other):
        everywhere(n, spi_seen(n), spi_seen(other))
    def spi_seen(n):
        """The initiator's identifier in the capture. A failed attempt has no listing of it."""
        return next(r[ike(r):][:8] for r in records(get(n, '0.pcap')) if ike(r)).hex()
    r = whole(lambda: options_in(3, 4))
    check(set(r['answers'].values()) == {'Yes'} and not r['to_review'], f'IPv4 options in attempts 3 and 4: nothing is shared. {r["answers"]}')
    r = whole(lambda: [same_session(4, 3), options_in(3, 4)])
    check(all('shares' in r['passes'][1][k]['reason'] for k in (3, 4)) and set(r['answers'].values()) == {UNRESOLVED}, f'wrong: session reused, IPv4 options in both. {r["passes"][1][3]["reason"]}')
    r = whole(lambda: [same_session(4, 3), options_in(4)])
    check(all('shares' in r['passes'][1][k]['reason'] for k in (3, 4)), f'wrong: session reused, IPv4 options in one. {r["passes"][1][3]["reason"]}')
    for size in (4, 40):
        r = whole(left_over(lambda: b'?' * 24 + with_options(message('ispi')[24:], size)))
        check('shares' in r['passes'][1][1]['reason'] and not r['to_review'], f'wrong: session reused, {size} bytes of IPv4 options in an unfinished capture. {r["passes"][1][1]["reason"]}')

    def stated(udp, ip=None, kept=None, ike_says=None):
        """One IKE message whose packet states another UDP length, and another IP length or record size if given. All its bytes stay in the file."""
        def content():
            data = message('ispi')
            r = data[24:]
            f, at = bytearray(r[16:]), ike(r) - 16
            f[38:40] = struct.pack('>H', udp)
            f[16:18] = struct.pack('>H', ip or udp + 20)
            f[at + 24:at + 28] = struct.pack('>I', udp - (at - 34) if ike_says is None else ike_says)
            return data[:24] + r[:8] + struct.pack('<II', kept or len(f), max(len(f), kept or 0)) + bytes(f)
        return content
    for text, content in (('a UDP payload of 16 bytes', stated(8 + 16)), ('a UDP payload of 16 bytes, and the record ends there', stated(8 + 16, kept=42 + 16)),
                          ('a UDP payload one byte too short for the header', stated(8 + 27)), ('an IP packet shorter than its UDP packet', stated(8 + 100, ip=28 + 16)),
                          ('a record that ends one byte before the IKE header does', stated(8 + 100, kept=42 + 27)), ('an IKE length of 28 in a longer packet', stated(8 + 100, ike_says=28))):
        r = whole(left_over(content))
        said = r['to_review']
        check(r['passes'][1][1]['verdict'] == CONNECTED and 'shares' not in r['passes'][1][2]['reason'] and len(said) == lines(r) == 1, f'to review: {text}. {said}')
    r = whole(left_over(stated(8 + 100, kept=42 + 28)))
    check('shares' in r['passes'][1][1]['reason'] and not r['to_review'], f'wrong: session reused, and the record ends exactly after the IKE header. {r["passes"][1][1]["reason"]}')
    r = whole(lambda: [everywhere(2, spi(2, '0', 'ispi', True), spi(1, '0', 'ispi', True)), capture(2, 0, lambda x: [x[:16 + 38] + struct.pack('>H', 9) + x[16 + 40:]] if ike(x) else [x]), manifest(2)])
    check(r['passes'][1][2]['verdict'] == UNRESOLVED and 'shares' in r['passes'][1][1]['reason'], f'wrong: UDP lengths broken, session reused in the listings. {r["passes"][1][1]["reason"]}')

    # what the verdicts accept as an IKE message and what the comparison finds must be the same, for thousands of damaged frames
    chance, agree, accepted = random.Random(2), True, 0
    samples = [x for n in (1, 2, 3, 6) for x in records(get(n, '0.pcap'))[:40]]
    for _ in range(20000):
        x = chance.choice(samples)
        if chance.random() < 0.3:
            x = with_options(x, chance.choice((4, 8, 20, 40)))
        f = bytearray(x[16:])
        for _ in range(chance.randrange(3)):
            at = chance.randrange(min(len(f), 90))
            f[at] = chance.choice((0, 1, f[at] ^ 1 << chance.randrange(8), chance.randrange(256)))
        if chance.random() < 0.2:
            f = f[:chance.randrange(len(f))]
        data = get(1, '0.pcap')[:24] + x[:8] + struct.pack('<II', len(f), len(f)) + bytes(f)
        try:
            by_verdict = [16 + 24 + p['start'] + analyse.ike_start(p) for p in analyse.frames(data) if analyse.ike_start(p) is not None]
        except analyse.Unresolved:
            by_verdict = None
        by_scan = analyse.ike_headers(data)
        accepted += bool(by_verdict)
        agree = agree and (by_verdict is None or by_verdict == by_scan)
    check(agree and accepted > 3000, f'20000 damaged frames: the comparison finds every IKE message that a verdict accepts ({accepted})')

    check(lines(whole()) == 0 and 'count only after' not in analyse.report(whole()), 'the unchanged records have nothing to review')
    for n in range(1, 7):          # both readers of a capture must find the same messages
        data = get(n, '0.pcap')
        strict = {analyse.ike_bytes(p)[:8] for p in analyse.frames(data) if analyse.ike_bytes(p)}
        check(strict == {data[at:at + 8] for at in analyse.ike_headers(data)}
              and sum(analyse.ike_bytes(p) is not None for p in analyse.frames(data)) == len(analyse.ike_headers(data)), f'attempt {n}: every IKE header is found')

    r = whole(lambda: [edit(2, '0.gw.txt', 'rekey_time=14400', 'rekey_time=1440'), manifest(2)])
    check(set(r['answers'].values()) == {UNRESOLVED}, f'wrong: the loaded connection changed in attempt 2, which decides no question. {r["comparison"][1]}')
    r = whole(lambda: [one_ca_less(2, '0.gw.txt'), manifest(2)])
    check(set(r['answers'].values()) == {UNRESOLVED}, f'wrong: a root disappeared in attempt 2, which decides no question. {r["comparison"][1]}')
    r = whole(lambda: [peer_says(3, 'local IKE_AUTH size limit exceeded while preparing request to remote'), manifest(3)])
    check(r['answers'] == {1: 'Yes', 2: 'Yes', 3: UNRESOLVED} and 'stays open' in analyse.report(r), f'one line to read in one pass: {r["answers"]}')
    r = whole(lambda: shutil.rmtree(path(2)))
    check(set(r['answers'].values()) == {UNRESOLVED} and r['comparison'][1], f'one attempt missing in one pass: {r["answers"]}')
    r = whole(lambda: [edit(2, '0.ping', '5 received', '4 received'), manifest(2)])
    check(r['passes'][1][2]['verdict'] == UNRESOLVED and set(r['answers'].values()) == {'Yes'}, 'attempt 2 decides no question')
    r = whole(after_seal=lambda: put(1, '0.cmd', b'changed'))
    check(set(r['answers'].values()) == {UNRESOLVED}, 'wrong: record changed after the seal')
    r = whole(after_seal=lambda: put(1, 'extra.txt', b'added'))
    check(set(r['answers'].values()) == {UNRESOLVED}, 'wrong: record added after the seal')

    def rewrite(name, change):
        with open(os.path.join(ROOT, name)) as f:
            text = f.read()
        with open(os.path.join(ROOT, name), 'w') as f:
            f.write(change(text))
    def all_unresolved(text, change=None, after_seal=None, reason=''):
        r = whole(change, after_seal)
        why = r['passes'][1][1]['reason']
        check(set(r['answers'].values()) == {UNRESOLVED} and {v['verdict'] for p in r['passes'].values() for v in p.values()} == {UNRESOLVED} and reason in why, f'wrong: {text}. {why}')
    all_unresolved('seal that is not text the program knows', after_seal=lambda: rewrite('SHA256SUMS', lambda t: 'not a seal\n' + t), reason='cannot be read')
    all_unresolved('seal with a short hash', after_seal=lambda: rewrite('SHA256SUMS', lambda t: t[1:]), reason='cannot be read')
    all_unresolved('seal that lists a record twice', after_seal=lambda: rewrite('SHA256SUMS', lambda t: t + t.splitlines()[0] + '\n'), reason='twice')
    all_unresolved('empty seal', after_seal=lambda: rewrite('SHA256SUMS', lambda t: ''), reason='exactly the records')
    all_unresolved('seal that is not even text', after_seal=lambda: open(os.path.join(ROOT, 'SHA256SUMS'), 'wb').write(b'\xff\xfe\0'), reason='seal')
    all_unresolved('seal missing', after_seal=lambda: os.remove(os.path.join(ROOT, 'SHA256SUMS')), reason='seal')
    all_unresolved('run.json that cannot be read', lambda: rewrite('run.json', lambda t: t[:50]), reason='run.json cannot be used')
    all_unresolved('run.json missing', lambda: os.remove(os.path.join(ROOT, 'run.json')), reason='run.json cannot be used')
    def run_json(**changes):
        return lambda: rewrite('run.json', lambda t: json.dumps(dict(json.loads(t), **changes)))
    all_unresolved('run.json of another run', run_json(run='openlab2-20260101T000000Z'), reason='another run')
    all_unresolved('formal run without an approved revision', run_json(test_only=False), reason='no approved revision')
    all_unresolved('formal run on an image that did not pass the preflight', run_json(test_only=False, revision='0' * 40), reason='did not pass the preflight')
    all_unresolved('run made with another run.py', run_json(code=dict(RUN['code'], **{'run.py': '0' * 64})), reason='another run.py')
    r = whole(lambda: [run_json(code=dict(RUN['code'], **{'analyse.py': '0' * 64}))()] + [
        rewrite(f'p{p}/a{n}/manifest.json', lambda t: json.dumps(dict(json.loads(t), code=dict(RUN['code'], **{'analyse.py': '0' * 64})))) for p in (1, 2, 3) for n in EXPECTED])
    check(not r['approved_analysis'] and 'NOTE: analyse.py is not the version' in analyse.report(r), 'a later change to analyse.py is reported')

    base = {n: dict(verdict=v, peer_reason=NO_REASON if v == TOO_LARGE else None) for n, v in EXPECTED.items()}
    def with_(unfair='', reasons=(NO_REASON, NO_REASON), **changes):
        v = {n: dict(x) for n, x in base.items()}
        v[3]['peer_reason'], v[4]['peer_reason'] = reasons
        for key, verdict in changes.items():
            v[int(key[1:])]['verdict'] = verdict
        return tuple(analyse.answers(v, unfair).values())
    U = UNRESOLVED
    check(with_() == ('Yes', 'Yes', 'Yes'), 'answers: everything as expected')
    check(with_('something differs') == (U, U, U), 'answers: the comparison is not fair')
    check(with_(a3=CONNECTED) == ('No', U, U), 'answers: attempt 3 connects')
    check(with_(a3=CONNECTED, a4=CONNECTED) == ('No', U, U), 'answers: attempts 3 and 4 connect')
    check(with_(a4=CONNECTED) == ('Yes', 'No', U), 'answers: attempt 4 connects')
    check(with_(a1=U) == (U, 'Yes', 'Yes'), 'answers: attempt 1 is unresolved')
    check(with_(a2=TOO_LARGE) == with_(a2=U) == ('Yes', 'Yes', 'Yes'), 'answers: attempt 2 decides nothing')
    check(with_(a5=U) == ('Yes', U, 'Yes') and with_(a5=TOO_LARGE) == ('Yes', U, 'Yes'), 'answers: attempt 5 does not connect')
    check(with_(a6=TOO_LARGE) == (U, U, 'Yes'), 'answers: attempt 6 does not connect')
    check(with_(reasons=(TO_READ, NO_REASON))[2] == with_(reasons=(NO_REASON, TO_READ))[2] == with_(reasons=(TO_READ, TO_READ))[2] == U, 'answers: a peer log has a line to read')
finally:
    shutil.rmtree(work, ignore_errors=True)
print(f'{len(WRONG)} wrong records, {len(UNFAIR)} unfair comparisons, {len(CORRECT)} harmless changes, {len(REASONS)} peer logs, {len(failures)} failures')
sys.exit(1 if failures else 0)
