#!/usr/bin/env python3
"""Judges the records of a lab run by the appendix of the published test plan, "Exact verdict definitions".

The appendix keeps parts of Lab 1's appendix. A comment such as "Lab 1 C" points there, and "C" to this lab's own plan.

Usage: python3 analyse.py runs/RUN-ID
It reads only the records, needs no Docker and uses only Python's standard library. It writes RUN-ID-verdicts.json and
RUN-ID-verdicts.txt next to the run folder, never inside it. Letters in the comments are the sections of the appendix.
"""
import base64, calendar, collections, hashlib, json, os, re, struct, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
QUALIFIED_IMAGE = 'sha256:7d9d0c24a36c9233e88b2e43257f8b06ab44dd411191daf7a92737a9eccddb3f'   # it passed the tool check
WAIT = 20                                                     # seconds, for a capture to start and for sessions to settle
INITIATE_LIMIT = 200                                          # seconds. The peer needs about 165 to give up
DEFAULT_LIMIT, RAISED = 10000, 20000                          # charon.max_packet
GATEWAY, PEER = '10.77.0.11', '10.77.0.12'                    # container addresses
GATEWAY_SERVICE, PEER_SERVICE = '10.77.1.1', '10.77.2.1'      # the two service addresses
GATEWAY_NAME, PEER_NAME = 'gateway.lab.invalid', 'peer.lab.invalid'
ENDS = ('gw', 'peer')
ROOTS = ['new-root', 'old-root']                              # installed at the gateway, always
CHAINS = {'old': dict(root='old-root', issuer='old-inter', key='old', algorithm='id-ecPublicKey', signature='ECDSA_WITH_SHA256_DER'),
          'direct': dict(root='new-root', issuer='new-root', key='new', algorithm='ML-DSA-65', signature='ML_DSA_65'),
          'new': dict(root='new-root', issuer='new-inter', key='new', algorithm='ML-DSA-65', signature='ML_DSA_65')}
# attempt: (chain the peer shows, size limit at the gateway, size limit at the peer)
PLAN = {1: ('old', 'default', 'default'), 2: ('direct', 'default', 'default'), 3: ('new', 'default', 'default'),
        4: ('new', 'default', str(RAISED)), 5: ('old', str(RAISED), 'default'), 6: ('new', str(RAISED), 'default')}
CONNECTED, TOO_LARGE, UNRESOLVED = 'Connected', 'Failed on size', 'Unresolved'
NO_REASON, TO_READ = 'no reason', 'lines for the reviewer to read'      # what the peer's log says, for question 3
# What the one step asks strongSwan to do, at the peer. {tag} is the attempt's tag
INITIATE = ['--initiate', '--child', '{tag}', '--timeout', str(INITIATE_LIMIT)]
# One `--load-all --clear`, as strongSwan's own log counts it. `load-cert` is one for each certificate file.
# Any request that is not in READING counts
LOAD = {'clear-creds': 1, 'get-keys': 1, 'get-shared': 1, 'load-key': 1, 'get-authorities': 1, 'get-pools': 1, 'get-conns': 1, 'load-conn': 1}
READING = {'stats', 'list-sas', 'list-certs', 'list-conns'}
SIZE_LINE = f'fragmented IKE message exceeds the maximum packet size of {DEFAULT_LIMIT} bytes'
SIZE_WORDS = r'maximum packet size|max_packet|too large|too big|exceed|size limit|oversize'
EXCHANGE = {34: 'IKE_SA_INIT', 35: 'IKE_AUTH', 36: 'CREATE_CHILD_SA', 37: 'INFORMATIONAL'}


class Unresolved(Exception):
    """A condition of the appendix does not hold, or cannot be read."""


def need(condition, why):
    if not condition:
        raise Unresolved(why)


# ---- reading single records ----

def sections(text):
    """Splits the output of `lab-node.sh read` or `quick` into its parts. The last line proves that every command before it succeeded."""
    parts, name = {}, None
    need(text.endswith('=== end\n'), 'a listing was not completed')
    for line in text[:-len('=== end\n')].splitlines(True):
        if line.startswith('=== '):
            name = line[4:].strip()
            need(name not in parts, f'a listing holds {name} twice')
            parts[name] = ''
        else:
            need(name is not None, 'a listing does not start with a section')
            parts[name] += line
    return parts


def replied(raw, kind):
    """The events of a raw listing. strongSwan ends every successful one, empty or not, with exactly this reply."""
    lines = raw.splitlines()
    need(lines and lines[-1] == f'{kind}s reply {{}}', f'the {kind} listing has no successful reply')
    need(all(l.startswith(f'{kind} event {{') and l.endswith('}') and l.count('{') == l.count('}') for l in lines[:-1]), f'the {kind} listing has an unknown line')
    return lines[:-1]


def sessions(raw):
    """The IKE sessions in `swanctl --list-sas --raw`, each with its IPsec sessions."""
    found = []
    for line in replied(raw, 'list-sa'):
        head = re.match(r'list-sa event \{(\S+) \{', line)
        need(head, 'a session listing cannot be read')
        ike_part, _, child_part = line.partition(' child-sas {')
        def one(text, key):
            values = re.findall(r'(?<![\w-])%s=(\[[^\]]*\]|[^\s{}]+)' % re.escape(key), text)
            need(len(values) <= 1, f'a session lists {key} twice')
            return values[0] if values else None
        children = [dict(name=one(c, 'name'), state=one(c, 'state'), spi_in=one(c, 'spi-in'), spi_out=one(c, 'spi-out'),
                         packets_in=one(c, 'packets-in'), packets_out=one(c, 'packets-out'),
                         local_ts=one(c, 'local-ts'), remote_ts=one(c, 'remote-ts'))
                    for c in re.findall(r'\S+ \{(name=[^{}]*)\}', child_part)]
        need(len(children) == child_part.count('uniqueid='), 'an IPsec session cannot be read')
        found.append(dict(name=head[1], state=one(ike_part, 'state'), ispi=one(ike_part, 'initiator-spi'),
                          rspi=one(ike_part, 'responder-spi'), children=children))
    return found


def kernel_entries(text, first):
    """The entries of `ip xfrm state` or `ip xfrm policy`. An empty listing has none. Any other text, such as an error, cannot be read."""
    entries = []
    for line in text.splitlines():
        if re.fullmatch(r'src \S+ dst \S+ *', line):
            entries.append([])
        else:
            need(entries and line.startswith('\t'), 'the kernel listing cannot be read')
            entries[-1].append(line)
    need(all(e and re.match(first, e[0]) for e in entries), 'the kernel listing cannot be read')
    return entries


def kernel_spis(state):
    """The IPsec identifiers the Linux kernel holds."""
    return sorted(int(re.match(r'\tproto \S+ spi 0x([0-9a-f]+) ', e[0])[1], 16) for e in kernel_entries(state, r'\tproto \S+ spi 0x[0-9a-f]+ '))


def tunnel_policies(policy):
    """How many IPsec policies the kernel holds. strongSwan's own socket policies are not tunnels."""
    return sum(e[0].startswith('\tdir ') for e in kernel_entries(policy, r'\t(dir|socket) '))


def fingerprints(pem):
    """SHA-256 fingerprints of the certificates in a PEM listing, in order."""
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', pem, re.S)
    need(len(blocks) == pem.count('BEGIN CERTIFICATE'), 'a certificate listing cannot be read')
    return [hashlib.sha256(base64.b64decode(''.join(b.split()))).hexdigest() for b in blocks]


def raw_frames(data):
    """The frames of a capture with their times, one by one. It raises when it reaches a part that is cut off."""
    need(len(data) >= 24, 'a capture is empty')
    order = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>'}.get(data[:4])
    need(order and struct.unpack(order + 'I', data[20:24])[0] == 1, 'a capture has an unknown format')
    at = 24
    while at < len(data):
        need(at + 16 <= len(data), 'a capture is cut off')
        seconds, part, kept, full = struct.unpack(order + 'IIII', data[at:at + 16])
        frame = data[at + 16:at + 16 + kept]
        need(len(frame) == kept == full, 'a capture is cut off')
        at += 16 + kept
        yield seconds + part / 1e6, frame


def ip_packet(when, frame, whole=True):
    """The IPv4 packet in a frame, or None. Other frames, such as ARP, play no part in the rules.

    `body` never reaches beyond the packet's own stated length. Verdicts need the whole packet. Without `whole`, its end may be missing."""
    if frame[12:14] != b'\x08\x00':
        return None
    ip = frame[14:]
    need(len(ip) >= 20 and ip[0] >> 4 == 4, 'a capture holds a broken or fragmented packet')
    start, end = (ip[0] & 15) * 4, struct.unpack('>H', ip[2:4])[0]      # the header can hold options
    need(20 <= start <= min(end, len(ip)) and not struct.unpack('>H', ip[6:8])[0] & 0x3fff, 'a capture holds a broken or fragmented packet')
    need(end <= len(ip) or not whole, 'a capture holds a broken or fragmented packet')
    return dict(time=when, protocol=ip[9], src='.'.join(map(str, ip[12:16])), dst='.'.join(map(str, ip[16:20])),
                body=ip[start:end], start=14 + start, length=end - start)


def frames(data):
    """The IPv4 packets of a capture."""
    return [p for p in (ip_packet(when, frame) for when, frame in raw_frames(data)) if p]


def ike_start(p):
    """Where the IKE message starts in the body of a packet, or None if the packet holds something else. Every length in front of it must agree with it.

    This is the only reader of IKE packets. The verdicts and the comparison between attempts both use it."""
    if p['protocol'] != 17:
        return None
    need(len(p['body']) >= 8, 'a UDP packet cannot be read')
    source, target, length = struct.unpack('>HHH', p['body'][:6])
    at = 8
    if 4500 in (source, target):
        if p['body'][8:12] != b'\0\0\0\0':
            return None                                        # a keepalive, or ESP inside UDP
        at = 12
    elif 500 not in (source, target):
        return None
    header = p['body'][at:at + 28]
    need(length == p['length'] and len(header) == 28 and struct.unpack('>I', header[24:])[0] == length - at, 'an IKE message cannot be read')
    need({p['src'], p['dst']} == {GATEWAY, PEER}, 'an IKE message has another address')
    return at


def ike_bytes(p):
    """The IKE message in a packet, or None if it holds something else."""
    at = ike_start(p)
    return None if at is None else p['body'][at:]


def ike_headers(data):
    """A, for the comparison between attempts: where complete IKE headers start in any file, however damaged the file is elsewhere.

    It looks for the header of a capture record with an IPv4 frame behind it. The IKE header must lie inside what that record kept."""
    found = []
    for m in re.finditer(rb'(?=\x08\x00[\x45-\x4f])', data):
        frame = m.start() - 12
        if frame < 16:
            continue                                           # no record header fits in front of it
        for order in '<>':
            kept, full = struct.unpack(order + 'II', data[frame - 8:frame])
            if not kept <= full <= 262144:
                continue
            try:
                p = ip_packet(0, data[frame:frame + kept], whole=False)
                at = ike_start(p) if p and p['start'] + p['length'] <= full else None
            except Unresolved:
                continue
            if at is not None:
                found.append(frame + p['start'] + at)
                break
    return found


def ike_messages(packets):
    """B, point 1: the IKE messages in a capture, each either whole or in pieces. Identical repeats are one."""
    seen = {}
    for p in packets:
        data = ike_bytes(p)
        if data is None:
            continue
        kind = 'response' if data[19] & 0x20 else 'request'
        identity = (data[:8].hex(), data[8:16].hex(), EXCHANGE.get(data[18], str(data[18])),
                    struct.unpack('>I', data[20:24])[0], kind, 'gw' if p['src'] == GATEWAY else 'peer')
        piece, total = (1, None)                               # None: the message is whole
        if data[16] == 53:                                     # an encrypted fragment (RFC 7383): number and total follow its header
            need(len(data) >= 36, 'an IKE message cannot be read')
            piece, total = struct.unpack('>HH', data[32:36])
            need(1 <= piece <= total, 'a piece of an IKE message has an impossible number')
        m = seen.setdefault(identity, dict(total=total, pieces={}, arrivals=[]))
        need(m['total'] == total, 'an IKE message appears in two forms or with two totals')
        need(m['pieces'].setdefault(piece, data) == data, 'two different IKE messages share one identity')
        m['arrivals'].append((p['time'], piece))
    for m in seen.values():
        need(len(m['pieces']) == (m['total'] or 1), 'a piece of an IKE message is missing')
    return [dict(zip(('ispi', 'rspi', 'exchange', 'number', 'kind', 'sender'), identity), total=m['total'], arrivals=m['arrivals'],
                 size=None if m['total'] else len(m['pieces'][1])) for identity, m in seen.items()]


def esp_packets(packets):
    """C: how many different ESP packets each end sent for each IPsec identifier. An identical repeat counts once."""
    seen = {}
    for p in packets:
        if p['protocol'] == 50:
            data = p['body']
        elif p['protocol'] == 17 and 4500 in struct.unpack('>HH', p['body'][:4]) and p['body'][8:12] != b'\0\0\0\0' and len(p['body']) > 16:
            data = p['body'][8:]
        else:
            continue
        need(len(data) >= 8 and {p['src'], p['dst']} == {GATEWAY, PEER}, 'an ESP packet cannot be read')
        key = ('gw' if p['src'] == GATEWAY else 'peer', int.from_bytes(data[:4], 'big'), int.from_bytes(data[4:8], 'big'))
        need(seen.setdefault(key, data) == data, 'two different ESP packets share one number')
    return dict(collections.Counter(key[:2] for key in seen))


def sign_in_exchange(packets):
    """D: the capture of a sign-in shows one IKE_SA_INIT and one IKE_AUTH exchange, both started by the peer. Returns the IKE identifiers."""
    m = [x for x in ike_messages(packets) if x['exchange'] in ('IKE_SA_INIT', 'IKE_AUTH')]
    for exchange, number in (('IKE_SA_INIT', 0), ('IKE_AUTH', 1)):
        found = sorted((x['kind'], x['sender'], x['number']) for x in m if x['exchange'] == exchange)
        need(found == [('request', 'peer', number), ('response', 'gw', number)], f'the capture does not show exactly one {exchange} request and response')
    need([(x['exchange'], x['kind']) for x in m] == [(e, k) for e in ('IKE_SA_INIT', 'IKE_AUTH') for k in ('request', 'response')], 'the sign-in messages are in another order')
    first = m[0]
    rest = {(x['ispi'], x['rspi']) for x in m[1:]}
    need(first['rspi'] == '0' * 16 and len(rest) == 1, 'the sign-in messages are not from one session')
    ids = rest.pop()
    need(ids[0] == first['ispi'] and ids[1] != '0' * 16, 'the sign-in messages are not from one session')
    return ids, m[2]


def rejected_exchange(packets):
    """E, points 4 and 5: one IKE_SA_INIT exchange and one IKE_AUTH request, and nothing else. Returns that request."""
    m = ike_messages(packets)
    found = [(x['exchange'], x['kind'], x['sender'], x['number']) for x in m]
    need(found == [('IKE_SA_INIT', 'request', 'peer', 0), ('IKE_SA_INIT', 'response', 'gw', 0), ('IKE_AUTH', 'request', 'peer', 1)],
         'the capture does not show exactly one IKE_SA_INIT exchange and one IKE_AUTH request')
    need(m[0]['rspi'] == '0' * 16 and len({x['ispi'] for x in m}) == 1 and m[1]['rspi'] == m[2]['rspi'] != '0' * 16, 'the messages are not from one session')
    return m[2]


def requests(log):
    """What strongSwan was asked to do, by its own log, without requests that only read."""
    return {k: n for k, n in collections.Counter(re.findall(r'vici client \d+ requests: ([\w-]+)', '\n'.join(log))).items() if k not in READING}


def named_cas(conns):
    """The CAs a loaded connection names for the other end."""
    named = re.search(r' remote-1 \{[^{}]* cacerts=\[([^\]]*)\]\}', conns)
    need(named, 'the CAs a connection names cannot be read')
    found = re.findall(r'CN=(\S+?)(?= O=|$)', named[1])
    need(len(found) == named[1].count('CN='), 'the CAs a connection names cannot be read')
    return sorted(found)


def marker(packet, text, reply):
    """A: one half of a marker ping."""
    src, dst = (GATEWAY, PEER) if reply else (PEER, GATEWAY)
    return (packet['protocol'] == 1 and packet['body'][:1] == (b'\0' if reply else b'\x08')
            and (packet['src'], packet['dst']) == (src, dst) and text.encode() in packet['body'][8:])


def marked(packets, text):
    """A: the capture begins and ends with the marker ping and its reply."""
    return (len(packets) >= 4 and marker(packets[0], text, False) and marker(packets[1], text, True)
            and marker(packets[-2], text, False) and marker(packets[-1], text, True))


def pings(text):
    """How many of the five test pings came back. Exit code 0 is some replies and 1 is none; anything else is a broken tool."""
    found = re.findall(r'^(\d+) packets transmitted, (\d+) received', text, re.M)
    need(len(found) == 1 and found[0][0] == '5' and text.endswith(f'exit={0 if int(found[0][1]) else 1}\n'), 'the ping output cannot be read')
    return int(found[0][1])


def initiated(text):
    """How the initiate command ended: True, False if strongSwan reported a failure, or not readable if the command itself failed."""
    worked = text.endswith('exit=0\n') and 'initiate completed successfully' in text
    need(worked or text.endswith('exit=1\n') and 'initiate failed: ' in text, 'the initiate command itself failed')
    return worked


def counters(parts):
    child = sessions(parts['sas'])[0]['children'][0]
    need(all(re.fullmatch(r'\d+', child[k] or '') for k in ('packets_in', 'packets_out')), 'the counters cannot be read')
    return int(child['packets_in']), int(child['packets_out'])


def pair_state(gw, peer):
    """C, points 1 to 5: the four identifiers if both ends describe one and the same tunnel."""
    for end, parts in (('the gateway', gw), ('the peer', peer)):
        s = sessions(parts['sas'])
        need(len(s) == 1 and s[0]['state'] == 'ESTABLISHED', f'{end} does not list exactly one established IKE session')
        need(len(s[0]['children']) == 1 and s[0]['children'][0]['state'] == 'INSTALLED', f'{end} does not list exactly one installed IPsec session')
    g, p = sessions(gw['sas'])[0], sessions(peer['sas'])[0]
    gc, pc = g['children'][0], p['children'][0]
    need(all((g['ispi'], g['rspi'], p['ispi'], p['rspi'], gc['spi_in'], gc['spi_out'], pc['spi_in'], pc['spi_out'])), 'an identifier is missing')
    need((g['ispi'], g['rspi']) == (p['ispi'], p['rspi']), 'the IKE identifiers differ between the ends')
    need((gc['spi_in'], gc['spi_out']) == (pc['spi_out'], pc['spi_in']), 'the IPsec identifiers do not match between the ends')
    expected = sorted(int(x, 16) for x in (pc['spi_in'], pc['spi_out']))
    for end, parts in (('gateway', gw), ('peer', peer)):
        need(kernel_spis(parts['state']) == expected, f'the kernel at the {end} does not hold exactly this tunnel')
    mine, theirs = f'[{PEER_SERVICE}/32]', f'[{GATEWAY_SERVICE}/32]'
    need((pc['local_ts'], pc['remote_ts']) == (mine, theirs) == (gc['remote_ts'], gc['local_ts']), 'the tunnel covers other addresses')
    return p['ispi'], p['rspi'], pc['spi_in'], pc['spi_out']


def fresh_tunnel(gw, peer):
    """B, point 2: one tunnel that has not carried anything yet. It only ends the wait."""
    ids = pair_state(gw, peer)
    need(counters(gw) == counters(peer) == (0, 0), 'the counters are not at zero')
    return ids


def nothing(gw, peer):
    """No session of any kind, and no IPsec state in a kernel."""
    need(not sessions(gw['sas']) and not sessions(peer['sas']), 'a session is still listed')
    for end, parts in (('gateway', gw), ('peer', peer)):
        need(not kernel_spis(parts['state']), f'the kernel at the {end} still holds an IPsec state')


# ---- one attempt ----

class Attempt:
    def __init__(self, folder, number, passed, run):
        """`run` is what run.json says about the run: its run ID, image, revision and code hashes."""
        self.folder, self.n, self.passed, self.run = folder, number, passed, run

    def bytes(self, name):
        try:
            with open(os.path.join(self.folder, name), 'rb') as f:
                return f.read()
        except OSError:
            raise Unresolved(f'{name} is missing')

    def text(self, name):
        return self.bytes(name).decode('utf-8', 'replace')

    def listing(self, moment, end):
        parts = sections(self.text(f'{moment}.{end}.txt'))
        need(set(parts) == {'sas', 'state', 'policy', 'conns', 'certs', 'certlist', 'cas', 'cafiles'}, f'{moment}.{end}.txt is not complete')
        return parts

    def both(self, moment):
        return self.listing(moment, 'gw'), self.listing(moment, 'peer')

    def manifest(self):
        try:
            return json.loads(self.text('manifest.json'))
        except ValueError:
            raise Unresolved('manifest.json cannot be read')

    def capture(self, step):
        return frames(self.bytes(f'{step}.pcap'))

    def log(self, end):
        """The lines one end logged from the start of the attempt's one step."""
        return self.text(f'{end}.log').splitlines()[self.manifest()['steps'][0][f'{end}_log_line']:]

    def whole_log(self, end):
        return self.text(f'{end}.log')

    def settled(self):
        """B, point 2: the last reading before the test pings."""
        both = [sections(self.text(f'settled.{end}.txt')) for end in ENDS]
        need(all(set(parts) == {'sas', 'state'} for parts in both), 'the reading before the pings is not complete')
        for parts in both:
            sessions(parts['sas']), kernel_spis(parts['state'])     # it must be readable, whatever it shows
        return both

    def installed(self, moment, end):
        """A, point 2: the installed CA certificate files, as name and fingerprint."""
        found = re.findall(r'^([0-9a-f]{64}) (\S+)\.crt$', self.listing(moment, end)['cafiles'], re.M)
        need(found and len(found) == len(self.listing(moment, end)['cafiles'].splitlines()) == len({n for _, n in found}), 'the installed CA certificates cannot be read')
        return {name: print_ for print_, name in found}

    def loaded_cas(self, moment, end):
        return sorted(fingerprints(self.listing(moment, end)['cas']))


LINE = r'(\S+) (\d+)\[(\w+)\] <(?:([^|>\s]+)\|)?(\d+)> (.*)'          # time, worker thread, group, tag, session number, text


def session_lines(a, end):
    """A, point 4: the lines of the only IKE session in a log, as (seconds, thread, text)."""
    found = [m for m in (re.fullmatch(LINE, l) for l in a.log(end)) if m]
    need(len({m[5] for m in found}) == 1, f'the {end} log does not show exactly one IKE session')
    need(end == 'gw' or {m[4] for m in found} == {a.manifest()['tag']}, 'the peer log has a line without the tag')
    try:
        return [(calendar.timegm(time.strptime(m[1], '%Y-%m-%dT%H:%M:%S')), m[2], m[6]) for m in found]
    except ValueError:
        raise Unresolved(f'a time in the {end} log cannot be read')


def texts(lines):
    return [l[2] for l in lines]


def once(lines, text, what):
    at = [i for i, l in enumerate(lines) if text in l]
    need(len(at) == 1, f'{what}: {len(at)} log lines, not 1')
    return at[0]


def line_once(lines, text):
    """Where the one line that says exactly this is."""
    at = [i for i, l in enumerate(lines) if l == text]
    need(len(at) == 1, f'"{text}": {len(at)} log lines, not 1')
    return at[0]


def owner(a, moment):
    """D, point 1: the certificate the peer has, as recorded just before a sign-in."""
    fields = {}
    for line in a.text(f'{moment}.own.txt').splitlines():
        key, eq, value = line.partition('=')
        if eq:
            need(key not in fields, f'{moment}.own.txt lists {key} twice')
            fields[key] = value
    text = a.text(f'{moment}.own.txt')
    need(fields.get('private-key') == 'matches', 'the peer certificate does not match its private key')
    need(re.search(r'^DNS:%s$' % re.escape(PEER_NAME), text, re.M), 'the peer certificate has another alternative name')
    need(all(fields.get(k) for k in ('sha256', 'serial', 'issuer', 'subject', 'public-key-sha256', 'algorithm')), 'the peer certificate record is not complete')
    need(fields['subject'] == f'CN={PEER_NAME},O=open-lab', 'the peer certificate has another subject')
    return fields


def peer_cas(a):
    """The CA certificates the peer has: the gateway's, and an intermediate only if its chain uses one."""
    c = CHAINS[PLAN[a.n][0]]
    return ['gateway-ca'] + ([c['issuer']] if c['issuer'] != c['root'] else [])


def loaded(a):
    """D, point 1, and Lab 1 B: the peer has exactly one certificate of its own loaded, the expected one, with its key."""
    parts, fields, c = a.listing('before', 'peer'), owner(a, 'before'), CHAINS[PLAN[a.n][0]]
    need(fields['issuer'] == f'CN={c["issuer"]},O=open-lab', 'the peer does not have the certificate for this attempt')
    need(fields['algorithm'] == c['algorithm'], 'the peer certificate uses another algorithm')
    leaves = [e for e in re.split(r'\n\s*\n|(?=^\s*subject:)', parts['certlist'], flags=re.M) if f'CN={PEER_NAME}"' in (re.search(r'subject:.*', e) or [''])[0]]
    need(len(leaves) == 1 and 'has private key' in leaves[0], 'the peer does not have exactly one certificate of its own loaded with its key')
    need(parts['certlist'].count('has private key') == 1, 'the peer has another private key loaded')
    need(fingerprints(parts['certs']).count(fields['sha256']) == 1, 'the certificate the peer has loaded is not the one recorded')
    return fields['sha256']


def named(end):
    """The CAs this end names for the other one. The gateway names none."""
    return [] if end == 'gw' else ['gateway-ca']


def commands(a, m, tag):
    """Lab 1 B: exactly the planned commands, by the list run.py kept and by strongSwan's own logs."""
    load = [['gw', '--load-all', '--clear'], ['peer', '--load-all', '--clear']]
    need(m.get('setup') == load, 'the configuration was not loaded exactly once at each end before the attempt')
    need(m['steps'][0].get('commands') == [['peer'] + [word.format(tag=tag) for word in INITIATE]], 'the step did not run exactly its own commands')
    need(requests(a.log('peer')) == {'initiate': 1}, 'the peer log shows other commands')
    need(not requests(a.log('gw')), 'the gw log shows a command')
    for end, certificates in (('gw', 1 + len(ROOTS)), ('peer', 1 + len(peer_cas(a)))):
        first = a.text(f'{end}.log').splitlines()[:m['steps'][0][f'{end}_log_line']]
        need(requests(first) == dict(LOAD, **{'load-cert': certificates}), f'the {end} log shows other commands before step 0')


def settings(a, end):
    """A, point 2: strongSwan's settings carry the limit of this attempt, and nothing changed."""
    text, limit = a.text(f'before.{end}.settings'), PLAN[a.n][1 if end == 'gw' else 2]
    need(text == a.text(f'after.{end}.settings'), f'the {end} settings changed during the attempt')
    need(text.startswith('charon {\n') and 'include' not in text, f'the {end} settings are not the expected file')
    need([l for l in text.splitlines() if 'max_packet' in l] == ([] if limit == 'default' else [f'  max_packet = {limit}']), f'the {end} settings have another size limit')


def belongs(a):
    """A: every record belongs to this attempt."""
    m = a.manifest()
    tag = m.get('tag', '')
    need(re.fullmatch(r'p%da%d-[0-9a-f]{8}' % (a.passed, a.n), tag), 'the tag is not for this attempt')
    need((m.get('pass'), m.get('attempt')) == (a.passed, a.n), 'the manifest is for another attempt')
    for key in ('run', 'image', 'revision', 'code'):
        need(m.get(key) and m[key] == a.run.get(key), f'the {key} in the manifest is not that of this run')
    files = {f for f in os.listdir(a.folder) if f != 'manifest.json'}
    need(files == set(m['records']), 'the manifest does not list exactly the records in the folder')
    for name in sorted(files):
        need(hashlib.sha256(a.bytes(name)).hexdigest() == m['records'][name], f'{name} does not match its hash')
    need(not m.get('interrupted'), f'the attempt was interrupted: {m.get("interrupted")}')
    need(not m.get('not_started'), f'the attempt did not start: {m.get("not_started")}')
    need([s['step'] for s in m['steps']] == [0], 'the steps are not the expected ones')
    need(all(s.get('start') and s.get('end') for s in m['steps']), 'a step has no start or end time')
    need((m['steps'][0].get('wait') or {}).get('ended') in ('one tunnel', 'nothing', 'time limit'), 'the reason why the wait ended is not recorded')
    a.settled()
    initiated(a.text('0.cmd'))
    commands(a, m, tag)
    for end in ENDS:
        settings(a, end)
        for when in ('before', 'after'):
            conf = a.text(f'{when}.{end}.conf')
            need(re.findall(r'^connections \{ (\S+) \{|^  children \{ (\S+) \{', conf, re.M) == [(tag, ''), ('', tag)], f'the {end} configuration does not carry the tag')
            names = [n for l in re.findall(r'^ *cacerts = (.*?)(?: \})?$', conf, re.M) for n in l.split(', ')]
            need(names == [f'{ca}.crt' for ca in named(end)], f'the {end} configuration names other CAs')
            need('include' not in conf, f'the {end} configuration includes another file')
        need(a.bytes(f'before.{end}.conf') == a.bytes(f'after.{end}.conf'), f'the {end} configuration changed during the attempt')
        for moment in ('before', '0'):
            parts = a.listing(moment, end)
            need([re.match(r'list-conn event \{(\S+) \{', l)[1] for l in replied(parts['conns'], 'list-conn')] == [tag], f'the {end} did not load exactly the tagged connection')
            need(named_cas(parts['conns']) == named(end), f'the {end} names other CAs')
            need(parts['conns'] == a.listing('before', end)['conns'], f'the {end} connection changed during the attempt')
            kernel_spis(parts['state']), tunnel_policies(parts['policy'])          # both must be readable
            for s in sessions(parts['sas']):
                need(s['name'] == tag and all(c['name'] == tag for c in s['children']), f'the {end} lists a session with another name')
        need(a.installed('before', end) == a.installed('0', end), f'the installed CA certificates at the {end} changed during the attempt')
        log = a.text(f'{end}.log')
        need(log.count('Starting IKE charon daemon') == 1, f'the {end} log is not from one fresh start')
        names = set(re.findall(r'<([^|>\s]+)\|\d+> ', log))
        need(names == {tag} or (end == 'gw' and not names), f'the {end} log names another connection')
    need(marked(a.capture(0), f'{tag}.0'), 'the capture does not begin and end with its marker')
    dropped = re.findall(r'^(\d+) packets? dropped by (\w+)', a.text('0.capture.txt'), re.M)
    need('kernel' in [by for _, by in dropped] and all(n == '0' for n, _ in dropped), 'the capture may have lost packets')
    return tag


def before(a):
    """B, point 3: what must hold before each attempt."""
    gw, peer = a.both('before')
    nothing(gw, peer)
    for parts in (gw, peer):
        need(not tunnel_policies(parts['policy']), 'a kernel still holds a tunnel policy')
    need(pings(a.text('before.ping')) == 0, 'test traffic passed before the attempt')
    need(named_cas(gw['conns']) == [], 'the gateway names a CA')
    loaded(a)


def connected(a):
    """C. Returns the four identifiers."""
    gw, peer = a.both('0')
    identifiers = pair_state(gw, peer)
    first = a.settled()
    need(pair_state(*first) == identifiers, 'the tunnel changed during the test pings')
    need(pings(a.text('0.ping')) == 5, 'not all test pings passed')
    for end, had, has in (('gateway', first[0], gw), ('peer', first[1], peer)):
        rise = tuple(new - old for old, new in zip(counters(had), counters(has)))
        need(rise == (5, 5), f'the counters at the {end} rose by {rise[0]} in and {rise[1]} out, not 5')
    expected = {('peer', int(identifiers[3], 16)): 5, ('gw', int(identifiers[2], 16)): 5}
    need(esp_packets(a.capture(0)) == expected, 'the capture does not show exactly five ESP packets each way for this tunnel')
    return identifiers


def sent_chain(a, peer):
    """D, points 2 and 3, and E, point 1: what the peer logs about the certificates it sends."""
    c = CHAINS[PLAN[a.n][0]]
    need(peer[once(peer, 'sending end entity cert', 'certificate sent by the peer')] == f'sending end entity cert "O=open-lab, CN={PEER_NAME}"', 'the peer sent another certificate')
    issuers = [l for l in peer if 'sending issuer cert' in l]
    need(issuers == ([f'sending issuer cert "O=open-lab, CN={c["issuer"]}"'] if c['issuer'] != c['root'] else []), 'the peer did not send exactly the intermediate of its chain')


def split(peer):
    """The size and number of pieces the peer logs for its sign-in request, or None if it was not split."""
    found = [l for l in peer if 'splitting IKE message' in l]
    if not found:
        return None
    parts = re.fullmatch(r'splitting IKE message \((\d+) bytes\) into (\d+) fragments', found[0])
    need(len(found) == 1 and parts, 'the peer did not split exactly one message')
    return int(parts[1]), int(parts[2])


def sign_in(a, tag):
    """D: which chain the sign-in used. Returns the IKE identifiers in the capture and the size and pieces of the request."""
    c, gw, peer = CHAINS[PLAN[a.n][0]], texts(session_lines(a, 'gw')), texts(session_lines(a, 'peer'))
    chosen = [l for l in gw if 'selected peer config' in l and 'unacceptable' not in l]
    need(chosen == [f"selected peer config '{tag}'"], 'the gateway did not match the tagged connection exactly once')
    sent_chain(a, peer)
    need(gw[once(gw, 'received end entity cert', 'certificate received by the gateway')] == f'received end entity cert "O=open-lab, CN={PEER_NAME}"', 'the gateway received another certificate')
    inter = [c['issuer']] if c['issuer'] != c['root'] else []
    for text in ('received issuer cert', 'using untrusted intermediate certificate'):
        need([l.strip() for l in gw if text in l] == [f'{text} "O=open-lab, CN={ca}"' for ca in inter], f'the gateway log does not show "{text}" exactly for the intermediate of this chain')
    # point 4: what the gateway learned
    gained = [], []
    for found, section in zip(gained, ('certs', 'cas')):
        had, has = (fingerprints(a.listing(moment, 'gw')[section]) for moment in ('before', '0'))
        need(set(had) <= set(has) and len(has) == len(set(has)), 'the gateway lost a certificate during the sign-in, or lists one twice')
        found += [f for f in has if f not in had]
    expected = [a.installed('before', 'peer')[ca] for ca in inter]
    need(sorted(gained[0]) == sorted([loaded(a)] + expected), 'the gateway did not gain exactly the certificates of this chain')
    need(gained[1] == expected, 'the gateway did not gain exactly the intermediate of this chain')
    need(gw[once(gw, 'using trusted ca certificate', 'root')].strip() == f'using trusted ca certificate "O=open-lab, CN={c["root"]}"', 'the gateway log names another root')
    need(gw[once(gw, f"authentication of '{PEER_NAME}' with ", 'signature')] == f"authentication of '{PEER_NAME}' with {c['signature']} successful", 'the signature was not successful with the expected algorithm')
    ids, request = sign_in_exchange(a.capture(0))
    size, again = split(peer), [l for l in gw if 'reassembled fragmented IKE message' in l]
    if size is None:
        need(request['total'] is None and not again, 'the capture shows a split request, but the peer does not log one')
        return ids, (request['size'], 1)
    need(request['total'] == size[1], 'the capture shows another number of pieces than the peer logs')
    need(len(again) == 1 and again[0].endswith(f'reassembled fragmented IKE message ({size[0]} bytes)'), 'the gateway did not put together a message of the size the peer logs')
    return ids, size


def too_large(a):
    """E. Returns the size and number of pieces of the request."""
    gw, peer = session_lines(a, 'gw'), session_lines(a, 'peer')
    said = texts(peer)
    need(not re.search(r'<[^|>\s]+\|\d+> ', a.whole_log('gw')), 'the gateway log names a connection, although the sign-in failed')      # A, point 4
    sent_chain(a, said)                                        # point 1
    size = split(said)                                         # point 2
    need(size and size[0] > DEFAULT_LIMIT, 'the peer did not send a request larger than the limit')
    total = size[1]
    start = once(said, 'splitting IKE message', 'split')
    order = [start] + [line_once(said, f'retransmit {k} of request with message ID 1') for k in range(1, 6)]
    order += [line_once(said, 'giving up after 5 retransmits'), line_once(said, 'establishing IKE_SA failed, peer not responding')]
    need(order == sorted(order), 'the retries are in another order')     # point 3
    need(sum('retransmit ' in l for l in said) == 5, 'the peer logs other retries')
    when = [peer[i][0] for i in order]
    need(when[:7] == sorted(set(when[:7])), 'the logged times of the sends do not follow each other')
    # points 4 and 5: the first send arrived complete, from its own logged second to the logged second of the first retry
    sent, retry = when[0], when[1]
    request = rejected_exchange(a.capture(0))
    need(request['total'] == total, 'the capture shows another number of pieces than the peer logs')
    need(sum(l.startswith('sending packet: ') for l in said[start:order[1]]) == total, 'the peer did not log each piece of its first send')
    every = list(range(1, total + 1))
    need(all(at >= sent for at, _ in request['arrivals']), 'a piece reached the gateway before the first send')
    need(sorted(piece for at, piece in request['arrivals'] if at < retry) == every, 'the first send did not reach the gateway complete before the first retry')
    # point 6: each size line follows a piece of this request, and the first send caused one
    piece = r'parsed IKE_AUTH request 1 \[ EF\((\d+)/%d\) \]' % total
    last, size_lines, parsed = {}, [], []
    for at, thread, text in gw:
        if 'maximum packet size' in text:
            need(text == SIZE_LINE, 'the gateway names another size limit')
            need(re.fullmatch(piece, last.get(thread, '')), 'a size line at the gateway does not follow a piece of this request')
            size_lines.append(at)
        read = re.fullmatch(piece, text)
        if read:
            parsed.append((at, int(read[1])))
        last[thread] = text
    need(all(at >= sent for at, _ in parsed) and all(at >= sent for at in size_lines), 'the gateway log shows a piece of this request before the first send')
    need(sorted(number for at, number in parsed if at < retry) == every, 'the gateway did not read each piece of the first send exactly once before the first retry')
    need(any(at < retry for at in size_lines), 'the gateway did not log the size limit before the first retry')
    # point 7: nothing else happened in this session
    heard = texts(gw)
    reply = once(heard, 'generating IKE_SA_INIT response 0 [', 'first reply')
    allowed = [r'(sending|received) packet: .*', piece, r'received fragment #\d+ of %d, waiting for complete IKE message' % total,
               r'received duplicate fragment #\d+', re.escape(SIZE_LINE), r'deleting half open IKE_SA \(unnamed\)\[\d+\] .*']
    other = [l for l in heard[reply + 1:] if not any(re.fullmatch(r, l) for r in allowed)]
    need(not other, f'the gateway logs something else in this session: {other[:1]}')
    once(heard, 'deleting half open IKE_SA (unnamed)', 'unfinished session dropped')
    need(re.search(r'<(\d+)> deleting half open IKE_SA \(unnamed\)\[\1\] ', a.whole_log('gw')), 'the gateway dropped another session')
    for text in ('reassembled', 'received end entity cert', 'selected peer config', 'authentication of', 'established between'):
        need(not any(text in l for l in heard), f'the gateway log shows "{text}"')
    # point 8
    nothing(*a.both('0'))
    need(pings(a.text('0.ping')) == 0, 'test traffic passed after the failure')
    need(not esp_packets(a.capture(0)), 'the capture shows an ESP packet')
    need(all(sorted(fingerprints(a.listing('before', 'gw')[s])) == sorted(fingerprints(a.listing('0', 'gw')[s])) for s in ('certs', 'cas')), 'the gateway learned a certificate')
    return size


def peer_reason(a):
    """For question 3: the lines of the peer's log that could give a reason, or none. Only for an attempt judged failed on size.

    The code never decides that a line does blame the gateway's size limit. A person has to read it, so such a line leaves the question open."""
    said = texts(session_lines(a, 'peer'))
    start = once(said, 'splitting IKE message', 'split')
    allowed = [r'sending packet: .*', r'generating IKE_AUTH request 1 \[ EF\(\d+/\d+\) \]', r'retransmit [1-5] of request with message ID 1',
               r'giving up after 5 retransmits', r'establishing IKE_SA failed, peer not responding']
    return [l for i, l in enumerate(said) if re.search(SIZE_WORDS, l, re.I) or i > start and not any(re.fullmatch(r, l) for r in allowed)]


def judge(a):
    """The verdict on one attempt."""
    result = dict(attempt=a.n, verdict=UNRESOLVED, reason='', size=None, pieces=None, peer_reason=None, to_read=[])
    try:
        tag = belongs(a)
        before(a)
        if any('selected peer config' in l for l in a.log('gw')):
            wire, size = sign_in(a, tag)
            need(connected(a)[:2] == wire, 'the capture shows another IKE session')
            result['verdict'] = CONNECTED
        else:
            size = too_large(a)
            result['to_read'] = peer_reason(a)
            result['peer_reason'] = TO_READ if result['to_read'] else NO_REASON
            result['verdict'] = TOO_LARGE
        result['size'], result['pieces'] = size
    except Unresolved as e:
        result['reason'] = str(e)
    except Exception as e:                                     # Lab 1 G: unreadable means Unresolved
        result['reason'] = f'a record could not be read ({type(e).__name__}: {e})'
    return result


def fair(group):
    """F: why the six attempts of one pass cannot be compared, or nothing."""
    try:
        def same(what, values):
            values = list(values)
            need(len({json.dumps(v, sort_keys=True) for v in values}) == 1, f'{what} differs between attempts')
            return values[0]
        for some in ((1, 5), (3, 4, 6)):                       # point 1
            same('the peer certificate', (owner(group[n], 'before')['sha256'] for n in some))
            same('the intermediate', (group[n].installed('before', 'peer')[CHAINS[PLAN[n][0]]['issuer']] for n in some))
        same('the new public key', (owner(group[n], 'before')['public-key-sha256'] for n in (2, 3, 4, 6)))
        everyone = group.values()                              # point 2
        roots = same('a root at the gateway', (a.installed(moment, 'gw') for a in everyone for moment in ('before', '0')))
        need(sorted(roots) == ROOTS, 'the gateway does not have exactly the two roots installed')
        same('the CA of the gateway', (a.installed('before', 'peer').get('gateway-ca') for a in everyone))
        for a in everyone:
            for end in ENDS:
                settings(a, end)                               # point 6: the limit in the table, and no other
                need(a.installed('before', end) == a.installed('0', end), f'the installed CA certificates at the {end} changed during attempt {a.n}')
                before_, after_ = (replied(a.listing(moment, end)['conns'], 'list-conn') for moment in ('before', '0'))
                need(len(before_) == 1 and before_ == after_, f'the connection loaded at the {end} changed during attempt {a.n}')
            c = CHAINS[PLAN[a.n][0]]
            both = sorted(roots.values())
            need(a.loaded_cas('before', 'gw') == both, f'the gateway did not have exactly the two roots loaded before attempt {a.n}')
            learned = [a.installed('before', 'peer')[c['issuer']]] if c['issuer'] != c['root'] else []
            need(a.loaded_cas('0', 'gw') in (both, sorted(both + learned)), f'the gateway does not have the two roots loaded after attempt {a.n}, with at most the intermediate of its chain')
            need(sorted(a.installed('before', 'peer')) == sorted(peer_cas(a)), f'the peer has other CA certificates in attempt {a.n}')
            for moment in ('before', '0'):
                need(a.loaded_cas(moment, 'peer') == sorted(a.installed('before', 'peer').values()), f'the peer has another CA loaded in attempt {a.n}')
        own = [[f for f in fingerprints(a.listing('before', 'gw')['certs']) if f not in roots.values()] for a in everyone]      # point 3
        need(all(len(o) == 1 for o in own), 'the gateway does not have exactly one certificate of its own')
        need(all(fingerprints(a.listing('0', 'gw')['certs']).count(o[0]) == 1 for a, o in zip(everyone, own)), 'the gateway lost its certificate during an attempt')
        same('the gateway certificate', own)
        for a, (gateway,) in zip(everyone, own):               # no other certificate at either end, before or after
            leaf, cas = owner(a, 'before')['sha256'], list(a.installed('before', 'peer').values())
            need(sorted(fingerprints(a.listing('before', 'peer')['certs'])) == sorted(cas + [leaf]), f'the peer has other certificates loaded before attempt {a.n}')
            need(sorted(set(fingerprints(a.listing('0', 'peer')['certs'])) - {gateway}) == sorted(cas + [leaf]), f'the peer has other certificates loaded after attempt {a.n}')
            need(set(fingerprints(a.listing('0', 'gw')['certs'])) <= set(roots.values()) | {gateway, leaf} | {a.installed('before', 'peer')[ca] for ca in peer_cas(a) if ca != 'gateway-ca'}, f'the gateway has other certificates loaded after attempt {a.n}')
        same('the code', (a.manifest()['code'] for a in everyone))
        same('the image', (a.manifest()['image'] for a in everyone))                                               # point 4
        for end in ENDS:
            same(f'the list of plugins at the {end}', (re.findall(r'loaded plugins: (.*)', a.text(f'{end}.log')) for a in everyone))
            same(f'the connection loaded at the {end}', (a.listing('before', end)['conns'].replace(a.manifest()['tag'], 'TAG') for a in everyone))
            same(f'the {end} configuration', (a.text(f'{when}.{end}.conf').replace(a.manifest()['tag'], 'TAG') for a in everyone for when in ('before', 'after')))          # point 5
            same(f'the {end} settings', (re.sub(r'^  max_packet = \d+\n', '', a.text(f'{when}.{end}.settings'), flags=re.M) for a in everyone for when in ('before', 'after')))   # point 6
        return ''
    except Unresolved as e:
        return str(e)
    except Exception as e:
        return f'a record could not be read ({type(e).__name__}: {e})'


# ---- the whole run ----

def kept_files(a):
    """Every file kept for an attempt, finished or not, as its name and content."""
    found = []
    for folder, _, names in os.walk(a.folder):
        for name in sorted(names):
            try:
                with open(os.path.join(folder, name), 'rb') as f:
                    found.append((name, f.read()))
            except OSError:
                pass                                           # judge() already objects to it
    return found


TAG = re.compile(rb'p[1-3]a[1-6]-[0-9a-f]{8}')
SPI_TEXT = {role: re.compile(rb'\b%s-spi=([0-9a-f]{16})\b' % role) for role in (b'initiator', b'responder')}


def identifiers(data):
    """The tags in a file, its IKE initiator identifiers, and the places of all IKE identifiers whose field is certain."""
    headers = ike_headers(data)
    labelled = {role: list(rule.finditer(data)) for role, rule in SPI_TEXT.items()}
    initiators = {data[at:at + 8].hex() for at in headers} | {m[1].decode() for m in labelled[b'initiator']}
    known = {at + i for at in headers for i in (0, 8)} | {m.start(1) for found in labelled.values() for m in found}
    return {t.decode() for t in TAG.findall(data)}, {i for i in initiators if i.strip('0')}, known


def shared(attempts):
    """A: attempts that share a tag or an IKE session with another attempt, however damaged their records are.

    A session is shared only if both attempts have the same identifier in the initiator's field. The same value in the responder's field means nothing.
    If the value of one attempt appears in another one where the field is not certain, that is no proof. It is returned separately, for the reviewer to read."""
    files, holders, initiators = {}, {}, {}
    for a in attempts:
        files[id(a)] = [(name, data, *identifiers(data)) for name, data in kept_files(a)]
        own = set().union(*(found for _, _, _, found, _ in files[id(a)]))
        for key in own.union(*(tags for _, _, tags, _, _ in files[id(a)])):
            holders.setdefault(key, []).append(a)
        for key in own:
            initiators.setdefault(key, []).append(a)
    bad, to_review = {}, []
    for key, found in holders.items():
        if len(found) > 1:
            for a in found:
                bad.setdefault(id(a), (a, []))[1].append(key)
    for key, owners in sorted(initiators.items()):
        for a in attempts:
            if a in owners:
                continue
            for name, data, _, _, known in files[id(a)]:
                places = [m.start() for form in (bytes.fromhex(key), key.encode()) for m in re.finditer(re.escape(form), data)]
                to_review += [dict(passed=a.passed, attempt=a.n, file=name, byte=at, identifier=key, initiator_in=[f'p{o.passed}a{o.n}' for o in owners])
                              for at in sorted(set(places) - known)]
    return [(a, sorted(keys)) for a, keys in bad.values()], to_review


def answers(v, unfair=''):
    """The plan's table of questions, for one pass. `unfair` is what F objects to."""
    if unfair:
        return {1: UNRESOLVED, 2: UNRESOLVED, 3: UNRESOLVED}
    def is_(what, *attempts):
        return all(v[n]['verdict'] == what for n in attempts)
    def say(yes, no):
        return 'Yes' if yes else 'No' if no else UNRESOLVED
    both, reasons = is_(TOO_LARGE, 3, 4), [v[n]['peer_reason'] for n in (3, 4)]
    return {1: say(is_(CONNECTED, 1, 6) and is_(TOO_LARGE, 3), is_(CONNECTED, 1, 3)),
            2: say(both and is_(CONNECTED, 5, 6), is_(TOO_LARGE, 3) and is_(CONNECTED, 4)),
            3: say(both and reasons == [NO_REASON] * 2, False)}         # only the reviewer can turn an open question 3 into No


def observations(a):
    """What the plan records without a verdict. It never changes one."""
    try:
        gw, peer = session_lines(a, 'gw'), session_lines(a, 'peer')
        said = texts(peer)
        seen = dict(gateway_log_names_the_peer=any(PEER_NAME in l for l in texts(gw)))
        ends = [i for i, l in enumerate(said) if 'giving up after' in l]
        if ends:
            start = once(said, 'splitting IKE message', 'split')
            first = next(at for at, _, l in gw if 'generating IKE_SA_INIT response' in l)
            retry = peer[once(said, 'retransmit 1 of request', 'retry')][0]
            copies = collections.Counter(p for at, p in rejected_exchange(a.capture(0))['arrivals'] if at >= retry)
            seen.update(peer_kept_trying_seconds=peer[ends[0]][0] - peer[start][0],
                        gateway_dropped_session_after_seconds=[at - first for at, _, l in gw if 'deleting half open' in l],
                        size_lines_at_the_gateway=sum(l == SIZE_LINE for l in texts(gw)),
                        later_copies_of_each_piece=[copies[p] for p in sorted(copies)],
                        peer_log_after_the_split=[l for l in said[start + 1:] if not l.startswith(('sending packet', 'generating IKE_AUTH request 1 [ EF('))])
        return seen
    except Exception as e:
        return dict(not_readable=str(e))


def read_run(root):
    """What run.json says, and why it cannot be trusted, if so."""
    try:
        with open(os.path.join(root, 'run.json')) as f:
            run = json.load(f)
        need(isinstance(run, dict) and isinstance(run.get('code'), dict), 'it is not complete')
        need(run.get('run') == os.path.basename(os.path.abspath(root)), 'it is for another run')
        if run.get('test_only') is not True:                   # a formal run
            need(run.get('test_only') is False and re.fullmatch(r'[0-9a-f]{40}', str(run.get('revision'))), 'it names no approved revision')
            need(run.get('image') == QUALIFIED_IMAGE, 'its image did not pass the preflight')
        for name in ('run.py', 'lab-node.sh'):
            with open(os.path.join(HERE, name), 'rb') as f:
                need(hashlib.sha256(f.read()).hexdigest() == run['code'].get(name), f'it was made with another {name}')
        return run, []
    except Exception as e:                                     # G: unreadable means Unresolved
        return {}, [f'run.json cannot be used: {e}']


def check_seal(root):
    """Why the seal does not cover exactly the records there are, if so."""
    try:
        with open(os.path.join(root, 'SHA256SUMS')) as f:
            lines = f.read().splitlines()
        seal = {}
        for line in lines:
            entry = re.fullmatch(r'([0-9a-f]{64})  (\S.*)', line)
            need(entry, 'it has a line that cannot be read')
            need(entry[2] not in seal, f'it lists {entry[2]} twice')
            seal[entry[2]] = entry[1]
        present = {os.path.relpath(os.path.join(d, n), root).replace(os.sep, '/') for d, _, names in os.walk(root) for n in names} - {'SHA256SUMS'}
        need(present == set(seal), 'it does not list exactly the records: ' + ', '.join(sorted(present ^ set(seal))[:3]))
        for name in sorted(present):
            with open(os.path.join(root, name), 'rb') as f:
                need(hashlib.sha256(f.read()).hexdigest() == seal[name], f'{name} was changed')
        return []
    except Exception as e:                                     # G: unreadable means Unresolved
        return [f'the seal of the run does not hold: {e}']


def analyse(root):
    run, problems = read_run(root)
    problems += check_seal(root)
    passes, everything = {}, []
    for p in range(1, 4):
        group = {n: Attempt(os.path.join(root, f'p{p}', f'a{n}'), n, p, run) for n in PLAN}
        everything += group.values()
        passes[p] = {n: judge(a) for n, a in group.items()}
    bad, to_review = shared(everything)
    for a, keys in bad:
        passes[a.passed][a.n].update(verdict=UNRESOLVED, size=None, pieces=None, peer_reason=None, to_read=[], reason='shares ' + ', '.join(keys) + ' with another attempt')
    if problems:
        for v in passes.values():
            for r in v.values():
                r.update(verdict=UNRESOLVED, size=None, pieces=None, peer_reason=None, to_read=[], reason='; '.join(problems))
    unfair = {p: fair({a.n: a for a in everything if a.passed == p}) for p in passes}
    per_pass = {p: answers(v, unfair[p]) for p, v in passes.items()}
    overall = {}
    for q in (1, 2, 3):
        found = {per_pass[p][q] for p in per_pass}
        overall[q] = found.pop() if len(found) == 1 else UNRESOLVED
    seen = {f'p{a.passed}a{a.n}': observations(a) for a in everything
            if passes[a.passed][a.n]['verdict'] != UNRESOLVED}
    with open(os.path.abspath(__file__), 'rb') as f:           # a later correction of this file must be visible
        same = hashlib.sha256(f.read()).hexdigest() == run.get('code', {}).get('analyse.py')
    return dict(run=os.path.basename(os.path.abspath(root)), test_only=run.get('test_only') is not False, approved_analysis=same, passes=passes, comparison=unfair, per_pass=per_pass, answers=overall, observations=seen, to_review=to_review)


def report(result):
    out = [f'Run {result["run"]}']
    if result['test_only']:
        out.append('TEST ONLY. This is not a formal run, and its results must not be reported.')
    if not result['approved_analysis']:
        out.append('NOTE: analyse.py is not the version that was in place when the run was made.')
    for p, verdicts in result['passes'].items():
        out += ['', f'Pass {p}']
        for n, v in verdicts.items():
            said = f', {v["size"]} bytes in {v["pieces"]} piece{"s" if v["pieces"] != 1 else ""}' if v['size'] else ''
            said += f'. The peer log gives: {v["peer_reason"]}' if v['peer_reason'] else ''
            out.append(f'  Attempt {n}: {v["verdict"]}{said}' + (f'. Reason: {v["reason"]}' if v['reason'] else ''))
        out.append('  Comparison: ' + (f'not fair, {result["comparison"][p]}' if result['comparison'][p] else 'fair'))
        if verdicts[3]['verdict'] == CONNECTED:
            out.append('  Question 2 does not apply, because attempt 3 connected')
        for n in (3, 4):
            out += [f'  Question 3 stays open until the reviewer has read this line of the peer log in attempt {n}: {l}' for l in verdicts[n].get('to_read', [])]
        out += [f'  TO REVIEW: the IKE identifier {m["identifier"]} of {", ".join(m["initiator_in"])} also appears in attempt {m["attempt"]}, {m["file"]}, byte {m["byte"]}, in no field the code can recognise'
                for m in result['to_review'] if m['passed'] == p]
        out.append('  Questions: ' + ', '.join(f'{q} {a}' for q, a in result['per_pass'][p].items()))
    out += ['', 'All three passes together']
    for q, text in ((1, 'Does size stop the sign-in?'), (2, 'Does the gateway have to act first, and can it do so early?'), (3, "Is the reason only in the gateway's log?")):
        out.append(f'  {q}. {text} {result["answers"][q]}')
    if result['to_review']:
        out += ['', 'These answers count only after the reviewer has read every line marked TO REVIEW and decided whether two attempts share a session.']
    out += ['', 'This is the automatic result. The reviewer judges the raw records against the same rules.']
    return '\n'.join(out) + '\n'


if __name__ == '__main__':
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit(__doc__)
    folder = sys.argv[1].rstrip('/')
    outcome = analyse(folder)
    with open(folder + '-verdicts.json', 'w') as f:
        json.dump(outcome, f, indent=1)
    with open(folder + '-verdicts.txt', 'w') as f:
        f.write(report(outcome))
    print(report(outcome), end='')
