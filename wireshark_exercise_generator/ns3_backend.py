"""YAML compatibility and PCAP/solution export for the ns-3 subprocess."""
from decimal import Decimal, ROUND_HALF_UP
import ipaddress
import math
import os
from pathlib import Path
import random
import subprocess
import tempfile

from scapy.all import IP, PcapReader, wrpcap

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNNER = ROOT / '.ns3/build/exercise-runner'


def number(params, name, default, low, high, integer=False):
    value = params.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f'{name}: expected a finite number')
    if not low <= value <= high or (integer and not isinstance(value, int)):
        raise ValueError(f'{name}: expected {"integer " if integer else ""}in [{low}, {high}]')
    return value


def normalize(config, seed):
    """Expand templates without mutating the input; randomness is local."""
    if not isinstance(seed, int) or isinstance(seed, bool) or not 0 <= seed < 2**64:
        raise ValueError('seed: expected an integer in [0, 2**64)')
    rng = random.Random(seed)
    flows, used = [], set()
    for template_index, item in enumerate(config['flow_list']):
        template = item['flow_template']
        kind = template['flow_generator'].lower()
        if kind not in ('http_request_reply', 'http_get_then_post', 'tcp_client_server', 'udp_command_echo'):
            raise ValueError(f'Unknown flow_generator: {kind}')
        http_sequence = kind == 'http_get_then_post'
        http = kind == 'http_request_reply' or http_sequence
        udp = kind == 'udp_command_echo'
        count = number(template, 'flows_to_generate', 1, 1, 10000, True)
        for index in range(count):
            p = dict(template.get('flow_parameters', {}))
            if 'MAX_IP_PAYLOAD' in p:
                if 'max_ip_payload' in p and p['max_ip_payload'] != p['MAX_IP_PAYLOAD']:
                    raise ValueError('Conflicting MAX_IP_PAYLOAD and max_ip_payload')
                p['max_ip_payload'] = p.pop('MAX_IP_PAYLOAD')
            if 'ip_fragsize' in p:
                old = p.pop('ip_fragsize')
                if 'max_ip_payload' in p and p['max_ip_payload'] != old:
                    raise ValueError('Conflicting ip_fragsize and max_ip_payload')
                p['max_ip_payload'] = old
            allowed = {'client_ip','server_ip','client_port','server_port','mss','max_ip_payload',
                       'ip_frag','enable_sack','fast_retx','loss_prob_c2s','loss_prob_s2c',
                       'http_body_resp_size','app_bytes_to_send','init_server_window','init_client_window',
                       'app_read_rate_server','app_read_rate_client','rto_timer','duration','drop_data_c2s','drop_data_s2c',
                       'propagation_delay_ms','window_scaling','window_scale'}
            if http_sequence:
                allowed.add('http_post_body_size')
            if kind == 'tcp_client_server':
                allowed.add('app_bytes_to_send_server')
            if udp:
                allowed = {'client_ip','server_ip','client_port','server_port','command','send_interval_ms',
                           'max_ip_payload','ip_frag','loss_prob_c2s','loss_prob_s2c',
                           'drop_ip_c2s','drop_ip_s2c','propagation_delay_ms','duration'}
            if set(p) - allowed:
                raise ValueError(f'Unsupported parameters: {sorted(set(p)-allowed)}')
            for name, default in [('client_ip', f'192.168.{rng.randrange(1,255)}.10'),
                                  ('server_ip', f'10.{rng.randrange(1,255)}.0.20')]:
                p.setdefault(name, default)
                address = ipaddress.IPv4Address(p[name])
                if address.is_multicast or address.is_unspecified or address.is_loopback or address.is_reserved or str(address) in ('198.18.0.1','198.18.0.2'):
                    raise ValueError(f'{name}: requires a unicast address outside the internal router addresses')
            if p['client_ip'] == p['server_ip']:
                raise ValueError('client_ip and server_ip must differ')
            p.setdefault('client_port', rng.randrange(10000,60001))
            p.setdefault('server_port', 80 if http else rng.randrange(1000,40001))
            if count > 1:
                p['client_port'] = rng.randrange(10000,60001)
            for name in ('client_port','server_port'):
                p[name] = number(p,name,None,1,65535,True)
            key = lambda: tuple(sorted(((p['client_ip'],p['client_port']),(p['server_ip'],p['server_port']))))
            if count > 1:
                while key() in used:
                    p['client_port'] = rng.randrange(10000,60001)
            if key() in used:
                raise ValueError('Duplicate connection tuple; choose distinct ports')
            used.add(key())
            if udp:
                command = p.pop('command', None)
                if not isinstance(command,str) or not command or any(c in command for c in '\0\r\n'):
                    raise ValueError('command: expected a nonempty single-line string without NUL')
                data = command.encode('utf-8')
                if len(data) > 65507:
                    raise ValueError('command: at most 65507 UTF-8 bytes')
                p['command_hex'] = data.hex()  # Payload only; never execute the command.
                for name,default,low,high in [('send_interval_ms',100,1,60000),
                        ('propagation_delay_ms',5,0,60000),('duration',5,0.1,86400),
                        ('loss_prob_c2s',0,0,1),('loss_prob_s2c',0,0,1)]:
                    p[name] = number(p,name,default,low,high)
                p['max_ip_payload'] = number(p,'max_ip_payload',1480,48,65515,True)
                p.setdefault('ip_frag',False)
                if not isinstance(p['ip_frag'],bool): raise ValueError('ip_frag: expected boolean')
                for name in ('drop_ip_c2s','drop_ip_s2c'):
                    indices = p.get(name,[])
                    if not isinstance(indices,list) or any(type(x) is not int or x < 1 for x in indices):
                        raise ValueError(f'{name}: expected positive IP packet indices')
                    p[name] = ','.join(map(str,sorted(set(indices))))
                chunks = command.count(' ') + int(not command.endswith(' '))
                # Leave enough time for both paths, including worst-case serialization.
                ip_packets = chunks
                if p['ip_frag']:
                    ip_packets += (len(data)+8*chunks-1)//(p['max_ip_payload']//8*8)
                end = (0.1 + (chunks-1)*p['send_interval_ms']/1000 +
                       4*p['propagation_delay_ms']/1000 +
                       4*(len(data)+8*chunks+22*ip_packets)*8/10_000_000 + 0.01)
                if p['duration'] < end:
                    raise ValueError(f'duration: UDP scenario needs at least {end:.3f} simulated seconds')
                p.update(udp=True,http=False,seed=rng.randrange(1,2**32))
                flows.append((f'{template_index:03d}-{index:03d}',template.get('tag',kind),p))
                continue
            for name, default, low, high in [
                ('mss',536,1,65495),('max_ip_payload',1480,48,65515),
                ('http_body_resp_size',1000,0,100_000_000),('app_bytes_to_send',5000,1,100_000_000),
                ('app_read_rate_client',0,0,100_000_000),
                ('init_client_window',131072,1,65535 << 14),
                ('init_server_window',65535,1,65535),('app_read_rate_server',10000,1,100_000_000)]:
                p[name] = number(p,name,default,low,high,True)
            for name in ('init_client_window','init_server_window'):
                if p[name] < p['mss']:
                    raise ValueError(f'{name} must be at least mss (ns-3 sender limitation)')
            for name, default, low, high in [('loss_prob_c2s',0,0,1),('loss_prob_s2c',0,0,1),
                                            ('rto_timer',1,0.001,120),('duration',120,0.1,86400),
                                            ('propagation_delay_ms',5,0,60000)]:
                p[name] = number(p,name,default,low,high)
            for name, default in [('ip_frag',http),('enable_sack',False),('fast_retx',True),('window_scaling',True)]:
                p.setdefault(name,default)
                if not isinstance(p[name],bool): raise ValueError(f'{name}: expected boolean')
            if 'window_scale' in p:
                p['window_scale'] = number(p,'window_scale',None,0,14,True)
                if not p['window_scaling']:
                    raise ValueError('window_scale requires window_scaling: true')
                for name in ('init_client_window','init_server_window'):
                    effective = min(p[name] >> p['window_scale'],65535) << p['window_scale']
                    if effective < p['mss']:
                        raise ValueError(f'window_scale leaves the effective {name} below mss')
            else:
                p['window_scale'] = -1  # Internal ns-3 sentinel for automatic selection.
            if not http and (p['max_ip_payload'] != 1480 or p['ip_frag']):
                raise ValueError('max_ip_payload/ip_fragsize applies to HTTP scenarios')
            for name in ('drop_data_c2s','drop_data_s2c'):
                indices = p.get(name,[])
                if not isinstance(indices,list) or any(type(x) is not int or x < 1 for x in indices):
                    raise ValueError(f'{name}: expected positive data transmission indices')
                p[name] = ','.join(map(str, sorted(set(indices))))
            p['http'] = http
            if http_sequence:
                p['http_sequence'] = True
                p['http_post_body_size'] = number(p,'http_post_body_size',256,0,100_000_000,True)
            if 'app_bytes_to_send_server' in p:
                p['app_bytes_to_send_server'] = number(p,'app_bytes_to_send_server',0,0,100_000_000,True)
            p['seed'] = rng.randrange(1,2**32)
            flows.append((f'{template_index:03d}-{index:03d}', template.get('tag',kind),p))
    if not flows: raise ValueError('flow_list must contain at least one flow')
    return flows


def describe_events(events, time_origin, language):
    lines = []
    for line in events.splitlines():
        timestamp, event = line.split('\t', 1)
        if ' payload_hex=' in event:
            name, hex_data = event.split(' payload_hex=', 1)
            event = f'{name} payload={bytes.fromhex(hex_data).decode("utf-8")!r}'
        code = event.split(' ', 1)[0]
        if language == 'it' and code in EVENT_DESCRIPTIONS_IT:
            event += f' ({EVENT_DESCRIPTIONS_IT[code]})'
        elif code in ('COMPLETE', 'INCOMPLETE'):
            event += ' (simulation end status, not connection close time)'
        time = Decimal(timestamp) - time_origin
        lines.append(f'  {time:.9f} s\t{event}')
    return lines


EVENT_DESCRIPTIONS_IT = {
    'DROP': 'segmento scartato in rete',
    'DROP_IP': 'pacchetto IPv4 scartato in rete',
    'RETRANSMIT': 'ritrasmissione TCP',
    'UDP_SEND': 'invio del client',
    'UDP_SEND_FAILED': 'invio UDP fallito',
    'UDP_SERVER_RECEIVE': 'datagramma ricevuto dal server',
    'UDP_ECHO_SEND_FAILED': 'invio dell’eco fallito',
    'UDP_ECHO_RECEIVE': 'eco ricevuta dal client',
    'UDP_SERVER_TEXT': 'testo ricevuto dal server',
    'UDP_CLIENT_ECHO_TEXT': 'testo ricevuto dal client come eco',
    'CONNECT_FAILED': 'errore di connessione',
    'INVALID_HTTP_REQUEST': 'richiesta HTTP non valida',
    'HTTP_REQUEST_COMPLETE': 'richiesta HTTP ricevuta per intero',
    'HTTP_GET_RESPONSE_COMPLETE': 'risposta alla GET letta per intero',
    'HTTP_POST_COMPLETE': 'richiesta POST ricevuta per intero',
    'HTTP_RESPONSE_COMPLETE': 'ricezione delle risposte HTTP completata',
    'TCP_SERVER_RECEIVE_COMPLETE': 'ricezione TCP del server completata',
    'TCP_CLIENT_RECEIVE_COMPLETE': 'ricezione TCP del client completata',
    'COMPLETE': 'simulazione completata',
    'INCOMPLETE': 'simulazione terminata con scambio incompleto',
}


def describe(flow_id, tag, p, events, time_origin, language):
    def tr(en, it):
        return it if language == 'it' else en

    udp = p.get('udp')
    protocol = tr('UDP command echo', 'UDP con eco del comando') if udp else ('HTTP/1.1' if p['http'] else 'TCP')
    lines = [
        tr(f'# Exercise ID: {flow_id}', f'# ID esercizio: {flow_id}'),
        f'Tag: {tag}', 'Backend: ns-3.44',
        tr(f'Protocol: {protocol}', f'Protocollo: {protocol}'),
        f'Client: {p["client_ip"]}:{p["client_port"]}',
        f'Server: {p["server_ip"]}:{p["server_port"]}',
    ]
    delay = p['propagation_delay_ms']
    capture = tr('Capture: client access link; IPv4 packets, no Ethernet header',
                 'Cattura: collegamento del client, pacchetti IPv4 senza intestazione Ethernet')
    ns3_seed = tr(f'ns-3 seed: {p["seed"]}', f'Seed di ns-3: {p["seed"]}')
    ip_limit = p['max_ip_payload']
    fragmentation = tr(p['ip_frag'], 'sì' if p['ip_frag'] else 'no')
    ground_truth = tr(
        'Simulator ground truth (event times relative to the first PCAP frame):',
        'Ground truth del simulatore (tempi degli eventi rispetto al primo frame del PCAP):',
    )
    if udp:
        command = bytes.fromhex(p['command_hex']).decode('utf-8')
        lines += [
            tr(f'Command (UTF-8 payload, never executed): {command!r}',
               f'Comando (testo UTF-8 trasmesso come dati): {command!r}'),
            tr(f'Send interval: {p["send_interval_ms"]} ms', f'Intervallo di invio: {p["send_interval_ms"]} ms'),
            tr(f'Propagation delay per link: {delay} ms', f'Ritardo di propagazione per collegamento: {delay} ms'),
            tr(f'MAX_IP_PAYLOAD: {ip_limit} Bytes; applied to both links/directions: {fragmentation}',
               f'MAX_IP_PAYLOAD: {ip_limit} byte, applicato su entrambi i collegamenti e nei due versi: {fragmentation}'),
            ns3_seed, capture,
            tr('Each ASCII space terminates a chunk and is included; the final nonempty chunk is flushed.',
               'Ogni spazio ASCII termina il blocco e ne fa parte. Il client invia anche l’ultimo blocco non vuoto.'),
            tr('One UDP datagram per chunk; server echoes each received datagram unchanged.',
               'Il client invia un datagramma UDP per blocco. Il server restituisce ogni datagramma ricevuto.'),
            tr('No ACK or retransmission. Losing any IP fragment prevents delivery of its entire UDP datagram.',
               'UDP non invia ACK e non ritrasmette. La perdita di un frammento IP impedisce la consegna dell’intero datagramma.'),
            ground_truth,
            tr('  DROP_IP indices count IPv4 packets (including individual fragments), separately per direction, starting at 1.',
               '  DROP_IP conta i pacchetti IPv4, compresi i singoli frammenti, da 1 in ciascun verso.'),
            tr('  c2s loss happens after client capture; s2c loss happens before client capture.',
               '  La perdita c2s avviene dopo il punto di cattura. La perdita s2c avviene prima.'),
            tr('  Outbound fragments visible at the client do not prove delivery at the server.',
               '  I frammenti in uscita indicano quali pacchetti ha inviato il client.'),
            tr('  COMPLETE means all sends ran successfully; configured packet losses are expected.',
               '  COMPLETE indica che tutti gli invii previsti sono avvenuti, anche in presenza delle perdite configurate.'),
        ]
    else:
        lines += describe_tcp(p, tr, delay, ns3_seed, capture, ip_limit, fragmentation, ground_truth)
    end = '#' * 33 + tr(' END EXERCISE ', ' FINE ESERCIZIO ') + '#' * 33
    return '\n'.join(lines + describe_events(events, time_origin, language) + [end]) + '\n\n'


def describe_tcp(p, tr, delay, ns3_seed, capture, ip_limit, fragmentation, ground_truth):
    shift = p['window_scale']
    if shift < 0:
        shift = tr('automatic (see SYN options)', 'automatico (vedi opzioni SYN)')
    scaling, sack, fast = [tr(p[k], 'sì' if p[k] else 'no') for k in ('window_scaling', 'enable_sack', 'fast_retx')]
    lines = [
        tr(f'Client receive buffer: {p["init_client_window"]} Bytes', f'Buffer di ricezione del client: {p["init_client_window"]} byte'),
        tr(f'Server receive buffer: {p["init_server_window"]} Bytes', f'Buffer di ricezione del server: {p["init_server_window"]} byte'),
        tr(f'Configured MSS (both endpoints): {p["mss"]}', f'MSS configurato per entrambi gli endpoint: {p["mss"]}'),
        tr('Congestion control: Reno (ns-3 TcpLinuxReno); recovery: TcpClassicRecovery',
           'Controllo della congestione: Reno (ns-3 TcpLinuxReno). Recupero: TcpClassicRecovery'),
        tr(f'Initial congestion window: 1 MSS = {p["mss"]} Bytes', f'Finestra di congestione iniziale: 1 MSS = {p["mss"]} byte'),
        tr(f'Propagation delay per link: {delay} ms (client-server one way: {2*delay} ms; propagation RTT: {4*delay} ms)',
           f'Ritardo di propagazione per collegamento: {delay} ms (sola andata: {2*delay} ms, RTT di propagazione: {4*delay} ms)'),
        ns3_seed, capture,
        tr(f'Window Scaling enabled: {scaling}; shift: {shift}', f'Window Scale abilitato: {scaling}. Shift: {shift}'),
    ]
    client_rate = p['app_read_rate_client']
    read_rate = tr(f'Client read rate: {client_rate} Bytes/s (0 = immediate reading)',
                   f'Velocità di lettura del client: {client_rate} byte/s (0 = lettura immediata)')
    if p['http']:
        size = p['http_body_resp_size']
        lines += [
            read_rate,
            tr(f'Server response body size: {size} Bytes', f'Dimensione del body della risposta del server: {size} byte'),
            tr(f'MAX_IP_PAYLOAD: {ip_limit} Bytes; applied: {fragmentation}',
               f'MAX_IP_PAYLOAD: {ip_limit} byte. Limite applicato: {fragmentation}'),
        ]
        if p.get('http_sequence'):
            lines += [
                tr('HTTP/1.1: GET /index.html -> 200 OK, then POST /submissions -> 201 Created on the same connection',
                   'HTTP/1.1: GET /index.html → 200 OK, poi POST /submissions → 201 Created sulla stessa connessione'),
                tr('The client sends the POST after reading the complete GET response.',
                   'Il client invia la POST dopo aver letto per intero la risposta alla GET.'),
                tr('GET body: seeded random printable ASCII; 201 body: 0 Bytes',
                   'Body della risposta alla GET: byte ASCII stampabili generati dal seed. Body della risposta 201: 0 byte'),
                tr(f'POST request body: {p["http_post_body_size"]} Bytes', f'Body della richiesta POST: {p["http_post_body_size"]} byte'),
            ]
        else:
            lines.append(tr('HTTP/1.1: one GET, Content-Length response, Connection: close',
                            'HTTP/1.1: una richiesta GET, risposta con Content-Length e Connection: close'))
    else:
        lines += [
            tr(f'Client application bytes: {p["app_bytes_to_send"]}', f'Byte applicativi inviati dal client: {p["app_bytes_to_send"]}'),
            tr(f'Server read rate: {p["app_read_rate_server"]} Bytes/s',
               f'Velocità di lettura del server: {p["app_read_rate_server"]} byte/s'),
        ]
        if p.get('app_bytes_to_send_server'):
            lines += [
                tr(f'Server application bytes: {p["app_bytes_to_send_server"]}',
                   f'Byte applicativi inviati dal server: {p["app_bytes_to_send_server"]}'),
                read_rate,
                tr('Both endpoints start sending once the connection is established.',
                   'Entrambi gli endpoint iniziano a trasmettere dopo l’apertura della connessione.'),
            ]
    lines += [
        tr(f'SACK enabled: {sack}', f'SACK abilitato: {sack}'),
        tr(f'Fast retransmit enabled: {fast}', f'Fast retransmit abilitato: {fast}'),
        tr(f'Fixed RTO: {p["rto_timer"]} s (teaching model: no RTT adaptation or exponential backoff)',
           f'RTO fisso: {p["rto_timer"]} s (modello didattico senza adattamento all’RTT o backoff esponenziale)'),
        ground_truth,
        tr('  DROP c2s: the original is visible leaving the client, then lost in the network.',
           '  DROP c2s: l’originale è visibile in uscita dal client e si perde in rete.'),
        tr('  DROP s2c: the lost original never reaches the client and has no capture frame.',
           '  DROP s2c: l’originale si perde prima di raggiungere il client.'),
        tr('  Sender retransmissions may be confirmed by the simulator even when the original was not captured.',
           '  Il simulatore registra anche le ritrasmissioni di segmenti il cui originale si è perso prima della cattura.'),
    ]
    return lines


def solution_header(seed, overlap_ms, precision, origin, language):
    if language == 'it':
        return (
            f'Seed: {seed}\nRiproducibilità: stessa compilazione del backend e stessa configurazione.\n'
            f'Sovrapposizione dei flussi: {overlap_ms} ms (simulazioni indipendenti, entro la durata di ciascun flusso).\n'
            f'Passo di arrotondamento dei timestamp del PCAP: {precision:f} s.\n'
            f'Tempo evento = tempo di ns-3 meno {origin:.6f} s (primo frame del PCAP dopo l’arrotondamento).\n'
            'In Wireshark selezionare View > Time Display Format > Seconds Since Beginning of Capture.\n\n'
        )
    return (
        f'Seed: {seed}\nReproducibility: same backend build and configuration.\n'
        f'Flow overlap: {overlap_ms} ms (independent simulations; capped by each flow duration).\n'
        f'PCAP timestamp rounding step: {precision:f} s.\n'
        f'Event time = ns-3 time minus {origin:.6f} s (first PCAP frame after rounding).\n'
        'Wireshark: View > Time Display Format > Seconds Since Beginning of Capture.\n\n'
    )


def assign_fragment_ids(records):
    """Keep fragment identifiers distinct when merging independent IP stacks."""
    counters = {}
    for _,_,_,packets,_ in records:
        datagrams = {}
        for packet in packets:
            if not packet.flags.MF and not packet.frag:
                continue
            namespace = (packet.src,packet.dst,packet.proto)
            key = namespace + (packet.id,)
            if packet.frag == 0 and key in datagrams:
                raise ValueError('Fragment ID reused within a flow; split the exercise')
            if key not in datagrams:
                ident = counters.get(namespace,0)
                if ident >= 65536:
                    raise ValueError('Too many fragmented datagrams with the same IP endpoints; split the exercise')
                counters[namespace] = ident+1
                datagrams[key] = ident
            packet.id = datagrams[key]
            del packet.chksum  # Only the IPv4 header changes; TCP bytes stay intact.


def generate(config, output, seed=None, runner=None):
    seed = config.get('seed',42) if seed is None else seed
    flows = normalize(config,seed)
    overlap_ms = number(config,'flow_overlap_ms',20,0,60000)
    precision = Decimal(str(number(config, 'timestamp_precision_s', 0.001, 0.000001, 2**32 - 1)))
    if precision != round(precision, 6):
        raise ValueError('timestamp_precision_s: expected a whole number of microseconds')
    executable = Path(runner or os.environ.get('WIRESHARK_NS3_RUNNER', DEFAULT_RUNNER)).resolve()
    if not executable.is_file():
        raise RuntimeError('ns-3 backend not built. Run: python ns3/build.py (see readme.md)')
    packets, records = [], []
    with tempfile.TemporaryDirectory(prefix='wireshark-ns3-') as directory:
        start_time = 0.0
        for flow_id, tag, params in flows:
            prefix = Path(directory) / flow_id
            args = [str(executable), f'--output={prefix}', f'--start_time={start_time}']
            for key,value in params.items():
                if value == "": continue
                args.append(f'--{key}={int(value) if isinstance(value,bool) else value}')
            try:
                result = subprocess.run(args, capture_output=True, text=True, timeout=120)
            except subprocess.TimeoutExpired as error:
                raise RuntimeError(f'{tag}/{flow_id}: backend exceeded 120 seconds of wall time') from error
            if result.returncode:
                raise RuntimeError(f'{tag}/{flow_id}: ns-3 simulation failed or did not complete in '
                                   f'{params["duration"]} simulated seconds. Increase duration or reduce loss.\n'
                                   + result.stdout + result.stderr)
            with PcapReader(str(prefix)+'.pcap') as reader:
                # Strip point-to-point framing; all output flows share DLT_RAW.
                flow_packets = []
                for packet in reader:
                    ip = IP(bytes(packet[IP])); ip.time = packet.time
                    flow_packets.append(ip)
            events = prefix.with_suffix('.events').read_text()
            records.append((flow_id,tag,params,flow_packets,events))
            packets.extend(flow_packets)
            if overlap_ms:
                # Actual captured duration, not the simulation's maximum timeout.
                start_time = max(start_time,float(flow_packets[-1].time)-0.1-overlap_ms/1000)
            else:
                start_time += params["duration"] + 1.0
            print(f'Generated flow {tag}-{flow_id} with {len(flow_packets)} packets')
    if overlap_ms:
        assign_fragment_ids(records)
    # Sort before rounding to preserve the original order when timestamps tie.
    packets.sort(key=lambda packet: packet.time)
    for packet in packets:
        ticks = (packet.time / precision).to_integral_value(rounding=ROUND_HALF_UP)
        packet.time = ticks * precision
    origin = packets[0].time
    pcap = ROOT / 'out/pcap_output' / f'{output}.pcap'
    solution = ROOT / 'out/solutions' / f'{output}_solutions.txt'
    solution_it = solution.with_name(f'{solution.stem}_it.txt')
    reports = {}
    for language, path in [('en', solution), ('it', solution_it)]:
        sections = [describe(flow_id, tag, params, events, origin, language)
                    for flow_id, tag, params, _, events in records]
        reports[path] = solution_header(seed, overlap_ms, precision, origin, language) + ''.join(sections)
    pcap.parent.mkdir(parents=True,exist_ok=True); solution.parent.mkdir(parents=True,exist_ok=True)
    wrpcap(str(pcap),packets)
    for path, report in reports.items():
        path.write_text(report, encoding='utf-8')
    return pcap,solution
