import copy
from decimal import Decimal
from pathlib import Path
import re
import tempfile
import unittest

import yaml
from scapy.all import IP, TCP, UDP, defragment, rdpcap

from wireshark_exercise_generator.ns3_backend import DEFAULT_RUNNER, generate, normalize


def config(http=False, **params):
    return {'seed':42,'flow_list':[{'flow_template':{
        'flow_generator':'HTTP_request_reply' if http else 'TCP_client_server',
        'flow_parameters':dict(client_ip='192.168.0.10',server_ip='10.0.0.20',
                               client_port=40000,server_port=80,mss=536,**params)}}]}


def udp_config(**params):
    return {'seed':42,'timestamp_precision_s':0.000001,'flow_list':[{'flow_template':{
        'flow_generator':'UDP_command_echo','flow_parameters':dict(
            client_ip='192.168.0.10',server_ip='10.0.0.20',client_port=40000,
            server_port=9000,command='ls -l /tmp',**params)}}]}


class ConfigurationTests(unittest.TestCase):
    def test_udp_validation_and_input_not_mutated(self):
        original=udp_config()
        self.assertEqual(normalize(original,42),normalize(copy.deepcopy(original),42))
        self.assertIn('command',original['flow_list'][0]['flow_template']['flow_parameters'])
        for values in [dict(command=''),dict(command=42),dict(command='ls\n'),dict(command='x\0'),
                       dict(command='x'*65508),dict(send_interval_ms=0),dict(ip_frag='true'),
                       dict(drop_ip_c2s=[0]),dict(drop_ip_s2c=[True]),dict(mss=536),
                       dict(drop_data_c2s=[1]),dict(duration=0.1),dict(loss_prob_s2c=2)]:
            spec=udp_config()
            spec['flow_list'][0]['flow_template']['flow_parameters'].update(values)
            with self.subTest(values=values),self.assertRaises(ValueError):normalize(spec,42)

    def test_legacy_alias_and_multiple_flows_do_not_mutate_yaml(self):
        spec=config(True,ip_fragsize=720)
        template=spec['flow_list'][0]['flow_template'];template['flows_to_generate']=3
        template['flow_parameters'].pop('client_port');template['flow_parameters'].pop('server_port')
        original=copy.deepcopy(spec)
        flows=normalize(spec,42)
        self.assertEqual(spec,original)
        self.assertEqual(flows,normalize(spec,42))
        self.assertEqual(len({p['client_port'] for _,_,p in flows}),3)
        self.assertTrue(all(p['max_ip_payload']==720 for _,_,p in flows))

    def test_propagation_delay_default_and_fractional_values(self):
        default=normalize(config(),42)[0][2]
        self.assertEqual(default['propagation_delay_ms'],5)
        self.assertEqual(normalize(config(propagation_delay_ms=5),42)[0][2],default)
        self.assertEqual(normalize(config(True,propagation_delay_ms=12.5),42)[0][2]['propagation_delay_ms'],12.5)

    def test_invalid_parameters(self):
        for values in [dict(app_read_rate_client=-1),dict(app_read_rate_client=True),
                       dict(app_read_rate_client=1.5),dict(app_read_rate_client=100000001),dict(init_client_window=0),dict(init_client_window=True),dict(init_client_window=100),
                       dict(init_client_window=1073725441),dict(init_client_window=1000,window_scale=14),dict(init_client_window=536,window_scale=9),
                       dict(window_scale=-1),dict(window_scale=15),dict(window_scale=True),
                       dict(window_scaling='true'),dict(window_scaling=False,window_scale=2),
                       dict(window_scale=14,init_server_window=1000),dict(propagation_delay_ms=-1),dict(propagation_delay_ms=60001),
                       dict(propagation_delay_ms='5ms'),dict(propagation_delay_ms=True),
                       dict(propagation_delay_ms=float('nan')),dict(mss=0),dict(loss_prob_c2s=1.1),dict(ip_fragsize=47),
                       dict(app_read_rate_server=0),dict(drop_data_c2s=[0]),
                       dict(init_server_window=100),dict(unknown_option=True),dict(ip_fragsize=720,max_ip_payload=1000)]:
            spec=config()
            spec['flow_list'][0]['flow_template']['flow_parameters'].update(values)
            with self.subTest(values=values),self.assertRaises(ValueError):normalize(spec,42)


@unittest.skipUnless(DEFAULT_RUNNER.is_file(),'Build ns-3 with python ns3/build.py first')
class IntegrationTests(unittest.TestCase):
    def run_flow(self,spec):
        # Absolute temporary output prefixes are supported by the internal API.
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        pcap,solution=generate(spec,str(Path(directory.name)/'exercise'))
        return rdpcap(str(pcap)),solution.read_text(),pcap,solution

    def test_udp_chunks_preserve_spaces_unicode_and_shell_text(self):
        for command,chunks in [('ls -l /tmp',[b'ls ',b'-l ',b'/tmp']),
                               (' echo  caffè ',[b' ',b'echo ',b' ', 'caffè '.encode()]),
                               ('$(touch /tmp/never-run)',[b'$(touch ',b'/tmp/never-run)'])]:
            spec=udp_config()
            spec['flow_list'][0]['flow_template']['flow_parameters']['command']=command
            packets,solution,*_=self.run_flow(spec)
            self.assertTrue(all(UDP in p for p in packets))
            requests=[p for p in packets if p.src=='192.168.0.10']
            replies=[p for p in packets if p.src=='10.0.0.20']
            self.assertEqual([bytes(p[UDP].payload) for p in requests],chunks)
            self.assertEqual([bytes(p[UDP].payload) for p in replies],chunks)
            self.assertAlmostEqual(float(requests[1].time-requests[0].time),0.1,places=6)
            self.assertIn(f'UDP_SERVER_TEXT payload={command!r}',solution)
            self.assertNotIn('Congestion control:',solution)
            for packet in packets:
                rebuilt=IP(bytes(packet));del rebuilt.chksum;del rebuilt[UDP].chksum
                self.assertEqual(bytes(rebuilt),bytes(packet))

    def test_udp_losses_in_each_direction_and_total_loss_complete(self):
        for params,received,echoed in [({'drop_ip_c2s':[2]},'ls /tmp','ls /tmp'),
                ({'drop_ip_s2c':[2]},'ls -l /tmp','ls /tmp'),
                ({'loss_prob_c2s':1},'',''),({'loss_prob_s2c':1},'ls -l /tmp','')]:
            packets,solution,*_=self.run_flow(udp_config(**params))
            self.assertEqual(len([p for p in packets if p.src=='192.168.0.10']),3)
            self.assertEqual(b''.join(bytes(p[UDP].payload) for p in packets if p.src=='10.0.0.20'),echoed.encode())
            self.assertIn(f'UDP_SERVER_TEXT payload={received!r}',solution)
            self.assertIn(f'UDP_CLIENT_ECHO_TEXT payload={echoed!r}',solution)
            self.assertNotIn('RETRANSMIT',solution)
            self.assertIn('DROP_IP',solution)

    def test_udp_fragment_loss_discards_entire_datagram(self):
        command='x'*130+' tail'
        for losses,expected in [({},command),({'drop_ip_c2s':[2]},'tail'),({'drop_ip_s2c':[2]},'tail')]:
            spec=udp_config(ip_frag=True,max_ip_payload=64,**losses)
            spec['flow_list'][0]['flow_template']['flow_parameters']['command']=command
            a=self.run_flow(spec);b=self.run_flow(spec)
            packets,solution,*_=a
            self.assertEqual(a[2].read_bytes(),b[2].read_bytes())
            self.assertEqual(a[1],b[1])
            outgoing=[p for p in packets if p.src=='192.168.0.10']
            self.assertEqual([(int(p.frag)*8,int(p.flags.MF)) for p in outgoing],[(0,1),(64,1),(128,0),(0,0)])
            self.assertTrue(all(len(bytes(p.payload))<=64 for p in packets))
            self.assertIn(f'UDP_CLIENT_ECHO_TEXT payload={expected!r}',solution)
            if 'drop_ip_c2s' in losses:
                self.assertIn("UDP_SERVER_TEXT payload='tail'",solution)
            if 'drop_ip_s2c' in losses:
                self.assertIn('DROP_IP s2c index=2 offset=64 MF=1',solution)

    def test_udp_random_loss_and_mixed_protocol_capture(self):
        spec=udp_config(loss_prob_c2s=0.4)
        spec['flow_list']+=config()['flow_list']+config(True)['flow_list']
        # Give HTTP a distinct connection tuple.
        spec['flow_list'][2]['flow_template']['flow_parameters']['client_port']=40001
        a=self.run_flow(spec);b=self.run_flow(spec)
        self.assertEqual(a[2].read_bytes(),b[2].read_bytes())
        self.assertEqual(a[1],b[1])
        self.assertTrue(any(UDP in p for p in a[0]))
        self.assertTrue(any(TCP in p for p in a[0]))
        self.assertNotIn('Captured packets', a[1])
        self.assertIn('0.000000000 s\tUDP_SEND', a[1])
        italian = a[3].with_name('exercise_solutions_it.txt').read_text(encoding='utf-8')
        self.assertIn('Protocollo: UDP con eco del comando', italian)
        self.assertIn('Controllo della congestione: Reno', italian)
        self.assertIn('FINE ESERCIZIO', italian)
        self.assertNotIn('Captured packets', italian)
        event_rows = r'(?m)^  (-?\d+\.\d{9} s\t[A-Z_]+)'
        self.assertEqual(re.findall(event_rows, a[1]), re.findall(event_rows, italian))
        self.assertIn("0.000000000 s\tUDP_SEND chunk=1 payload='ls ' (invio del client)", italian)

    def test_udp_large_fragmented_datagram_has_no_unconfigured_queue_losses(self):
        spec=udp_config(ip_frag=True,max_ip_payload=48)
        command='x'*6000
        spec['flow_list'][0]['flow_template']['flow_parameters']['command']=command
        packets,solution,*_=self.run_flow(spec)
        received=IP(bytes(defragment([p for p in packets if p.src=='10.0.0.20'])[0]))
        self.assertEqual(bytes(received[UDP].payload),command.encode())
        self.assertIn(f'UDP_SERVER_TEXT payload={command!r}',solution)
        self.assertIn(f'UDP_CLIENT_ECHO_TEXT payload={command!r}',solution)

    def test_reproducible_pcap_solutions_and_seed_override(self):
        spec=config(drop_data_c2s=[2],loss_prob_c2s=0.1,enable_sack=True)
        a=self.run_flow(spec);b=self.run_flow(spec)
        self.assertEqual(a[2].read_bytes(),b[2].read_bytes())
        self.assertEqual(a[1],b[1])
        self.assertIn('DROP c2s',a[1]);self.assertIn('RETRANSMIT c2s',a[1])
        self.assertNotEqual(normalize(spec,1),normalize(spec,2))

    def test_propagation_delay_changes_handshake_timing(self):
        for http in (False,True):
            round_trips=[]
            for delay in (0,5,12.5):
                packets,solution,*_=self.run_flow(config(http,propagation_delay_ms=delay))
                syn=next(p for p in packets if TCP in p and p[TCP].flags.S and not p[TCP].flags.A)
                syn_ack=next(p for p in packets if TCP in p and p[TCP].flags.S and p[TCP].flags.A)
                round_trips.append(float(syn_ack.time-syn.time))
                self.assertIn(f'Propagation delay per link: {delay} ms',solution)
            # Two links in each direction; serialization stays unchanged.
            for delay,rtt in zip((5,12.5),round_trips[1:]):
                self.assertAlmostEqual(rtt-round_trips[0],4*delay/1000,places=6)

    def test_window_scale_options_and_advertised_window(self):
        for http in (False,True):
            for options,expected in [({},None),({'window_scaling':False},False),
                                     ({'window_scale':0},0),({'window_scale':4},4),({'window_scale':14},14)]:
                with self.subTest(http=http,options=options):
                    packets,solution,*_=self.run_flow(config(http,**options))
                    shifts={}
                    for p in packets:
                        if TCP not in p: continue
                        t=p[TCP]
                        if t.flags.S:
                            shift=dict(t.options).get('WScale')
                            if expected is False:self.assertIsNone(shift)
                            elif expected is None:self.assertIsNotNone(shift)
                            else:self.assertEqual(shift,expected)
                            shifts[p.src]=shift or 0
                        else:
                            self.assertNotIn('WScale',dict(t.options))
                            capacity=65535 if p.src=='10.0.0.20' else 131072
                            self.assertLessEqual(t.window << shifts[p.src],capacity)
                    self.assertEqual(len(shifts),2)
                    self.assertIn('Window Scaling enabled:',solution)

    def test_solution_event_times_share_first_pcap_frame_across_flows(self):
        spec = config(True, http_body_resp_size=2500, max_ip_payload=320)
        spec['flow_list'][0]['flow_template']['flows_to_generate'] = 2
        spec['timestamp_precision_s'] = 0.000001
        packets, solution, *_ = self.run_flow(spec)
        request_times = re.findall(r'(?m)^  ([\d.]+) s\tHTTP_REQUEST_COMPLETE\b', solution)
        self.assertEqual(len(request_times), 2)
        requests = [p for p in packets if TCP in p and bytes(p[TCP].payload).startswith(b'GET ')]
        self.assertEqual(len(requests), 2)
        for timestamp, request in zip(request_times, requests):
            elapsed = Decimal(timestamp) - (request.time - packets[0].time)
            # The receive event is two 5 ms links plus packet serialization after client TX.
            self.assertGreater(elapsed, Decimal('0.010'))
            self.assertLess(elapsed, Decimal('0.011'))
        self.assertNotIn('Captured packets', solution)
        self.assertIn('simulation end status, not connection close time', solution)

    def test_timestamp_precision_rounds_pcap_without_reordering_packets(self):
        spec = config(True, http_body_resp_size=2500, max_ip_payload=320)
        spec['flow_list'][0]['flow_template']['flows_to_generate'] = 2
        original, original_solution, *_ = self.run_flow(dict(spec, timestamp_precision_s=0.000001))
        event_pattern = r'(?m)^  (-?[\d.]+) s\t'
        original_times = [Decimal(time) for time in re.findall(event_pattern, original_solution)]
        self.assertTrue(original_times)
        for precision, options, first_timestamp in [
            (Decimal('0.001'), {}, Decimal('0.100')),
            # At 8 ms, the first simulated timestamp (0.100 s) is halfway between ticks.
            (Decimal('0.008'), {'timestamp_precision_s': 0.008}, Decimal('0.104')),
        ]:
            with self.subTest(precision=precision):
                rounded, solution, *_ = self.run_flow(dict(spec, **options))
                self.assertEqual(list(map(bytes, rounded)), list(map(bytes, original)))
                self.assertEqual(rounded[0].time, first_timestamp)
                self.assertLess(len({Decimal(p.time) for p in rounded}), len(rounded))
                for before, after in zip(original, rounded):
                    self.assertEqual(after.time % precision, 0)
                    self.assertLessEqual(abs(after.time - before.time), precision / 2)
                self.assertIn(f'PCAP timestamp rounding step: {precision} s.', solution)
                times = [Decimal(time) for time in re.findall(event_pattern, solution)]
                self.assertEqual(times, [time + original[0].time - rounded[0].time
                                         for time in original_times])

    def test_capture_is_on_client_side_of_network_losses(self):
        outbound,solution,*_=self.run_flow(config(drop_data_c2s=[1]))
        originals=[p for p in outbound if TCP in p and p.src=='192.168.0.10'
                   and p[TCP].seq==1 and len(bytes(p[TCP].payload))]
        self.assertGreaterEqual(len(originals),2)
        self.assertLess(float(originals[0].time),0.2)
        self.assertIn('\tRETRANSMIT c2s seq=1 ', solution)
        inbound,solution,*_=self.run_flow(config(True,drop_data_s2c=[1]))
        received=[p for p in inbound if TCP in p and p.src=='10.0.0.20'
                  and p[TCP].seq==1 and len(bytes(p[TCP].payload))]
        self.assertEqual(len(received),1)
        self.assertGreater(float(received[0].time),1)
        self.assertIn('\tRETRANSMIT s2c seq=1 ', solution)
        self.assertIn('DROP s2c: the lost original never reaches the client',solution)

    def test_window_updates_do_not_trigger_retransmissions_without_loss(self):
        for sack in (False,True):
            for scale in (0,2):
                with self.subTest(sack=sack,scale=scale):
                    spec=config(enable_sack=sack,window_scale=scale,app_bytes_to_send=12000,
                                init_server_window=3000,app_read_rate_server=10000,propagation_delay_ms=50)
                    spec['flow_list'][0]['flow_template']['flow_parameters']['mss']=512
                    packets,solution,*_=self.run_flow(spec)
                    acks=[p[TCP] for p in packets if TCP in p and p.src=='10.0.0.20' and not p[TCP].flags.S]
                    updates=sum(a.ack==b.ack and a.window!=b.window for a,b in zip(acks,acks[1:]))
                    self.assertGreater(updates,0)
                    self.assertNotIn('RETRANSMIT',solution)
                    self.assertNotIn('DROP c2s seq=',solution)

    def test_real_loss_still_triggers_fast_retransmit_after_duplicate_acks(self):
        spec=config(drop_data_c2s=[8],app_bytes_to_send=12000,app_read_rate_server=1000000)
        spec['flow_list'][0]['flow_template']['flow_parameters']['mss']=512
        packets,solution,*_=self.run_flow(spec)
        lost_seq=1+7*512
        attempts=[(i,p) for i,p in enumerate(packets) if TCP in p and p.src=='192.168.0.10'
                  and p[TCP].seq==lost_seq and len(bytes(p[TCP].payload))]
        self.assertGreaterEqual(len(attempts),2)
        first,retry=attempts[:2]
        self.assertLess(float(retry[1].time-first[1].time),1)
        received=[p[TCP] for p in packets[first[0]+1:retry[0]] if TCP in p and p.src=='10.0.0.20']
        duplicates=sum(a.ack==b.ack==lost_seq and a.window==b.window for a,b in zip(received,received[1:]))
        self.assertGreaterEqual(duplicates,3)
        self.assertIn('DROP c2s seq=',solution)
        self.assertIn('RETRANSMIT c2s seq=',solution)

    def test_fixed_rto_does_not_adapt_or_back_off(self):
        for http in (False,True):
            loss={'drop_data_s2c':[1,2,3]} if http else {'drop_data_c2s':[1,2,3]}
            spec=config(http,rto_timer=0.75,propagation_delay_ms=100,fast_retx=False,**loss)
            packets,solution,*_=self.run_flow(spec)
            sender='10.0.0.20' if http else '192.168.0.10'
            attempts=[p for p in packets if TCP in p and p.src==sender and
                      p[TCP].seq==1 and len(bytes(p[TCP].payload))]
            if http:
                # Lost server originals are correctly absent from a client capture.
                self.assertEqual(len(attempts),1)
                baseline,_,*_=self.run_flow(config(True,rto_timer=0.75,propagation_delay_ms=100,fast_retx=False))
                initial=next(p for p in baseline if TCP in p and p.src==sender and len(bytes(p[TCP].payload)))
                self.assertAlmostEqual(float(attempts[0].time-initial.time),3*0.75,delta=0.0001)
            else:
                self.assertEqual(len(attempts),4)
                for a,b in zip(attempts,attempts[1:]):
                    self.assertAlmostEqual(float(b.time-a.time),0.75,delta=0.0001)
            self.assertIn('Fixed RTO: 0.75 s',solution)

    def test_overlapping_flows_have_distinct_fragment_ids(self):
        spec=config(True,http_body_resp_size=5000,max_ip_payload=320)
        spec['flow_list'][0]['flow_template']['flows_to_generate']=3
        spec['flow_overlap_ms']=1000
        packets,_,pcap,_=self.run_flow(spec)
        starts=[float(p.time) for p in packets if TCP in p and p[TCP].flags.S and not p[TCP].flags.A]
        self.assertEqual(len(starts),3)
        self.assertTrue(all(start<float(packets[-1].time) for start in starts))
        initial_fragments=[p for p in packets if p.flags.MF and p.frag==0]
        keys=[(p.src,p.dst,p.id) for p in initial_fragments]
        self.assertEqual(len(keys),len(set(keys)))
        decoded=[IP(bytes(p)) for p in defragment(packets)]
        streams={}
        for packet in decoded:
            if TCP in packet and packet.src=='10.0.0.20' and len(bytes(packet[TCP].payload)):
                streams.setdefault(packet[TCP].dport,{})[packet[TCP].seq]=bytes(packet[TCP].payload)
        self.assertEqual(len(streams),3)
        for chunks in streams.values():
            wire=b''.join(data for _,data in sorted(chunks.items()))
            self.assertEqual(wire.split(b'\r\n\r\n',1)[1],b'B'*5000)
        for packet in packets:
            original=packet.chksum;copy=packet.copy();del copy.chksum
            self.assertEqual(IP(bytes(copy)).chksum,original)
        second=self.run_flow(spec)
        self.assertEqual(pcap.read_bytes(),second[2].read_bytes())

    def test_small_overlap_and_disabled_overlap(self):
        for overlap in (20,0):
            spec=config()
            spec['flow_list'][0]['flow_template']['flows_to_generate']=2
            spec['flow_overlap_ms']=overlap
            packets,_,*_=self.run_flow(spec)
            ports=[];ranges={}
            for p in packets:
                if TCP not in p:continue
                port=p[TCP].sport if p.src=='192.168.0.10' else p[TCP].dport
                if port not in ranges:ports.append(port);ranges[port]=[]
                ranges[port].append(float(p.time))
            end=max(ranges[ports[0]]);start=min(ranges[ports[1]])
            if overlap:self.assertAlmostEqual(end-start,0.02,places=6)
            else:self.assertGreater(start,end)

    def test_client_receive_window_for_tcp_and_http(self):
        for http in (False,True):
            for capacity,options,expected_shift in [(4096,{},0),(4096,{'window_scaling':False},None),
                                                  (4096,{'window_scale':2},2),(262144,{},3)]:
                with self.subTest(http=http,capacity=capacity,options=options):
                    packets,solution,*_=self.run_flow(config(http,init_client_window=capacity,
                                                            http_body_resp_size=25000,**options))
                    client=[p[TCP] for p in packets if TCP in p and p.src=='192.168.0.10']
                    syn=next(t for t in client if t.flags.S)
                    self.assertEqual(syn.window,min(capacity,65535))
                    self.assertEqual(dict(syn.options).get('WScale'),expected_shift)
                    windows=[t.window << (expected_shift or 0) for t in client if not t.flags.S]
                    self.assertLessEqual(max(windows),capacity)
                    self.assertEqual(max(windows),capacity)
                    self.assertIn(f'Client receive buffer: {capacity} Bytes',solution)
                    self.assertIn('\tCOMPLETE',solution)

    def test_slow_http_client_fills_and_reopens_receive_window(self):
        spec=config(True,init_client_window=512,app_read_rate_client=256,
                    http_body_resp_size=6000,window_scaling=False)
        spec['flow_list'][0]['flow_template']['flow_parameters']['mss']=512
        packets,solution,*_=self.run_flow(spec)
        client=[p for p in packets if TCP in p and p.src=='192.168.0.10']
        zero=next(i for i,p in enumerate(client) if p[TCP].window==0)
        self.assertTrue(any(p[TCP].window>0 for p in client[zero+1:]))
        decoded=[IP(bytes(p)) for p in defragment(packets)]
        chunks={p[TCP].seq:bytes(p[TCP].payload) for p in decoded
                if TCP in p and p.src=='10.0.0.20' and len(bytes(p[TCP].payload))}
        wire=b''.join(data for _,data in sorted(chunks.items()))
        self.assertEqual(wire.split(b'\r\n\r\n',1)[1],b'B'*6000)
        # Reading includes HTTP headers; closing must wait until all bytes are consumed.
        fin=next(p for p in packets if TCP in p and p.src=='192.168.0.10' and p[TCP].flags.F)
        self.assertGreaterEqual(float(fin.time-packets[0].time),len(wire)/256)
        self.assertFalse(any(p[TCP].flags.R for p in packets if TCP in p))
        self.assertIn('Client read rate: 256 Bytes/s',solution)
        self.assertIn('HTTP_RESPONSE_COMPLETE bytes='+str(len(wire)),solution)

    def test_slow_client_drains_buffer_after_server_fin(self):
        # Whole response fits in TCP buffer: server FIN arrives before the application finishes.
        packets,solution,*_=self.run_flow(config(True,init_client_window=4096,app_read_rate_client=100,
                                               http_body_resp_size=1000))
        server_fin=next(p for p in packets if TCP in p and p.src=='10.0.0.20' and p[TCP].flags.F)
        client_fin=next(p for p in packets if TCP in p and p.src=='192.168.0.10' and p[TCP].flags.F)
        self.assertGreater(float(client_fin.time-server_fin.time),9)
        self.assertFalse(any(p[TCP].flags.R for p in packets if TCP in p))
        self.assertIn('HTTP_RESPONSE_COMPLETE',solution)
        self.assertIn('\tCOMPLETE',solution)

    def test_rto_restarts_after_all_sent_data_are_acked_despite_unsent_buffer(self):
        spec=config(init_client_window=16000,init_server_window=4000,app_read_rate_server=2000,
                    app_bytes_to_send=24000,window_scaling=False,enable_sack=False,
                    drop_data_c2s=[1,10,18],rto_timer=1)
        spec['flow_list'][0]['flow_template']['flow_parameters']['mss']=1000
        packets,solution,*_=self.run_flow(spec)
        seen={};delays=[]
        for p in packets:
            if TCP not in p or p.src!='192.168.0.10' or not len(bytes(p[TCP].payload)):continue
            seq=p[TCP].seq
            if seq in seen:
                delays.append(float(p.time-seen[seq]))
            seen[seq]=p.time
        self.assertEqual(len(delays),3)
        # Client link capture can lag TCP's timer start by the queued ACK's
        # serialization (33.6 us on this 10 Mbps link), never by half an RTO.
        for delay in delays:self.assertGreaterEqual(delay,1-0.00004)
        # The two sends resumed by window updates have an idle client link.
        for delay in delays[1:]:self.assertGreaterEqual(delay,1-0.000001)
        self.assertIn('\tCOMPLETE',solution)

    def test_initial_window_is_one_mss_for_each_sender(self):
        for http in (False,True):
            packets,solution,*_=self.run_flow(config(http,http_body_resp_size=10000))
            sender='10.0.0.20' if http else '192.168.0.10'
            first=next(p for p in packets if TCP in p and p.src==sender and len(bytes(p[TCP].payload)))
            first_end=first[TCP].seq+len(bytes(first[TCP].payload))
            ack=next(p for p in packets if TCP in p and p.src!=sender and
                     p.time>=first.time and p[TCP].ack>=first_end)
            first_index=next(i for i,p in enumerate(packets) if p is first)
            ack_index=next(i for i,p in enumerate(packets) if p is ack)
            burst=[p for p in packets[first_index:ack_index] if TCP in p and
                   p.src==sender and len(bytes(p[TCP].payload))]
            self.assertEqual(sum(len(bytes(p[TCP].payload)) for p in burst),536)
            self.assertIn('Reno (ns-3 TcpLinuxReno)',solution)
            self.assertIn('Initial congestion window: 1 MSS = 536 Bytes',solution)

    def test_timeout_recovery_without_fast_retransmit(self):
        packets,solution,*_=self.run_flow(config(fast_retx=False,drop_data_c2s=[1]))
        self.assertIn('RETRANSMIT c2s',solution)
        self.assertIn('\tCOMPLETE',solution)
        self.assertTrue(any(p[TCP].flags.F for p in packets if TCP in p))

    def test_bidirectional_tcp_recovers_losses_and_delivers_both_uploads(self):
        spec = yaml.safe_load(Path('examples/tcp_06_bidirezionale.yaml').read_text())
        params = spec['flow_list'][0]['flow_template']['flow_parameters']
        packets, solution, *_ = self.run_flow(spec)
        data = {'c2s': {}, 's2c': {}}
        for packet in packets:
            tcp = packet[TCP]
            direction = 'c2s' if tcp.sport == params['client_port'] else 's2c'
            for seq, byte in enumerate(bytes(tcp.payload), tcp.seq):
                data[direction][seq] = byte
        self.assertEqual(bytes(data['c2s'][seq] for seq in sorted(data['c2s'])), b'D'*6000)
        self.assertEqual(bytes(data['s2c'][seq] for seq in sorted(data['s2c'])), b'S'*24000)
        for direction in data:
            self.assertIn(f'DROP {direction}', solution)
            self.assertIn(f'RETRANSMIT {direction}', solution)
        self.assertIn('TCP_SERVER_RECEIVE_COMPLETE bytes=6000', solution)
        self.assertIn('TCP_CLIENT_RECEIVE_COMPLETE bytes=24000', solution)
        self.assertEqual(sum(bool(p[TCP].flags.F) for p in packets), 2)

    def test_bidirectional_tcp_reopens_window_after_uneven_reads(self):
        for capacity, shift in [(536, 0), (560, 4)]:
            with self.subTest(capacity=capacity, shift=shift):
                spec = config(app_bytes_to_send=1500, app_bytes_to_send_server=1800,
                              init_client_window=capacity, window_scale=shift,
                              app_read_rate_client=3000, duration=5)
                _, solution, *_ = self.run_flow(spec)
                self.assertIn('TCP_SERVER_RECEIVE_COMPLETE bytes=1500', solution)
                self.assertIn('TCP_CLIENT_RECEIVE_COMPLETE bytes=1800', solution)

    def test_slow_reader_small_window(self):
        _,solution,*_=self.run_flow(config(init_server_window=1000,app_read_rate_server=1000,
                                          enable_sack=True,drop_data_c2s=[2,4]))
        self.assertIn('\tCOMPLETE',solution)

    def test_http_wire_bytes_fragmentation_and_checksums(self):
        spec=config(True,http_body_resp_size=12500,max_ip_payload=720)
        spec['flow_list'][0]['flow_template']['flow_parameters']['mss']=1000
        packets,solution,*_=self.run_flow(spec)
        self.assertTrue(any(p.frag for p in packets))
        self.assertTrue(all(len(bytes(p))-20<=720 for p in packets if p.src=='10.0.0.20'))
        decoded=[IP(bytes(p)) for p in defragment(packets)]
        chunks={p[TCP].seq:bytes(p[TCP].payload) for p in decoded
                if TCP in p and p.src=='10.0.0.20' and len(bytes(p[TCP].payload))}
        wire=b''.join(data for _,data in sorted(chunks.items()))
        header,body=wire.split(b'\r\n\r\n',1)
        self.assertTrue(header.startswith(b'HTTP/1.1 200 OK'))
        self.assertIn(b'Content-Length: 12500',header)
        self.assertEqual(body,b'B'*12500)
        for p in decoded:
            if TCP not in p:continue
            expected=p[TCP].chksum;q=p.copy();del q[TCP].chksum
            self.assertEqual(IP(bytes(q))[TCP].chksum,expected)
            if p[TCP].flags.S:self.assertIn(('MSS',1000),p[TCP].options)
        self.assertTrue(any(p.frag * 8 == 720 for p in packets))
        self.assertIn('HTTP_RESPONSE_COMPLETE',solution)

    def test_http_segmented_request_and_server_loss(self):
        spec=config(True,http_body_resp_size=10000,ip_frag=False,drop_data_s2c=[1])
        spec['flow_list'][0]['flow_template']['flow_parameters']['mss']=32
        packets,solution,*_=self.run_flow(spec)
        self.assertFalse(any(p.frag or p.flags.MF for p in packets))
        self.assertTrue(all(len(bytes(p[TCP].payload))<=32 for p in packets if TCP in p))
        self.assertIn('RETRANSMIT s2c',solution)
        self.assertIn('HTTP_RESPONSE_COMPLETE',solution)

    def test_http_get_then_post_reuses_connection_and_waits_for_each_message(self):
        spec = yaml.safe_load(Path('examples/http_get_post.yaml').read_text())
        original = self.run_flow(spec)
        self.assertEqual(original[2].read_bytes(), self.run_flow(spec)[2].read_bytes())

        def exchanges(packets):
            streams = {80: {}, 41007: {}}
            for index, packet in enumerate(defragment(packets)):
                tcp = IP(bytes(packet))[TCP]
                for seq, byte in enumerate(bytes(tcp.payload), tcp.seq):
                    streams[tcp.sport].setdefault(seq, (byte, index))
            client, server = (sorted(streams[port].items()) for port in (41007, 80))
            c, s = (bytes(byte for _, (byte, _) in stream) for stream in (client, server))
            get, post = c.split(b'\r\n\r\n', 1)
            post_header, post_body = post.split(b'\r\n\r\n', 1)
            ok, remainder = s.split(b'\r\n\r\n', 1)
            body, created = remainder[:6500], remainder[6500:]
            self.assertTrue(get.startswith(b'GET /index.html HTTP/1.1\r\n'))
            self.assertTrue(ok.startswith(b'HTTP/1.1 200 OK\r\n'))
            self.assertIn(b'Content-Length: 6500', ok)
            self.assertTrue(post_header.startswith(b'POST /submissions HTTP/1.1\r\n'))
            self.assertIn(b'Content-Length: 1400', post_header)
            self.assertEqual(post_body, b'P'*1400)
            self.assertTrue(created.startswith(b'HTTP/1.1 201 Created\r\n'))
            self.assertTrue(created.endswith(b'Content-Length: 0\r\nConnection: close\r\n\r\n'))
            last_ok = server[len(ok)+4+len(body)-1][1][1]
            first_post = client[len(get)+4][1][1]
            first_created = server[len(ok)+4+len(body)][1][1]
            self.assertLess(last_ok, first_post)
            self.assertLess(client[-1][1][1], first_created)
            self.assertEqual(sum(bool(p[TCP].flags.S) for p in packets if TCP in p), 2)
            self.assertGreater(len(set(body)), 1)
            return body

        packets, solution, *_ = original
        self.assertIn('HTTP_POST_COMPLETE', solution)
        self.assertNotEqual(exchanges(packets), exchanges(self.run_flow(dict(spec, seed=108))[0]))

    def test_multiple_http_flows_reassemble_without_ip_id_collisions(self):
        spec=config(True,http_body_resp_size=2500,max_ip_payload=320)
        spec['flow_list'][0]['flow_template']['flows_to_generate']=3
        packets,_,*_=self.run_flow(spec)
        decoded=[IP(bytes(p)) for p in defragment(packets)]
        streams={}
        for packet in decoded:
            if TCP in packet and packet.src=='10.0.0.20' and len(bytes(packet[TCP].payload)):
                streams.setdefault(packet[TCP].dport,{})[packet[TCP].seq]=bytes(packet[TCP].payload)
        self.assertEqual(len(streams),3)
        for chunks in streams.values():
            wire=b''.join(data for _,data in sorted(chunks.items()))
            self.assertEqual(wire.split(b'\r\n\r\n',1)[1],b'B'*2500)

    def test_clean_close_without_redundant_acks(self):
        for http,body,mss in [(False,0,536),(True,0,536),(True,120500,536),(True,12500,1000)]:
            with self.subTest(http=http,body=body,mss=mss):
                spec=config(http,http_body_resp_size=body,max_ip_payload=720 if http else 1480)
                spec['flow_list'][0]['flow_template']['flow_parameters']['mss']=mss
                packets,_,*_=self.run_flow(spec)
                decoded=[IP(bytes(p)) for p in defragment(packets)]
                segments=[p[TCP] for p in decoded if TCP in p]
                fins=[i for i,t in enumerate(segments) if t.flags.F]
                self.assertEqual(len(fins),2)
                tail=segments[fins[0]:]
                self.assertEqual([str(t.flags) for t in tail],['FA','A','FA','A'])
                self.assertTrue(all(len(bytes(t.payload))==0 for t in tail))
                # Every FIN is acknowledged exactly once, including its sequence byte.
                self.assertEqual(tail[1].ack,tail[0].seq+1)
                self.assertEqual(tail[2].ack,tail[0].seq+1)
                self.assertEqual(tail[3].ack,tail[2].seq+1)

    def test_total_loss_fails_without_publishing_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            output=str(Path(directory)/'failed')
            with self.assertRaises(RuntimeError):generate(config(loss_prob_c2s=1,duration=2),output)
            self.assertFalse(Path(output+'.pcap').exists())

    def test_all_shipped_templates(self):
        spec=yaml.safe_load(Path('examples/exercise_specification.yaml').read_text())
        packets,solution,*_=self.run_flow(spec)
        self.assertEqual(solution.count('\tCOMPLETE'),6)
        self.assertGreater(len(packets),50)


if __name__=='__main__':unittest.main()
