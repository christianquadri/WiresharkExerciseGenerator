# Configurazione YAML

La struttura rimane `seed`, `flow_list`, `flow_template`, `flow_parameters`.
I generatori `TCP_client_server`, `HTTP_request_reply`, `HTTP_get_then_post` e
`UDP_command_echo` accettano nomi in maiuscolo o minuscolo.
`tag` è facoltativo; `flows_to_generate` vale 1 se omesso. Più flussi mantengono
la porta server specificata ed estraggono porte client distinte; le connessioni
sono simulate separatamente e unite nel PCAP con sovrapposizione temporale.

`flow_overlap_ms` è un parametro globale (allo stesso livello di `seed`),
con default 20 ms. Il flusso successivo inizia quel tempo prima dell'ultimo
frame del precedente; se il flusso è più corto, la sovrapposizione viene limitata
alla sua durata. `flow_overlap_ms: 0` ripristina la separazione temporale precedente.
Valori ammessi: 0–60000 ms, anche decimali. Le reti restano indipendenti.

`timestamp_precision_s` è il passo globale di arrotondamento dei timestamp nel
PCAP, espresso in secondi. Il default è `0.001` (1 ms). Il valore deve
corrispondere a un numero intero positivo di microsecondi. Usa `0.000001` per
mantenere la risoluzione originale del PCAP. L'esportazione arrotonda al
multiplo più vicino e, a metà, sceglie quello superiore. I pacchetti con lo
stesso timestamp mantengono l'ordine di cattura. La **Ground truth** delle
soluzioni riporta i tempi degli eventi del simulatore in secondi rispetto al
primo frame del PCAP. Gli eventi mantengono la precisione del simulatore.

```yaml
seed: 42
flow_overlap_ms: 20
timestamp_precision_s: 0.001
flow_list:
  # ... template TCP, HTTP e UDP ...
```

## Topologia della rete

```mermaid
flowchart LR
    C[Client] <-->|10 Mbit/s · delay D| R[Router]
    R <-->|10 Mbit/s · delay D| S[Server]
```

`D` è il valore di `propagation_delay_ms` per ciascun collegamento e per ciascuna
direzione. Il ritardo di sola propagazione client→server è `2 × D`, quello di
andata e ritorno è `4 × D`. Il PCAP è catturato sul collegamento del client.
Ogni flusso usa una propria rete isolata.

## UDP: comando ed echo

Il client suddivide `command` in blocchi: ogni spazio ASCII chiude un blocco ed
è incluso nel datagramma; l'ultima parola viene inviata anche senza spazio finale.
Per `ls -l /usr/local/bin` i payload sono `"ls "`, `"-l "`, `"/usr/local/bin"`.
Spazi consecutivi producono blocchi contenenti un solo spazio. Tab e virgolette
restano testo ordinario. La codifica è UTF-8. Il comando **non viene eseguito**.

Il primo invio avviene a 0,1 s dall'inizio dello scenario; `send_interval_ms`
separa i blocchi successivi e rappresenta la digitazione simulata fra due invii.
Il server invia immediatamente un echo identico per ciascun datagramma ricevuto.
UDP non aggiunge ACK né ritrasmissioni. La perdita di un frammento IP impedisce
la consegna dell'intero datagramma UDP, anche quando gli altri frammenti arrivano.

| Parametro UDP | Default | Significato |
|---|---|---|
| `command` | obbligatorio | Stringa su una riga, non vuota, senza NUL, fino a 65507 byte UTF-8 |
| `send_interval_ms` | 100 | Intervallo fra invii, 1–60000 ms, anche decimale |
| `client_ip`, `server_ip`, `client_port`, `server_port` | come TCP | Endpoint; negli esempi la porta server è 9000 |
| `propagation_delay_ms` | 5 | Ritardo di ciascun link, come per TCP/HTTP |
| `drop_ip_c2s`, `drop_ip_s2c` | [] | Pacchetti IPv4 da perdere: indici da 1, separati per direzione; ogni frammento conta come un pacchetto |
| `loss_prob_c2s`, `loss_prob_s2c` | 0 | Probabilità di perdita per pacchetto IPv4, inclusi i frammenti; si aggiunge agli indici espliciti |
| `ip_frag` | false | Applica il limite IP ai due link in entrambe le direzioni, anche all'uscita degli endpoint |
| `max_ip_payload` / `MAX_IP_PAYLOAD` | 1480 | Limite del payload IPv4, 48–65515 byte; richiede `ip_frag: true` per essere applicato |
| `duration` | 5 | Durata simulata; deve consentire tutti gli invii e il ritorno degli echo |

I parametri TCP, per esempio MSS, finestre, RTO e `drop_data_c2s`, non si
applicano a questo generatore. Una simulazione con perdite è completa anche se
mancano echo: le soluzioni riportano i singoli invii, le perdite IP, il testo
ricevuto dal server e quello restituito al client. Queste ultime informazioni
provengono dal simulatore: la sola cattura client non dimostra cosa ha ricevuto
il server quando manca un echo. I pacchetti persi in c2s sono visibili in uscita
dal client; quelli persi in s2c non arrivano alla cattura client.

Esempi pronti:

```sh
./generate.sh examples/udp_01_comando_con_perdite.yaml udp_01
./generate.sh examples/udp_02_frammentazione.yaml udp_02
```

Nel primo si perde `"-l "`: server e client ricostruiscono `"ls /usr/local/bin"`.
Nel secondo si perde un frammento del datagramma contenente il percorso lungo:
il server riceve `"cat | wc -l"`. In Wireshark usa `udp.port == 9000` per i
datagrammi completi oppure `ip.addr == 192.168.20.10` per includere tutti i
frammenti; **Follow → UDP Stream** mostra il testo nei due versi. I frammenti
successivi al primo non contengono l'header UDP.

## Parametri TCP e HTTP

| Parametro | Default | Significato |
|---|---|---|
| `client_ip`, `server_ip` | casuali privati | Indirizzi IPv4 unicast distinti |
| `client_port` | casuale 10000–60000 | Porta del client |
| `server_port` | 80 HTTP, casuale TCP | Porta del server; HTTP rimane in chiaro anche su una porta diversa |
| `propagation_delay_ms` | 5 | Ritardo di propagazione di ciascun link, in ms (anche decimali), da 0 a 60000; applicato in entrambe le direzioni |
| `mss` | 536 | MSS simmetrico, annunciato nei SYN; payload TCP massimo |
| `window_scaling` | true | Abilita l’opzione Window Scale nei SYN di entrambi gli endpoint |
| `window_scale` | automatico | Shift annunciato da entrambi gli endpoint: intero 0–14; richiede `window_scaling: true` |
| `enable_sack` | false | Abilita SACK nei due endpoint |
| `fast_retx` | true | Recupero tramite fast retransmit; false conserva il recupero tramite timeout |
| `loss_prob_c2s`, `loss_prob_s2c` | 0 | Probabilità di perdita per tentativo di trasmissione dati, tra 0 e 1 |
| `drop_data_c2s`, `drop_data_s2c` | [] | Indici dei tentativi dati da perdere, a partire da 1; includono le ritrasmissioni |
| `app_bytes_to_send` | 5000 | Byte dell'upload TCP, almeno 1 |
| `app_bytes_to_send_server` | 0 | Byte inviati dal server in `TCP_client_server`. Un valore positivo abilita l'invio in entrambi i versi |
| `init_client_window` | 131072 | Buffer di ricezione client in byte, almeno MSS e al massimo 1073725440; valido per TCP e HTTP |
| `init_server_window` | 65535 | Buffer di ricezione server, almeno MSS e al massimo 65535 byte |
| `app_read_rate_client` | 0 | Lettura del client in byte/s per HTTP e TCP bidirezionale. Un intero positivo limita la velocità, 0 abilita la lettura immediata |
| `app_read_rate_server` | 10000 | Velocità del lettore dell'upload TCP, byte/s; positiva |
| `http_body_resp_size` | 1000 | Byte del body HTTP, anche 0 |
| `http_post_body_size` | 256 | Byte del body della POST in `HTTP_get_then_post`, anche 0 |
| `max_ip_payload` | 1480 | HTTP: massimo payload IPv4 verso il client, 48–65515; MTU = valore + 20 |
| `MAX_IP_PAYLOAD` | — | Alias di `max_ip_payload` |
| `ip_fragsize` | — | Alias storico di `max_ip_payload`; preserva gli YAML esistenti |
| `ip_frag` | true HTTP, false TCP | Applica il limite sul router verso il client |
| `rto_timer` | 1 | RTO fisso in secondi; nessuna stima adattiva né backoff esponenziale |
| `duration` | 120 | Durata massima simulata in secondi; lo scambio deve completarsi |

La topologia ha due link: client–router e router–server. Con
`propagation_delay_ms: 20` il ritardo di sola propagazione client→server è
40 ms e il relativo RTT è 80 ms. L'RTT osservato comprende anche i tempi di
trasmissione e le eventuali attese. Per ritardi elevati aumentare `duration`
se lo scambio non riesce a completarsi.

Non indicare alias con valori diversi nello stesso template. Non si deduce l'MSS
dalla dimensione di un singolo segmento né il limite IP esatto da un pacchetto
non frammentato. Le dimensioni HTTP comprendono gli header oltre al body, mentre
`http_body_resp_size` indica solo il body.

Per una perdita deterministica senza altre perdite:

```yaml
seed: 42
flow_list:
  - flow_template:
      tag: tcp_loss
      flow_generator: TCP_client_server
      flow_parameters:
        mss: 536
        propagation_delay_ms: 20
        app_bytes_to_send: 8000
        enable_sack: true
        drop_data_c2s: [2, 5]
  - flow_template:
      tag: http_fragments
      flow_generator: HTTP_request_reply
      flow_parameters:
        propagation_delay_ms: 10
        server_port: 80
        mss: 1000
        max_ip_payload: 720
        http_body_resp_size: 12500
```

Le porte, gli indirizzi e i seed derivati sono deterministici. Il seed CLI
sovrascrive quello YAML.

## TCP bidirezionale e sequenza HTTP

- [tcp_06_bidirezionale.yaml](tcp_06_bidirezionale.yaml) invia 6000 byte dal
  client e 24000 dal server sulla stessa connessione. Entrambi iniziano a
  trasmettere dopo l'handshake. Si perdono il primo tentativo dati del client
  e l'ottavo del server. Nella cattura sul client si vede l'invio originale
  del client e il buco nelle sequenze del server. Le soluzioni riportano i
  tentativi persi e i byte consegnati nei due versi.
- [http_get_post.yaml](http_get_post.yaml) invia `GET /index.html` e riceve
  `200 OK` con 6500 byte ASCII stampabili generati dal seed. Dopo aver letto
  tutto il body, il client invia `POST /submissions` con 1400 byte sulla stessa
  connessione. Il server risponde `201 Created` con `Location: /submissions/1`
  e body vuoto, quindi chiude la connessione. In Wireshark il filtro `http`
  mostra i quattro messaggi quando è attivo il riassemblaggio TCP.

```sh
./generate.sh examples/tcp_06_bidirezionale.yaml tcp_06_bidirezionale
./generate.sh examples/http_get_post.yaml http_get_post
```

## Congestion window TCP

Il backend usa Reno (`TcpLinuxReno` di ns-3.44) con `TcpClassicRecovery`.
La congestion window iniziale è impostata esplicitamente a **1 segmento**,
quindi `cwnd = 1 × mss` byte, per ogni mittente.
La soglia iniziale di slow start (`ssthresh`) è `UINT32_MAX` byte; entrambi
questi valori non sono attualmente configurabili tramite YAML.

La cwnd evolve durante la simulazione con gli ACK e il recupero delle perdite.
Lo spazio disponibile per nuovi dati è limitato da `min(cwnd, rwnd)`, meno i
byte già in volo. `rwnd` è la finestra annunciata dal ricevitore:
`init_server_window` configura il buffer del server, non la congestion window.
Anche la disponibilità di dati applicativi può limitare l'invio.

Con `mss: 536` la cwnd iniziale è 536 byte. Crescendo, può superare una
finestra annunciata di 1000 byte: in quel caso prevale il limite di 1000 byte. Il campo
Window di Wireshark descrive la finestra del ricevitore (con eventuale scaling),
non la cwnd interna del mittente.

## Window Scale option

Per scegliere lo shift annunciato nei SYN:

```yaml
flow_parameters:
  window_scaling: true
  window_scale: 4
```

`4` è l’esponente, quindi il moltiplicatore è `2^4 = 16`, non 4. Per esempio,
un campo Window di 1000 corrisponde a 16000 byte dopo la negoziazione. Il campo
Window dei SYN resta sempre non scalato. Lo shift è uguale nei due endpoint;
non modifica né la dimensione dei buffer né la congestion window.

Omettendo `window_scale`, ns-3 lo calcola dai buffer di ricezione come prima.
Con `window_scaling: false` l’opzione non viene annunciata e le finestre non
sono scalate. `window_scale: 0` annuncia invece l’opzione con moltiplicatore 1.
Non specificare `window_scale` insieme a `window_scaling: false`.
Uno shift che rende la finestra effettiva di uno dei buffer inferiore a MSS
è rifiutato per evitare stalli del mittente ns-3.
Le soluzioni riportano la configurazione. Le opzioni effettive si leggono nei SYN del PCAP.

## RTO fisso per gli esercizi

`rto_timer: 1` imposta sempre un timeout di 1 secondo, per entrambi gli endpoint.
Anche dopo perdite ripetute il valore non raddoppia. Gli ACK che riconoscono
nuovi dati riavviano il timer se restano dati da riscontrare; un nuovo invio
non ha necessariamente un timer indipendente. Il fast retransmit resta attivo
se configurato e può anticipare il timeout.

È una semplificazione didattica: il TCP reale usa normalmente stima dell'RTT
e backoff. Scegliere un RTO superiore all'RTT atteso per evitare ritrasmissioni
spurie; il ritardo totale include anche trasmissione e attese, oltre a 4 volte
`propagation_delay_ms` per l'andata e ritorno.

## Finestra del client

```yaml
flow_parameters:
  init_client_window: 4096
  init_server_window: 3000
  window_scaling: true
```

`init_client_window` imposta il buffer di ricezione del client, anche negli
esercizi TCP di upload. In HTTP limita l'invio della risposta dal server.
Non modifica la congestion window iniziale, che resta 1 MSS. Il default è
131072 byte, quindi gli YAML precedenti mantengono il comportamento attuale.

Il parametro è in byte effettivi, non il valore grezzo del campo Window a
16 bit. Senza Window Scale il campo è limitato a 65535; con scaling il limite
è `65535 × 2^shift`. Se omesso, lo shift viene calcolato dal buffer. I SYN
riportano sempre una finestra non scalata, al massimo 65535. Entrambi i buffer
devono essere almeno pari all'MSS; uno shift esplicito che riduce la finestra
effettiva sotto MSS in uno dei due endpoint è rifiutato.

## Client HTTP con applicazione lenta

```yaml
flow_parameters:
  mss: 512
  init_client_window: 512
  app_read_rate_client: 256
  http_body_resp_size: 6000
  window_scaling: false
  duration: 120
```

Il client legge al massimo 256 byte/s dal socket, con letture periodiche ogni
10 ms. Nel budget rientrano sia header sia body HTTP. Il buffer TCP può quindi
riempirsi: il client riduce la finestra annunciata, può arrivare a Zero Window
e annuncia nuovi spazi quando l'applicazione consuma i dati. Il server riprende
secondo il controllo di flusso TCP; l'eventuale persist timer è gestito da ns-3.

Omettendo il parametro, oppure impostandolo a 0, la lettura resta immediata,
come prima. Sono ammessi interi da 0 a 100000000 byte/s. Il parametro ha effetto
sulle risposte HTTP; negli upload TCP il client non riceve dati applicativi.
La chiusura del client attende la lettura completa della risposta, anche se il
FIN del server è già arrivato. Per letture molto lente aumentare `duration`.

L'esempio completo [http_slow_client.yaml](http_slow_client.yaml) si esegue con:

```sh
./generate.sh examples/http_slow_client.yaml http_slow_client
```

## Quattro esercizi TCP pronti

Tutti usano Reno con cwnd iniziale di 1 MSS e RTO fisso di 1 secondo.
Window Scale è disabilitato per leggere direttamente in byte le finestre.
Le perdite sono determinate con `drop_data_c2s`, senza ulteriori perdite casuali:
gli indici contano i tentativi di trasmissione dati, comprese le ritrasmissioni.

| YAML | Scenario | Fenomeni da analizzare |
|---|---|---|
| [tcp_01_server_lento.yaml](tcp_01_server_lento.yaml) | 12000 byte, buffer server 1000 byte, lettura 500 byte/s, nessuna perdita | Finestra che si riempie, Zero Window e riapertura, limite imposto dall'applicazione |
| [tcp_02_perdite_contenute.yaml](tcp_02_perdite_contenute.yaml) | 60000 byte, ricevitore veloce, due perdite isolate | DupACK, fast retransmit e recupero senza timeout |
| [tcp_03_flusso_ed_errori.yaml](tcp_03_flusso_ed_errori.yaml) | 24000 byte, buffer server 4000 byte, lettura 2000 byte/s, tre perdite | Distinguere controllo di flusso e recupero degli errori; SACK; RTO del primo segmento perso |
| [tcp_04_congestione_e_rto.yaml](tcp_04_congestione_e_rto.yaml) | 2 MB decimali, ricevitore veloce, due perdite intermedie e una finale | Slow start, congestion avoidance, fast recovery e ripartenza dopo RTO |

```sh
./generate.sh examples/tcp_01_server_lento.yaml tcp_01_server_lento
./generate.sh examples/tcp_02_perdite_contenute.yaml tcp_02_perdite_contenute
./generate.sh examples/tcp_03_flusso_ed_errori.yaml tcp_03_flusso_ed_errori
./generate.sh examples/tcp_04_congestione_e_rto.yaml tcp_04_congestione_e_rto
```

Domande proposte:

1. **Consumatore lento:** perché il mittente si ferma anche senza perdite?
   Individuare gli annunci di finestra zero, gli aggiornamenti e la ripresa.
   Confrontare la durata con `app_bytes_to_send / app_read_rate_server`.
2. **Perdite contenute:** individuare i segmenti persi e gli ACK che giustificano
   le ritrasmissioni. Distinguere un nuovo ACK da un aggiornamento della finestra.
3. **Flusso ed errori:** ricostruire i buchi nelle sequenze, i blocchi SACK e
   distinguere attese dovute alla finestra da attese dovute alla perdita.
   Il primo segmento perso non può produrre tre dupACK, perché la cwnd parte da 1 MSS.
4. **Congestione e RTO:** confrontare le raffiche iniziali e successive alle
   perdite. Spiegare perché la perdita dell'ultimo segmento richiede il timeout.
   L'RTO si conta dall'avvio/riavvio del timer, non necessariamente dall'invio
   originale del segmento poi ritrasmesso.

Il campo Window è `rwnd`, non `cwnd`. Per l'ultimo esercizio usare il grafico
Time-Sequence e la stima dei byte in volo per una ricostruzione qualitativa:
la cwnd interna non è osservabile direttamente nel PCAP. Considerare sempre
anche la finestra del ricevitore e il limite di banda del collegamento.
Gli indici di perdita dell'ultimo YAML sono stati verificati con questi
parametri; cambiando dimensioni, MSS o perdite va ricontrollato che la perdita
finale cada ancora sull'ultimo segmento.
