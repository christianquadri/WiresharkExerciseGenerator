# WiresharkExerciseGenerator

Genera offline esercizi TCP, HTTP/1.1 e UDP riproducibili, con lo stack di rete di
**ns-3.44**. Python legge i file YAML e scrive PCAP e soluzioni; un piccolo
programma C++ esegue gli scambi socket. Non servono accesso alla rete durante
la generazione, privilegi di amministratore o catture live.

## Avvio con Docker (consigliato)

Servono solo Docker e Docker Compose. Dalla cartella del progetto:

```sh
./generate.sh
```

Il primo avvio compila automaticamente l'immagine e ns-3 (serve Internet e può
richiedere qualche minuto). Gli avvii successivi riutilizzano l'immagine e
funzionano offline. Gli output sono nelle normali cartelle `out/pcap_output/`
e `out/solutions/` del computer.

Per scegliere un altro YAML, il prefisso di output e il seed:

```sh
./generate.sh exams/exam_20260925.yaml esame --seed 123
```

Il percorso YAML è relativo alla cartella del progetto; gli argomenti dopo il
prefisso sono inoltrati al generatore. Anche i file in `exams/` sono disponibili
nel container, senza essere copiati nell'immagine.

Gli stessi comandi senza launcher:

```sh
mkdir -p out
docker compose build
docker compose run --rm generator
# Configurazione personalizzata: il progetto è montato in /inputs.
docker compose run --rm generator -f /inputs/examples/exercise_specification.yaml -o exercise1
```

Compose legge il codice Python del generatore e gli YAML direttamente dal
progetto. Dopo modifiche a ns-3, alle dipendenze Python o al Dockerfile,
ricompilare con `docker compose build`.
Il container non apre porte e ha la rete disattivata durante la generazione.
Su Linux il launcher usa UID/GID dell'utente per i file prodotti; usando Compose
direttamente si possono impostare `LOCAL_UID` e `LOCAL_GID` (default 1000).

Per usare soltanto Docker:

```sh
docker build -t wireshark-exercises .
mkdir -p out
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD:/inputs:ro" -v "$PWD/out:/app/out" wireshark-exercises
```

## Installazione

Servono Python **3.12+**, un compilatore C++20 e `make` oppure Ninja.
Su macOS è sufficiente avere i Command Line Tools di Xcode; su Linux servono
il compilatore e gli strumenti di compilazione della distribuzione.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install cmake ninja
python ns3/build.py
```

L'ultimo comando scarica il tag ufficiale ns-3.44, verifica SHA-256 e compila
solo i moduli necessari, senza binding Python. Sorgenti, librerie ed eseguibile
rimangono in `.ns3/`, ignorata da Git. Il primo build richiede accesso a Internet;
le generazioni successive funzionano offline. Per usare sorgenti già scaricati:

```sh
python ns3/build.py --source /percorso/ns-3.44
```

Il percorso indicato viene modificato dalle piccole integrazioni descritte
sotto. Non usare una copia condivisa con altri esperimenti.

## Generazione

Il comando e i nomi degli output sono quelli precedenti:

```sh
python -m wireshark_exercise_generator.main_generator \
  -f examples/exercise_specification.yaml -o exercise1
```

Output:

- `out/pcap_output/exercise1.pcap`
- `out/solutions/exercise1_solutions.txt` (inglese)
- `out/solutions/exercise1_solutions_it.txt` (italiano)

`--seed 123` sovrascrive il seed YAML. A parità di YAML, seed e build del
backend, PCAP e soluzioni sono riproducibili byte per byte. Non si promette
identità tra versioni diverse di ns-3 o piattaforme differenti. I PCAP precedenti
non vengono riprodotti: ora i pacchetti provengono dal vero modello TCP.

L'eseguibile predefinito è `.ns3/build/exercise-runner`; si può indicare un altro
build con `--ns3-runner /percorso/exercise-runner` oppure `WIRESHARK_NS3_RUNNER`.
Deve essere compilato con le stesse integrazioni. Le dipendenze Python sono in
`requirements.txt`; CMake e Ninja servono soltanto alla compilazione.

## Modello degli esercizi

Ogni flusso è una simulazione isolata `client — router — server`, con link da
10 Mbit/s e ritardo di propagazione configurabile tramite `propagation_delay_ms`
(default: 5 ms per link, uguale nelle due direzioni). Con due link il ritardo
di sola propagazione è 2 × valore in un verso e 4 × valore per l’RTT. I flussi si sovrappongono nel PCAP: il parametro globale
`flow_overlap_ms` (default 20 ms) anticipa l'inizio del successivo rispetto
all'ultimo pacchetto del precedente. Per flussi più corti l'anticipo è limitato
alla durata del flusso. Con 0 si torna alla separazione di duration + 1 secondo.
Non condividono code o congestione. Nell'unione delle catture sovrapposte si
assegnano ID IPv4 distinti ai datagrammi frammentati e si ricalcola il checksum IP;
i byte TCP restano invariati. Questo evita collisioni di riassemblaggio fra
stack IP simulati indipendentemente (massimo 65536 datagrammi frammentati per
coppia di IP e protocollo nel PCAP unito). TCP Reno (`TcpLinuxReno` con `TcpClassicRecovery`), con cwnd iniziale di 1 MSS, gestisce handshake,
sequenze, ACK, controllo di flusso e congestione, SACK, timer, ritrasmissioni e FIN.

- **TCP_client_server**: upload dal client, con buffer del server e lettura
  applicativa a velocità configurabile. Con `app_bytes_to_send_server` il server
  invia dati in parallelo sulla stessa connessione, con perdite configurabili
  in entrambi i versi. [Esempio](examples/tcp_06_bidirezionale.yaml).
- **HTTP_request_reply**: vera GET HTTP/1.1 con Host e risposta 200, body testuale,
  Content-Length e Connection: close. Richiesta e risposta attraversano socket
  TCP e possono essere segmentate. `init_client_window` configura il buffer di
  ricezione del client (default 131072 byte), `init_server_window` quello del
  server; entrambi sono disponibili anche negli esercizi TCP.
  `app_read_rate_client` limita la lettura della risposta HTTP in byte/s,
  permettendo di studiare riempimento del buffer, Zero Window e riapertura;
  il default 0 mantiene la lettura immediata.
- **HTTP_get_then_post**: GET e risposta 200 con body testuale generato dal seed,
  seguite da POST e risposta 201 sulla stessa connessione HTTP/1.1.
  [Esempio](examples/http_get_post.yaml).
- **UDP_command_echo**: il client invia un blocco del comando a ogni spazio,
  includendolo nel payload, poi invia l'ultima parola. Il server restituisce
  ciascun datagramma ricevuto senza modifiche. Il comando è testo e non viene
  eseguito. Si possono perdere datagrammi o singoli frammenti IP, senza
  ritrasmissioni. Le soluzioni riportano anche il testo effettivamente ricevuto
  dal server e gli echo arrivati al client. Configurazione ed esempi in
  [examples/readme.md](examples/readme.md#udp-comando-ed-echo).

La cattura è sul link di accesso del client. Il file finale contiene IPv4
(`DLT_RAW`), senza header Ethernet inventati. Per HTTP il router può frammentare
la risposta sul collegamento verso il client. `max_ip_payload` (anche
`MAX_IP_PAYLOAD`) significa **MTU − 20 byte**, con IPv4 senza opzioni;
`ip_fragsize` rimane un alias compatibile. Il limite si applica all'uscita del
router verso il client; l'accesso del server e l'uscita del client hanno MTU
65535. `ip_frag: false` disattiva questo limite. I frammenti non finali hanno
payload multiplo di 8: osservare una lunghezza non dimostra da solo il limite
esatto del link. L'MSS è un limite TCP distinto, uguale nei due endpoint.

Negli esercizi TCP e HTTP le perdite configurate riguardano solo segmenti TCP con dati, prima della
frammentazione delle risposte; SYN, ACK puri e FIN senza dati sono preservati.
Una perdita in uscita dal client compare nella sua cattura; una risposta persa
prima del router non compare. Le soluzioni riportano comunque entrambi gli
eventi dalla simulazione. Gli indici di perdita contano anche le ritrasmissioni.

Le soluzioni riportano i parametri e gli eventi del simulatore, tra cui perdite,
ritrasmissioni e completamento applicativo. Per esaminare sequenze, ACK,
finestre, opzioni TCP e frammenti IP, aprire il PCAP in Wireshark.
Se lo scambio non termina entro `duration`, il comando fallisce senza
pubblicare nuovi output parziali: si può aumentare il tempo o ridurre le perdite.

La chiusura applicativa attende il riscontro di tutti i dati prima di inviare un
FIN separato e viene eseguita dopo il ritorno dalle callback del socket. Questo
evita gli ACK ridondanti che ns-3.44 può emettere con dati e FIN insieme o con
una Close chiamata durante la notifica del FIN. Il PCAP non viene filtrato.

## Integrazioni minime a ns-3.44

`ns3/build.py` applica in modo idempotente sei modifiche a `TcpSocketBase`:

1. Annuncia l'MSS configurato nei SYN. ns-3.44 possiede `TcpOptionMSS` ma non
   la emette. I nostri endpoint hanno sempre lo stesso MSS: non si introduce
   una negoziazione di MSS asimmetrici.
2. Annuncia con ACK la finestra riaperta dalle letture applicative, quando
   recupera almeno min(MSS, metà buffer) o torna a poter annunciare spazio
   per un intero segmento. Questo evita stalli con lettori lenti.

3. Permette di scegliere lo shift Window Scale tramite `window_scale` (0–14)
   anziché calcolarlo automaticamente dal buffer. `window_scaling: false`
   disabilita l'opzione; i default precedenti restano invariati. Il valore è
   simmetrico e non aumenta la capacità dei buffer né la cwnd.

4. Distingue gli aggiornamenti di finestra dai dupACK quando SACK è disabilitato:
   un ACK con finestra diversa dal precedente non attiva Limited Transmit o
   Fast Retransmit. Il recupero delle perdite reali rimane abilitato.

5. Usa `rto_timer` come timeout fisso per dati, SYN e FIN, senza adattamento
   all'RTT né backoff dopo perdite ripetute. È una semplificazione didattica
   esplicita: non riproduce la gestione adattiva dell'RTO del TCP reale.

6. Spegne il timer RTO quando tutti i byte trasmessi sono riscontrati, anche
   se restano dati non ancora inviati nel buffer applicativo. Un invio dopo
   un'attesa per la finestra avvia quindi un timeout completo, senza ereditare
   la scadenza precedente. Il timer resta attivo se ci sono byte trasmessi
   ancora da riscontrare; una ritrasmissione non aggiunge nuovi byte in volo.

I buffer client e server devono essere almeno pari a MSS: il mittente ns-3.44 può
rimanere fermo se la finestra iniziale è inferiore a un segmento. Questo caso
viene rifiutato dalla validazione, senza aggiungere altre modifiche allo stack.

Il resto di TCP/IP rimane quello di ns-3. Timestamp ed ECN sono disattivati;
MSS, SACK e window scaling sono gestiti negli scenari. `rto_timer` indica il
**RTO fisso**, in secondi, per entrambi gli endpoint. Gli ACK che avanzano
riavviano il timer se restano dati in volo; non c’è un timer indipendente per
ogni segmento. Il valore non raddoppia dopo un timeout. `fast_retx: false`
disabilita la soglia di fast retransmit e limited transmit, conservando gli ACK
e il recupero tramite timeout.

## Verifiche

```sh
python -m unittest discover -s tests -v
```

I test includono ricostruzione dei byte HTTP, checksum TCP dopo riassemblaggio IP,
MSS nei SYN, perdite nelle due direzioni, finestre piccole, recupero senza fast
retransmit, fallimento TCP per perdita totale e riproducibilità degli output.
Per UDP verificano blocchi ed echo, checksum, perdite nei due versi e scarto
dell'intero datagramma quando manca un frammento. I test
di integrazione vengono saltati se il backend non è ancora compilato.

Configurazione completa: [examples/readme.md](examples/readme.md).
Riferimenti: [modello TCP ns-3](https://www.nsnam.org/docs/release/3.44/models/html/tcp.html),
[sorgenti ufficiali](https://github.com/nsnam/ns-3-dev-git/tree/ns-3.44).

## Tempi delle soluzioni e Wireshark

I tempi della **Ground truth** sono espressi in secondi rispetto al primo
frame dell'intero PCAP, anche negli esercizi con più flussi. In Wireshark si
può usare **Seconds Since Beginning of Capture** per lo stesso riferimento.
L'arrotondamento configurato da `timestamp_precision_s` riguarda i frame del
PCAP. I tempi degli eventi mantengono la precisione del simulatore e possono
essere negativi se l'arrotondamento sposta in avanti il primo frame.

Il tempo di una perdita indica quando il simulatore scarta il pacchetto in rete.
Nel verso client→server il PCAP mostra l'invio precedente alla perdita. Nel
verso server→client la cattura mostra soltanto i pacchetti che arrivano al
client. `COMPLETE` indica la fine della simulazione. La chiusura TCP è visibile
nei frame FIN/ACK.
