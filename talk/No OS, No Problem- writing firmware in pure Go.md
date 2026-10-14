Qual’e’ il vostro sistema operativo preferito? Qualche variante particolare di Linux? BSD? macOS?

Io non ne ho uno preferito, perché preferisco non averne!

Questi sono appunti estesi. L'ordine del talk, gli estratti da mostrare e le note per la demo sono nel file `No OS, No Problem.slide`.

Prima di entrare nel runtime vi faccio vedere cosa ho costruito: f2do, un autenticatore FIDO2 scritto in Go per la USB Armory Mk II. Il token è implementato sia come programma Linux sia come firmware bare metal. I due entry point usano gli stessi package di protocollo; cambiano l'I/O USB e il backend delle credenziali. Alla fine vedremo la registrazione di una passkey e il login sulla board.

La foto nella prima slide del progetto è per ora un gatto: `graphics/hardware-placeholder.png` riserva lo spazio per una foto dei componenti hardware. Una foto orizzontale 16:9 può sostituire direttamente quel file.

Prompt del placeholder, generato con ImageGen integrato:

> Use case: photorealistic-natural. Asset type: temporary photo placeholder in a technical conference slide, later replaced by a hardware photograph. Primary request: one cute tabby kitty sitting on a simple light neutral surface. Style: natural, candid photography with soft daylight and realistic fur. Composition: landscape 16:9, the entire kitty clearly visible near the center, clean uncluttered background. Constraints: no text, no logos, no watermark, no hardware or electronics. This is a playful temporary placeholder, keep it simple.

Quello di cui parlerò oggi è un esperimento che ho portato avanti per alcuni anni in realtà, che esplora i confini entro i quali Go come linguaggio di programmazione può inserirsi nel contesto di un sistema embedded.

Il compilatore ufficiale di Go supporta una pletora di architetture e sistemi operativi, alcune davvero oscure (chi usa s390x in produzione?!).

Uno dei target che pero’ e’ sempre mancato e’ un target che permette ad un utente di creare applicazioni “freestanding”, ovvero software in grado di eseguire senza supporto da parte di alcun sistema operativo.

Oggi come oggi produrre software freestanding e’ stata una proprietà’ di alcuni dei più’ vecchi e’ diffusi linguaggi di programmazione come C e C++, utilizzando la loro vicinanza al metallo come modo per inserire nel binario finale quel poco di assembly che basta per inizializzare l’hardware.

In effetti, buona parte dei firmware attualmente in esecuzione nel mondo intero sono essenzialmente programmi freestanding scritti in C o C++.

In letteratura classica, unire quel tanto che basta a far dialogare la propria app con l’hardware senza utilizzo di un sistema operativo completo e’ una tecnica chiamata “unikernel”.

Degli esempi classici di unikernel sono tutti i software che utilizzano NetBSD’s rump kernel (https://man.netbsd.org/rumpkernel.7) oppure MirageOS (https://mirage.io/).

In Go fare qualcosa di simile è fondamentalmente impossibile.

Il compilatore, per quanto produca un eseguibile binario, resta comunque ancorato al sistema operativo di riferimento in quanto il runtime necessita di tutte le primitive di memory management, thread e process management per funzionare.

Questa e’ anche una delle differenze fondamentali fra Go e Rust: fare il 99% del lavoro di memory management a compile time permette di creare binari freestanding molto più facilmente.

Tutto questo pero’ non ha fermato persone molto capaci dall’esplorare questo dominio.

Oggi come oggi e’ possibile utilizzare Go per scrivere sia firmware che unikernels utilizzando due compilatori un po’ particolari:

- TinyGo (https://tinygo.org/), che implementa la spec di Go in un nuovo compilatore che mira a supportare esplicitamente sistemi embedded
- TamaGo (https://github.com/usbarmory/tamago), che invece e’ un patchset per il compilatore ufficiale di Go

Prima di andare avanti vale la pena capire quali siano le differenze fondamentali fra TinyGo e TamaGo, perché nonostante risolvano apparentemente lo stesso problema lo fanno partendo da due direzioni praticamente opposte.

TinyGo è, a tutti gli effetti, un nuovo compilatore Go. Riutilizza alcune parti del tooling ufficiale, ma usa LLVM per generare il codice macchina e implementa un proprio runtime, con un proprio allocator, un proprio scheduler e proprie implementazioni di alcune parti della standard library particolarmente legate al runtime.

Questo gli permette di fare cose che con il compilatore ufficiale sarebbero estremamente difficili, come generare binari molto piccoli e funzionare su microcontrollori con quantità quasi ridicole di RAM.

Il tradeoff è che il runtime non è quello ufficiale di Go e alcune feature del linguaggio e della standard library hanno necessariamente comportamenti o limitazioni differenti.

TamaGo parte praticamente dalla direzione opposta. Prende la distribuzione ufficiale di Go e la modifica il minimo indispensabile per aggiungere un nuovo sistema operativo, `GOOS=tamago`.

L'obiettivo è mantenere il compilatore, il runtime e la standard library di Go il più possibile intatti, aggiungendo quel minimo di supporto necessario a farli funzionare direttamente sull'hardware. Il framework è quindi composto da una distribuzione Go modificata, package per il supporto ai processori e ai SoC e package specifici per le board.

Ed è una distinzione importante, ma non vorrei neanche far passare l'idea che uno dei due approcci sia quello giusto e l'altro quello sbagliato. Sono entrambi progetti molto belli, semplicemente ottimizzano per problemi differenti. Se voglio scrivere firmware per un Cortex-M con pochissima RAM e flash, TinyGo probabilmente ha molto più senso; se invece ho un SoC relativamente potente e voglio utilizzare quanto più possibile il runtime, il tooling e l'ecosistema Go senza mettere Linux sotto alla mia applicazione, TamaGo diventa estremamente interessante.

---

A questo punto rimane comunque una domanda abbastanza legittima: perché dovrei fare tutta questa fatica per eliminare un sistema operativo che, tutto sommato, funziona benissimo?

La prima risposta è abbastanza banale: meno codice. Ovviamente "meno codice uguale meno bug" non è una legge matematica, ma se il mio firmware deve leggere qualche periferica, parlare USB, fare della crittografia e poco altro, portarmi dietro un kernel Linux, una libc, un init system, un filesystem, una shell e tutto il resto significa aggiungere una quantità enorme di software che non contribuisce direttamente al problema che sto cercando di risolvere. E ogni componente è qualcosa che devo configurare, aggiornare, mantenere e, potenzialmente, difendere.

Questo porta direttamente al secondo punto, che è la riduzione dell'attack surface. Naturalmente questo non rende automaticamente il sistema sicuro, ma mi permette almeno di partire da una superficie molto più piccola.

Una architettura simile rende possibile trattare la propria applicazione, il proprio sistema, in modo olistico: la distanza fra "ho ricevuto questi byte dal controller USB" e "questa funzione Go deve processarli" può diventare sorprendentemente corta.

Quando buona parte dello stack è codice che posso effettivamente leggere, capire e modificare, diventa anche molto più semplice costruire sistemi estremamente specifici. Posso scegliere esattamente quali componenti devono esistere e quali no e, come conseguenza, posso anche utilizzare meno risorse hardware.

A questo punto però sorge un'altra domanda: perché fare tutto questo in Go? Perché non usare C, C++, che sono strumenti decisamente più convenzionali per questo genere di lavoro?

Per me una delle risposte più interessanti è banalmente che posso utilizzare praticamente gli stessi strumenti con cui scrivo tutto il resto del mio software: `go build`, `go test`, il profiler, il fuzzer, il package manager, lo stesso editor e lo stesso language server.

Posso prendere una parte del mio firmware che non dipende direttamente dall'hardware e testarla sul mio laptop come un normalissimo package Go, e questo secondo me è un superpotere abbastanza sottovalutato. Il firmware tradizionalmente è un ambiente dove il feedback loop può diventare facilmente "compilo, flasho, riavvio, non funziona, attacco il debugger, riprovo". Con Go posso invece strutturare il sistema in modo che buona parte della logica non sappia assolutamente nulla dell'hardware sul quale verrà eseguita.

Questo significa, per esempio, che posso scrivere il parser di un protocollo sul mio Mac, scrivergli dei test, fuzzarlo e poi prendere esattamente lo stesso package e compilarlo dentro al firmware. Per un parser che processa input completamente controllato da un host, il fuzzing è una proprietà piuttosto interessante.

Poi naturalmente abbiamo type safety e memory safety: ci pensa il Go runtime per me. Questo non rende magicamente il software sicuro — esiste `unsafe`, esistono le data race ed esiste sempre la possibilità di scrivere semplicemente codice sbagliato — ma elimina intere classi di bug estremamente comuni nel firmware tradizionale.

E infine abbiamo goroutine e channel, che sono una delle ragioni per cui trovo questo approccio così interessante.

---

## Intermezzo: cosa serve per avere Go su bare metal?

La domanda a questo punto non è tanto se Go sia in grado di generare codice per ARM o amd64, ma cosa serva effettivamente al runtime per funzionare quando sotto non c'è più un sistema operativo.

Ed è proprio qui che TamaGo diventa particolarmente interessante, perché buona parte del lavoro consiste nel capire quali servizi il runtime si aspetti normalmente dall'OS e nel fornire solo quelli strettamente necessari.

Togliere il sistema operativo, infatti, non significa togliere le responsabilità del sistema operativo. Qualcuno deve comunque inizializzare il processore, dire al runtime dove si trova la RAM, fornire un clock, gestire gli interrupt, mettere a disposizione una sorgente di entropy, permettere al runtime di stampare qualcosa e, nel caso di sistemi multiprocessore, fornire gli execution context sui quali lo scheduler possa eseguire codice.

Quello che TamaGo fa è prendere questo confine fra runtime e sistema operativo e renderlo estremamente piccolo ed esplicito: definisce, in pratica, il minimo mondo che il runtime Go si aspetta di trovare sotto di sé.

### Boot

Il primo problema è naturalmente il boot. Su una macchina normale, quando lanciamo un programma Go, sono già successe tantissime cose: il firmware ha inizializzato l'hardware, è partito un bootloader, è partito un kernel, il kernel ha creato un processo, preparato il suo address space, creato almeno un thread e caricato l'eseguibile. Solo parecchio dopo arriviamo dentro al runtime Go e, infine, dentro al nostro `main`.

Su bare metal non abbiamo niente di tutto questo, quindi TamaGo deve costruire una piccola sequenza di bootstrap che porta la CPU dallo stato iniziale a uno stato nel quale il runtime possa funzionare normalmente.

La distribuzione Go modificata aggiunge `GOOS=tamago`; il package di board o l'applicazione fornisce i hook richiesti tramite `runtime/goos`. Non è il compilatore a conoscere ogni clock, sorgente casuale o console: sono funzioni del supporto alla piattaforma. Nel runtime interface di TamaGo questo confine è abbastanza visibile. Esiste una prima fase di inizializzazione della CPU, `CPUInit`, seguita da `Hwinit0`, che viene eseguita prima che il runtime abbia completato il proprio setup. In questa fase il "mondo Go" non è ancora completamente vivo: in particolare non posso assumere che il memory allocator sia disponibile, quindi il codice eseguito qui deve essere estremamente minimale.

Successivamente il runtime inizializza le proprie strutture fondamentali e arriva a `Hwinit1`, dove l'ambiente è ormai molto più simile al normale Go e può continuare l'inizializzazione dell'hardware.

Semplificando parecchio, il percorso è qualcosa del genere:

```text
reset / boot ROM
       ↓
entry point
       ↓
CPUinit
       ↓
Hwinit0
       ↓
Go runtime startup
       ↓
Hwinit1
       ↓
package init
       ↓
main.main
```

Non è particolarmente importante, almeno per questo talk, entrare nel dettaglio di come ARM, amd64 o RISC-V effettuino esattamente questo bootstrap. La cosa interessante è che prima di poter eseguire normale codice Go bisogna creare manualmente le condizioni necessarie perché il runtime possa esistere.

### Memoria

Il secondo problema è la memoria. Su Linux il runtime Go vede uno spazio di indirizzamento virtuale e, quando ha bisogno di altra memoria, può chiedere al sistema operativo di mappargliela. Su bare metal il modello è molto più semplice: questa è la RAM, comincia qui ed è grande così.

Il supporto alla piattaforma descrive quindi al runtime la memoria disponibile attraverso parametri come `RamStart`, `RamSize` e `RamStackOffset`, che indicano dove comincia la RAM utilizzabile, quanto è grande e dove deve vivere lo stack iniziale.

Da quel momento in poi, però, il memory manager continua ad essere quello vero di Go. L'heap allocator continua ad essere quello di Go, gli stack delle goroutine continuano ad essere quelli di Go e il garbage collector continua ad essere quello di Go.

Quello che cambia è il layer più basso attraverso il quale il runtime normalmente ottiene memoria dal sistema operativo. TamaGo riutilizza sostanzialmente il modello del port Plan 9 del runtime Go, con una differenza importante: non serve neanche una chiamata tipo `brk` per estendere lo spazio disponibile al processo, perché non esiste un processo e non esiste un sistema operativo a cui chiedere memoria. La RAM è già tutta a disposizione del firmware.

Questo e' un dettaglio importante, perche' sottolinea ancora di piu' come TamaGo cerchi di lasciare il piu' invariato possibile il Go runtime, tenendo l'asticella della compatibilita' con software terze parti altissima.

### Concorrenza

Poi arriviamo alla concorrenza. Una goroutine non è un thread del sistema operativo: il runtime Go possiede già il proprio scheduler e internamente ragiona principalmente in termini di G, M e P. Una G è una goroutine, una M è un execution thread sul quale può girare codice Go e una P rappresenta le risorse dello scheduler necessarie per eseguire quel codice.

Su Linux una M corrisponde normalmente a un thread del kernel, ma su bare metal il kernel non esiste. La cosa interessante è che le goroutine continuano comunque a funzionare perché è già il runtime a schedularle.

Su un sistema single-core posso quindi avere centinaia o migliaia di goroutine multiplexate sullo stesso contesto di esecuzione. Una goroutine aspetta su un channel, un'altra diventa runnable e lo scheduler la esegue; una goroutine chiama `time.Sleep`, viene parcheggiata e ne viene eseguita un'altra. Tutto questo machinery esiste già nel runtime Go, quindi TamaGo non deve inventarsi un RTOS per far funzionare le goroutine.

Deve però adattare alcune assunzioni che lo scheduler normalmente fa sui thread forniti dal sistema operativo. In TamaGo le M sono persistenti e viene imposto `M <= P`: sostanzialmente ogni CPU può avere al massimo un execution thread del runtime associato. Se la piattaforma ha più processor, esiste poi un hook con il quale il supporto hardware può fornire ulteriori execution context allo scheduler.

C'è anche un'altra differenza importante: TamaGo non implementa l'asynchronous preemption delle goroutine. Su un normale sistema Go moderno il runtime può interrompere asincronamente una goroutine che sta occupando una CPU; in TamaGo lo scheduling avviene invece attraverso i normali safe point e tutte le situazioni nelle quali una goroutine blocca o restituisce il controllo al runtime.

Posso quindi continuare tranquillamente a scrivere:

```go
go usbLoop()
go blinkLED()
go processRequests()
```

senza avere Linux o un RTOS sotto. Devo semplicemente ricordarmi che sto lavorando in un execution model bare metal e che una goroutine che riesce a non restituire mai il controllo allo scheduler può creare problemi.

### Tempo

Un altro servizio fondamentale è il tempo. Una cosa semplice come:

```go
time.Sleep(100 * time.Millisecond)
```

richiede in realtà che da qualche parte esista una sorgente monotonic di tempo.

Su un normale sistema operativo è il kernel a fornirla; in TamaGo è il supporto alla piattaforma che implementa `Nanotime`, tipicamente leggendo direttamente un timer del processore o del SoC.

Da questo singolo hook torna a funzionare tutta una quantità di machinery del runtime: timer, deadline, sleep e parti dello scheduler.

Il supporto hardware può anche implementare un meccanismo di idle. Se non esistono goroutine runnable e il runtime sa quando scadrà il prossimo timer, può comunicare alla piattaforma che non ha niente da fare fino a quel momento. La piattaforma può quindi programmare un timer e mettere la CPU in uno stato di wait-for-interrupt, risvegliandola solo quando succede qualcosa di interessante.

Quindi anche una normale `time.Sleep` può arrivare, attraverso diversi layer del runtime, fino al power management fisico della CPU.

### Console

Poi rimangono una serie di servizi meno spettacolari ma comunque indispensabili.

Il runtime deve, per esempio, avere un modo per stampare qualcosa durante il boot o in caso di panic. Non esiste stdout nel senso Unix del termine e non esistono file descriptor reali, quindi la piattaforma fornisce una primitive minimale, `Printk`, che tipicamente finisce direttamente su una UART.

In effetti il supporto alle syscall è praticamente inesistente. Il runtime deve poter emettere output verso stdout e stderr, ma tutto il resto che normalmente associamo a un sistema operativo semplicemente non esiste se non lo implementiamo noi.

### Randomness

Lo stesso vale per la random generation.

`crypto/rand` su Linux finisce prima o poi per appoggiarsi al kernel; su bare metal non abbiamo un kernel, quindi il supporto al SoC deve collegare gli hook del runtime al generatore casuale disponibile sull'hardware.

Una volta fatto questo, però, il package `crypto/rand` continua a funzionare esattamente come dovrebbe, e il codice che genera una chiave ECDSA non ha bisogno di sapere quale registro del SoC contiene i random data.

Mettendo insieme tutti questi pezzi, il runtime contract di TamaGo assomiglia grossomodo a questo:

```text
                    applicazione
                         │
                  standard library
                         │
                 ┌─────────────┐
                 │ Go runtime  │
                 │             │
                 │ GC          │
                 │ allocator   │
                 │ goroutines  │
                 │ channels    │
                 │ scheduler   │
                 │ timers      │
                 └──────┬──────┘
                        │
                runtime / goos
                        │
        ┌───────────────┼────────────────┐
        │               │                │
     CPU init          RAM            nanotime
     threading         RNG            console
     interrupts        idle/wake      exit
        │               │                │
        └───────────────┼────────────────┘
                        │
                  SoC / board code
                        │
                     hardware
```

Il punto fondamentale è che non abbiamo riscritto Go per farlo diventare un runtime embedded. Abbiamo implementato il minimo ambiente necessario perché il normale runtime Go possa vivere senza un sistema operativo.

Una volta superato quel confine, torna ad essere sorprendentemente tanto normale Go. Ho il garbage collector, le goroutine, i channel, `crypto`, `encoding`, `io`, buona parte della standard library, i package, i test e il fuzzing.

Quello che normalmente sarebbe:

```text
app
 ↓
Go
 ↓
Linux
 ↓
driver
 ↓
hardware
```

diventa qualcosa di molto più vicino a:

```text
app
 ↓
Go
 ↓
runtime contract minimale
 ↓
driver
 ↓
hardware
```

Naturalmente, se voglio USB devo avere un driver USB, se voglio Ethernet devo avere un driver Ethernet e se voglio parlare con una flash SPI devo avere il codice necessario a pilotarla. Il sistema operativo non esiste più per farlo al posto mio.

Ed è proprio questa la proprietà che stavamo cercando: il firmware finisce per assumersi alcune delle responsabilità che normalmente assoceremmo a un sistema operativo, ma implementa esclusivamente quelle di cui questa specifica applicazione ha bisogno.

---

A questo punto è anche abbastanza facile capire perché TamaGo mi abbia incuriosito. Posso costruire un sistema molto piccolo, con un attack surface ridotto, scritto quasi interamente in Go, mantenendo comunque il vero runtime del linguaggio e buona parte della standard library.

Questa cosa si è incastrata particolarmente bene con un'altra mia ossessione: FIDO2 e le passkey.

Ormai probabilmente tutti abbiamo utilizzato una passkey almeno una volta. Dietro quello che dal punto di vista dell'utente è semplicemente "tocca questo bottone ed entra" c'è in realtà uno stack di protocolli abbastanza elegante.

FIDO2 è fondamentalmente l'incontro fra WebAuthn e CTAP.

WebAuthn è la parte che vive fra il sito, il browser e la piattaforma, ed è l'API che permette a un servizio di chiedere di creare una nuova credenziale o di autenticare un utente.

CTAP, Client To Authenticator Protocol, è invece il protocollo con il quale la piattaforma parla con un authenticator, che può essere una security key USB, un telefono, un dispositivo NFC o qualcosa di simile.

Dal punto di vista crittografico l'idea di base è piuttosto semplice. Durante la registrazione l'authenticator crea una coppia di chiavi, mantiene la chiave privata e restituisce al servizio la chiave pubblica.

Quando successivamente voglio autenticarmi, il server produce una challenge e l'authenticator firma i dati necessari all'autenticazione usando la chiave privata. Il server può quindi verificare la firma usando la chiave pubblica.

Non abbiamo quindi il modello classico della password, nel quale il server e l'utente condividono in qualche modo lo stesso secret. Inoltre la credenziale è legata alla Relying Party per la quale è stata creata, che è una delle proprietà che rende FIDO particolarmente resistente al phishing.

Da qui è nato il progetto che volevo costruire: una YubiKey fatta in casa.

Qui però serve un disclaimer abbastanza importante: quello che vi sto mostrando non è una security key production ready. Non metterei qui dentro le chiavi del mio conto corrente e probabilmente non dovreste farlo nemmeno voi.

Una security key vera deve preoccuparsi di secure boot, protezione delle chiavi, side-channel attack, fault injection, rollback, storage persistente affidabile, PIN, user presence, user verification, provisioning, aggiornamenti e un numero abbastanza deprimente di altri dettagli, alcuni dei quali toccheremo verso la fine del talk.

Questo progetto nasce per un motivo diverso: volevo capire cosa succede realmente quando inserisco una security key USB dentro al computer e il browser improvvisamente mi chiede di toccarla. E il modo migliore che conosco per capire un protocollo è provare a implementarlo.

---

Quindi partiamo dal basso, da USB.

Quando inserisco una FIDO security key nel computer, il browser non apre magicamente una connessione verso "una YubiKey". Dal punto di vista del sistema operativo è prima di tutto un dispositivo USB e FIDO usa come transport USB HID, Human Interface Device, la stessa infrastruttura utilizzata storicamente da tastiere, mouse e altri dispositivi di input.

È una scelta molto pratica perché HID è già supportato praticamente ovunque, quindi non devo installare un driver specifico solo per parlare con una security key.

Sopra HID, CTAP definisce poi un proprio protocollo di framing, CTAPHID.

Nel caso classico abbiamo report HID da 64 byte, mentre un messaggio CTAP può naturalmente essere molto più grande e deve quindi essere frammentato.

Il primo packet contiene qualcosa del genere:

```text
+----------+---------+---------+-------------------+
| CID      | COMMAND | LENGTH  | DATA              |
| 4 bytes  | 1 byte  | 2 byte | fino a 57 byte    |
+----------+---------+---------+-------------------+
```

Se il messaggio non ci sta arrivano uno o più continuation packet:

```text
+----------+----------+---------------------------+
| CID      | SEQUENCE | DATA                      |
| 4 bytes  | 1 byte   | fino a 59 byte            |
+----------+----------+---------------------------+
```

Una delle prime cose che il firmware deve fare è quindi qualcosa di molto poco glamour: ricevere packet USB, riconoscere il channel, controllare la sequence e ricostruire il messaggio originale.

Prima di poter parlare realmente CTAP esiste anche una piccola fase di inizializzazione nella quale client e authenticator negoziano un Channel ID. Da quel momento in poi abbiamo un canale logico sul quale inviare i nostri comandi.

Una volta stabilito questo canale, abbiamo creato una pipe che ci permette di trasportare byte dentro e fuori il nostro authenticator: possiamo fare quello che ci va!

CTAP definisce alcuni comandi di base che un autenticatore deve implementare, il piu' importante dei quali e' `CTAPHID_CBOR`.

Il contratto di questo comando definisce CBOR come il formato di comunicazione per dati CTAP2, a tutti gli effetti possiamo vederlo come JSON ma binario.

All'interno dei byte CBOR che vengono spediti da e verso l'autenticatore, definiamo un ulteriore protocollo per l'implementazione del machinery logico e crittografico necessario per creare ed utilizzare passkeys:

- `authenticatorGetInfo` permette al client di capire chi siamo e quali feature supportiamo.
-`authenticatorMakeCredential` crea una nuova credenziale.
- `authenticatorGetAssertion` utilizza una credenziale esistente per produrre un'asserzione di autenticazione.

Alla fin fine, quello che ci ritroviamo non e' altro che uno stack di comunicazione nestato l'uno nell'altro, come se fosse TCP/IP:


```text
WebAuthn
    ↓
CTAP2
    ↓
CBOR
    ↓
CTAPHID
    ↓
USB HID
    ↓
USB
    ↓
hardware
```

Il controller USB non sa cosa sia FIDO, sposta packet. Il layer HID non sa cosa sia una passkey, sposta report. CTAPHID non sa cosa sia una chiave crittografica, assembla messaggi e gestisce channel. Il parser CTAP non deve sapere assolutamente nulla di come quei byte siano arrivati, decodifica CBOR e produce richieste.

Solo alla fine arriviamo alla componente che sa realmente cosa sia una credential e come debba essere generata una firma.

E, incidentalmente, questo è esattamente il tipo di architettura che Go rende estremamente piacevole da costruire.

---

A questo punto voglio farvi vedere cosa mi compra questa architettura. Posso cambiare l'ambiente attorno allo stesso core del protocollo, esercitare sul laptop i report che arrivano dall'esterno e usare librerie e strumenti Go familiari per il firmware. Il parser e i due comandi di build sono prove concrete di questi confini.

Il core condiviso è quello che rende interessanti anche il testing e il tooling.

Non parlo soltanto della standard library. Il codice usa `fxamacker/cbor` per CTAP, `go-cose` per la rappresentazione delle chiavi pubbliche e `zap` per i log; entrambi gli entry point creano lo stesso logger. Le chiavi e le firme usano `crypto/ecdsa` e `crypto/rand`. Questi package fanno parte del percorso Linux e di quello Armory. Il package passkey del relying party appartiene invece al testbed host. Il compilatore è la distribuzione TamaGo, mentre il codice applicativo rimane normale Go.

Posso costruire lo stesso authenticator per due ambienti completamente diversi. Da una parte un normale processo Linux, con debugger, test, profiler e tutti gli strumenti che uso ogni giorno. Dall'altra un firmware ARM per la USB Armory, con TamaGo al posto di Linux. Il codice che capisce CTAPHID, valida CBOR, gestisce le credenziali e produce le risposte CTAP2 è lo stesso. Non ho un parser per il laptop e un altro per la board.

Questa è una proprietà dell'architettura, non un trucco del build. I due `main` importano gli stessi package; ciascuno fornisce l'ambiente nel quale quel codice gira. Posso quindi lavorare sul protocollo nel posto in cui il feedback loop è più rapido e portare quel lavoro verso l'hardware senza ricominciare l'applicazione da capo. È questo il tipo di versatilità che volevo ottenere scrivendo firmware in Go.

I due entry point costruiscono lo stesso authenticator e collegano `authenticator.Process` allo stesso `ctaphid.Arbitrator`. Quando arriva un report HID, l'arbitrator ricostruisce il messaggio e chiama l'authenticator. Sul target Linux il report arriva da un file descriptor; sulla board arriva dal callback dell'endpoint USB. `dummy_hcd` mi permette di emulare il dispositivo USB e provare il percorso completo mentre faccio debug su Linux. È uno degli strumenti che questa architettura mi mette a disposizione.

Il collegamento fra i due package è davvero questo:

```go
arbitrator, err := ctaphid.NewArbitrator(authn.Process)
```

Il transport si occupa di ricevere e spedire report. L'arbitrator si occupa di channel, sequence e framing. L'authenticator riceve il comando CTAP2 e decide cosa farne. Il confine fra i tre rimane lo stesso quando passo dal processo Linux al firmware bare metal.

La stessa separazione torna quando devo conservare una credenziale. L'authenticator dipende da `safe.Safe`, un'interfaccia che raccoglie le operazioni su PIN, credenziali, firme, contatori e reset. Sul testbed Linux gli passo `safe.NewMemory()`: lo stato vive nel processo ed è comodo da controllare nei test. Sulla board gli passo `safe.NewArmory(...)`: lo stato persistente va sul supporto scelto per la board e il materiale per le chiavi viene derivato usando il DCP dell'i.MX6. Il codice che implementa `authenticatorMakeCredential` continua a chiamare `CreateCredential`; non ha bisogno di sapere quale dei due Safe gli ho dato.

`Safe` mette insieme tre interfacce: `PINStore`, `CredentialStore` e `Resetter`. La prima tiene PIN, tentativi e token; la seconda crea e trova credenziali, firma e conta gli usi; la terza cancella tutto. Nel talk mostro solo `IncrementSignatureCounter` e `Sign`, poi confronto la durata dello stato nei due backend. Le interfacce complete restano nelle slide di backup per le domande.

Vorrei fermarmi su una sola operazione di quell'interfaccia: `IncrementSignatureCounter(id)`. Tengo la firma di `CredentialStore` visibile nella slide di confronto: entrambi i backend implementano quel metodo, mentre `persistLocked` è l'helper privato usato dall'implementazione Armory. Nel `Memory` c'è una mappa di credenziali. Prendo il lock, cerco la credenziale, controllo l'overflow e incremento il contatore. Nella slide mostro il receiver `*Memory`, la firma del metodo, l'incremento e il valore restituito; un commento indica i controlli omessi. Il valore aggiornato vive nel processo; quando spengo il testbed sparisce. È esattamente quello che voglio mentre sviluppo sul laptop.

Sull'Armory mostro lo stesso metodo `IncrementSignatureCounter` con receiver `*armorySafe`, così il legame con `CredentialStore` è visibile anche nel codice. Il tipo contiene il supporto di storage e uno stato persistente. Cerco lo slot della credenziale, preparo una copia dello stato con il contatore incrementato e la passo a `persistLocked`. Subito sotto il metodo mostro i passaggi dell'helper: `encodeArmoryRecord` serializza lo stato, `medium.WriteBlocks` scrive il record sul supporto e solo dopo `s.state = state` aggiorna lo stato in memoria. I controlli omessi sono indicati nell'estratto. Nella funzione completa, se la serializzazione o la scrittura falliscono, la funzione torna un errore prima di cambiare lo stato in memoria. Mi piace questo esempio perché rende visibile cosa compra l'interfaccia: il protocollo chiede *incrementa questo contatore*, e ciascun ambiente decide come farlo durare.

Questo per me è un uso molto concreto delle interfacce di Go. Il confine è piccolo perché corrisponde a una responsabilità precisa: entra un report, oppure devo creare, trovare o usare una credenziale. È il confine che rende possibile cambiare architettura sotto all'authenticator mantenendo lo stesso codice sopra. E sul laptop posso esercitare proprio quel codice con input controllati, prima di coinvolgere la board.

---

Un altro pezzo che mi è piaciuto scrivere è il parser di CTAPHID. Prendiamo un intero initialization report da 64 byte: quattro byte di CID, uno di comando, due di lunghezza e 57 di dati. Con una slice potrei leggerlo così:

```go
func parseInitSlice(b []byte) (p initPacket, err error) {
  if len(b) != MaxPacketSize {
    return p, fmt.Errorf("wrong report size: %d", len(b))
  }
  copy(p.ChannelID[:], b[:4])
  p.Command = Command(b[4])
  p.PayloadLength = binary.BigEndian.Uint16(b[5:7])
  copy(p.Data[:], b[7:])
  if !isCommand(p.Command) {
    return p, errors.New("not an init packet")
  }
  return p, nil
}
```

È una soluzione perfettamente valida. La dimensione viene controllata prima di fare slicing, e gli offset corrispondono direttamente al layout del packet. Se il formato cambia, però, devo rivedere quegli indici.

Con un `io.Reader` la stessa lettura può essere scritta così, abbreviando gli errori rispetto al codice nel repository. `Command` è un tipo basato su `byte`, quindi `binary.Read` può riempirlo direttamente:

```go
func parseInitReader(r io.Reader) (p initPacket, err error) {
  if _, err = io.ReadFull(r, p.ChannelID[:]); err != nil { return }
  if err = binary.Read(r, binary.BigEndian, &p.Command); err != nil { return }
  if err = binary.Read(r, binary.BigEndian, &p.PayloadLength); err != nil { return }
  if _, err = io.ReadFull(r, p.Data[:]); err != nil { return }
  if !isCommand(p.Command) {
    return p, errors.New("not an init packet")
  }
  return p, nil
}
```

Il reader avanza a ogni lettura, e una lettura troppo corta produce un errore nel punto in cui manca il campo. Per il comando l'ordine dei byte è irrilevante perché occupa un solo byte; per la lunghezza da due byte serve big-endian. Nel codice vero `parseInitPacket` usa `io.ReadFull` anche per il comando e spezza la lettura in piccole funzioni per CID e lunghezza, con errori che dicono quale campo è fallito; controlla anche che non ci siano byte extra nel report che gli viene passato. Poi `Transaction.Continue` verifica CID e sequence dei continuation packet. Posso esercitare tutte queste regole con `go test` e con il fuzz target di `ctaphid`, senza flashare la board ogni volta.

---

Anche il build rende visibili i due target. Per Linux uso `cmd/f2do_linux` con il normale toolchain Go. Per la board il comando di build usa `cmd/f2do_armory`, `GOOS=tamago` e il compilatore TamaGo per ARM. I package `ctaphid`, `authenticator` e `safe` arrivano dallo stesso modulo; il build tag sceglie il supporto di storage della board. Il `justfile` raccoglie i flag in `just tamago-elf`, e il passo successivo confeziona l'ELF come immagine avviabile per la USB Armory.

Questo è il punto che vorrei far vedere dal vivo: aprire i due entry point, trovare in entrambi `NewArbitrator(authn.Process)` e poi guardare i comandi di build. Si vede lo stesso programma di protocollo attraversare due architetture: processo Linux da una parte, firmware bare metal dall'altra. Il lavoro specifico della board sta negli adapter USB, nel Safe e nella preparazione dell'immagine. È una libertà pratica enorme: posso scegliere l'ambiente più utile per sviluppare e testare, e quello giusto per far girare il dispositivo.

Il token è implementato su entrambi i target. La demo collega questa architettura al comportamento visibile: registrare una credenziale e utilizzarla per il login sulla USB Armory. Il protocollo continua a passare dagli stessi package mostrati nel testbed Linux.

---

Prima del fuzzer mostro un test concreto: `TestProcessSequenceFailureIsFramed`. Un payload da 58 byte richiede un report iniziale e un continuation. Il test cambia il numero di sequenza del primo continuation da 0 a 1 e verifica che arrivi un report `CTAPHID_ERROR` sullo stesso canale, con `ErrInvalidSeq`. È un rifiuto documentato da un test deterministico, non un bug che attribuisco al fuzzer.

Nel package `ctaphid` ci sono due fuzz target. `FuzzProcess` passa byte arbitrari all'arbitrator come report singolo e come sequenza di report, inclusi quelli con lunghezza errata; controlla in modo indipendente il framing delle risposte. `FuzzProcessRoundTrip` costruisce messaggi PING e CBOR validi e verifica che il payload venga ricostruito senza modifiche. I nuovi seed hanno fatto emergere un errore concreto: un payload PING da 64 byte con `0xbf` all'indice 4 veniva scambiato per un report HID di errore già completo. Nel talk mostro il percorso sbagliato e la correzione, che distingue esplicitamente i report di errore costruiti dagli handler dai payload ancora da incapsulare. Posso riprodurre tutto sul laptop, senza compilare e flashare la board a ogni tentativo. L'harness completo è in `ctaphid/fuzz_test.go`.

E c'è anche il feedback più banale, che in un progetto firmware spesso non è banale per niente: `just lint`. Nel repository quel target apre l'ambiente di sviluppo con `nix develop .#default` e lancia `golangci-lint`. Nix qui ha un ruolo molto pratico: `flake.nix` dichiara gli strumenti, `flake.lock` fissa gli input, e la shell mi mette a disposizione la versione di Go scelta per il progetto, il linter e gli strumenti TamaGo sui sistemi supportati. Uso la stessa shell anche per costruire il target Armory. Così non devo ricostruire a mano un ambiente diverso ogni volta che passo dal controllo del codice alla build del firmware.

`golangci-lint` esegue gli analyzer abilitati nella configurazione, fra cui `errcheck`, `govet`, `staticcheck` e `gosec`. È la catena che parte da `just lint`: il task entra nella shell Nix e lancia `golangci-lint`, che esegue i controlli configurati. Non significa che un linter certifichi la sicurezza del dispositivo. Significa che il codice di protocollo resta normale Go anche quando la destinazione finale è bare metal, quindi posso farlo leggere dagli strumenti che già uso mentre lo sto ancora scrivendo.

---

Prima della demo dico cosa guardare: il browser registra una passkey sul token Armory e poi verifica una firma prodotta da quella credenziale. Il progetto accetta user presence implicitamente, quindi non aspetto un tocco fisico. Se il setup sul palco fallisce, passo alla registrazione video dello stesso flusso e proseguo con la conclusione. Il riavvio della board e il login successivo sono una prova aggiuntiva dello storage solo se restano rapidi e affidabili nelle prove.

Chiudo con tre cose che rifarei nel prossimo progetto firmware. La prima è tenere il protocollo in package Go ordinari, con interfacce piccole per USB e storage: il contatore ci ha fatto vedere come la stessa operazione possa vivere in memoria oppure durare sulla microSD. La seconda è lavorare sul protocollo dal laptop, usando librerie, unit test, fuzzing e analisi statica sullo stesso codice che finisce sulla board. Il seed PING è un esempio concreto: un test eseguito sul laptop ha trovato un errore nel percorso delle risposte del firmware, e la correzione del package serve entrambi i target. La terza è prevedere il lavoro sulla board: boot, timer, entropy, USB e storage persistente devono funzionare davvero. Per me il vantaggio pratico è stato questo ciclo di sviluppo: riprodurre e correggere il comportamento del protocollo sul laptop, poi costruire e provarlo sul dispositivo. È la parte dell'esperimento che rifarei volentieri.

L'ultima slide raccoglie il repository, con QR code e URL completo `https://github.com/geesawra/f2do`, il QR code del mio profilo Bluesky, le fonti e lo spazio per le domande. Chi vuole provare può partire da un parser o da una macchina a stati che riceve byte e produce byte, scrivere i test e poi collegare una board supportata attraverso le interfacce di I/O e storage. Grazie per aver ascoltato: domande?
