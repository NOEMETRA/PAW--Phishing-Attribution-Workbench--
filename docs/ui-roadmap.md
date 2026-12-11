# PAW: piano globale dell’interfaccia

**Stato:** proposta di implementazione. Base verificata: `15acf7e`.
Il piano non modifica il motore, i casi esistenti o le politiche di rete.

## Obiettivo

Trasformare PAW in una postazione per l’analisi di email: dall’originale al
fascicolo esportabile, con un percorso breve dall’osservazione alla fonte.
L’analista deve poter capire **cosa è stato osservato, cosa è stato verificato
e cosa non è stato controllato** senza leggere per forza il report tecnico.

PAW raccoglie e conserva. Il punteggio resta un indice euristico consultabile,
non un verdetto. Un eventuale modello interpreta le evidenze separatamente:
può anche concludere «evidenze insufficienti». Il modello non può cambiare
il fascicolo, aprire link o innescare azioni dalla UI.

## Punto di partenza

La UI locale già importa EML, avvia e segue i job offline, riapre casi,
mostra indizi con riferimenti, verifica i file ed esporta ZIP. L’API ha
anche flussi per altri tipi di ispezione; la nuova navigazione non deve
farli sembrare già supportati dalla UI. Nessuna riscrittura del frontend
o nuovo framework nella prima versione: si mantiene il launcher
`paw gui`, con asset locali e gli stessi contratti del motore.

## Mappa del prodotto

| Area | Domanda dell’analista | Cosa deve mostrare |
| --- | --- | --- |
| **Importa** | Cosa sto per analizzare? | Nome, formato, dimensione, modalità offline, cosa verrà conservato e quali controlli sono esclusi. Profilo e limiti in «Opzioni avanzate». |
| **Esecuzioni** | Sta lavorando o si è fermato? | Stato reale, fase osservata, tempo, deadline, annullamento, errore e recupero delle evidenze parziali. Nessuna percentuale inventata. |
| **Casi** | Quale fascicolo devo riaprire? | Ricerca per soggetto o ID e filtri per data, stato e copertura. Ordinamento per recenza, non per rischio. Conservare posizione e filtri mentre si passa tra casi. |
| **Dossier** | Cosa conta in questo caso? | Tre stati distinti: esecuzione, copertura, integrità. Evidenze per autenticazione, provenienza, contenuto, URL e allegati. Accesso ai controlli mancanti senza sommergere la panoramica. |
| **Fonte** | Da dove viene questa riga? | Dettaglio contestuale con artefatto e riferimento preciso; testo inerte. Per DKIM: dichiarazione del messaggio affiancata alla verifica PAW. Per un URL: host e origine nel messaggio, quando la corrispondenza è dimostrabile. |
| **Consegna** | Cosa posso archiviare o condividere? | Verifica locale, report originali, dettagli tecnici e ZIP. Indicare il perimetro del pacchetto e spiegare che un sigillo valido non autentica le affermazioni del mittente. |

### Layout e navigazione

- Desktop ampio: elenco casi a sinistra, dossier al centro, fonte selezionata
  a destra. Nel dossier, la fonte resta visibile mentre si confrontano indizi.
  Su portatile, elenco casi richiudibile: priorità a evidenza e fonte.
- Schermi stretti: un pannello alla volta. Il dettaglio si apre sotto la riga
  o in una vista con ritorno all’indizio; non comprimere tre colonne.
- Gerarchia visiva da strumento di lavoro: tipografia leggibile, griglia
  coerente, font monospaziato solo per hash, riferimenti e header. Colori
  semantici accompagnati sempre da testo. Verde indica un controllo riuscito,
  non un messaggio «sicuro».
- La selezione di un indizio non sposta il contesto né apre indirizzi
  esterni. Sul cambio caso, azzerare la selezione precedente e ignorare
  risposte arrivate in ritardo. Tastiera, focus e ritorno prevedibili.

## Piano di implementazione

| Fase | Consegna | Si chiude quando |
| --- | --- | --- |
| **1. Dossier e ispettore della fonte** | Dividere la schermata in evidenze e dettaglio. Partire da autenticazione e URL; riusare i riferimenti già presenti e distinguere quelli non risolvibili. | In un caso sintetico con DKIM dichiarato e URL osservato, un clic mostra la fonte corretta e il limite del controllo. Il link non viene aperto; una fonte mancante non viene ricostruita. |
| **2. Importazione e stato job** | Rendere uniformi i passaggi tra preparazione, analisi, errore ed evidenze parziali; spostare log e limiti nelle viste secondarie. | Un EML valido arriva al dossier. Un file rifiutato, un timeout e un annullamento hanno esiti differenti; il caso parziale non appare tra quelli riusciti. |
| **3. Archivio e navigazione** | Separare elenco casi da coda job; introdurre ricerca, filtri, paginazione coerente e riapertura dello stesso fascicolo. | I risultati filtrati sono corretti anche oltre la prima pagina; riaprendo un caso rimane chiara la differenza tra completo, parziale e non disponibile. La ricerca globale richiede un filtro lato API o un indice, non un filtro sulla sola pagina mostrata. |
| **4. Report, dettagli e consegna** | Unificare verifica ed export; mantenere lo score nei dettagli tecnici, con componenti, copertura e limiti, e i report storici come originali. | Per lo stesso caso, il ZIP contiene l’EML originale byte per byte e le verifiche di integrità danno l’esito previsto. I casi storici senza campi recenti restano leggibili. |
| **5. Rifinitura e rilascio** | Allineare componenti e stati, accessibilità, dimensioni desktop/mobile, terminologia italiana e diagnostica. | Superati test con tastiera, focus e schermo stretto; nessuna regressione su import, annullamento, riapertura, integrità, esportazione e richieste di rete. Una prova su Windows resta un controllo di rilascio distinto dal test Linux. |

La separazione fra UI e motore resta esplicita: aggiungere una vista non
significa aggiungere controlli forensi. Se per l’ispettore manca un riferimento
tra un indizio URL e la parte MIME, esporre «fonte non risolta» e completare
il collegamento lato evidenze come attività separata. Non dedurre la posizione
dal solo hostname né trasformare un puntatore JSON in lettura di file arbitrari.

## Sentinel: storico della campagna, non stato del job

Sentinel riguarda le osservazioni sulla campagna nel tempo. Lo stato di una
campagna, quello di un job di analisi e l’integrità di un fascicolo sono tre
cose distinte.

- Su `main` (`47543dd`) ci sono storage SQLite, consultazione dei dati salvati,
  controlli locali di integrità e un collector HTTP per istanza. Non c’è un
  servizio persistente gestito da `monitor start/stop`. Il
  [contratto Sentinel](sentinel-module-audit.md) documenta i limiti.
- La [PR #197](https://github.com/NOEMETRA/PAW--Phishing-Attribution-Workbench--/pull/197)
  è aperta. Al commit `2855074` aggiunge il collector Linux in primo piano,
  cronologia e avvisi con esiti di presa visione e consegna distinti. Le
  [prove Linux](https://github.com/NOEMETRA/PAW--Phishing-Attribution-Workbench--/actions/runs/44914270554)
  coprono fixture locali; non qualificano il monitoraggio di siti pubblici.
  Il supporto Windows del pacchetto offline non equivale al supporto Windows
  del collector. Né il branch UI né la PR espongono una vista Sentinel.
- Prima della vista **Campagna**, confrontare e conciliare le modifiche
  sovrapposte ad API, JavaScript e packaging. Riconfermare i contratti del
  dossier, degli export e del MCP sulla base scelta. Non è un prerequisito
  per la Fase 1 del dossier e questo piano non dispone il merge della PR.

La prima vista Campagna è **in sola lettura**, a partire dal fascicolo:
campagna associata, controlli salvati, eventi e riferimento all’osservazione
che li sostiene. Un cambio di digest riguarda contenuti confrontabili, non
l’identità di chi gestisce il sito. Tenere distinti errore di trasporto,
esito HTTP, nessun dato, archivio inaccessibile e stato del servizio ignoto.
Un riferimento non più disponibile va dichiarato, non ricostruito.

**Accettazione:** una campagna sintetica con due controlli confrontabili, un
errore di trasporto e un avviso si apre dal fascicolo e rimanda al controllo
corretto. Se manca il controllo, il dato è dichiarato non disponibile. La
consultazione non invia richieste a siti, non crea o modifica lo storage e
non altera i byte del fascicolo. Niente pulsanti di avvio, screenshot,
Canary o notifiche nella prima vista.

## AI / MCP: estensione, non prerequisito

Il [MCP locale](evidence-mcp.md) resta in sola lettura e restituisce indizi
minimizzati. Una futura area «Parere AI» deve essere distinta da score e
integrità, con fonti puntuali e possibilità di astensione. L’operatore sceglie
il caso e sa quali dati andrebbero al modello. Nessun invio automatico,
nessun corpo o allegato per default e nessuna integrazione con un fornitore
dentro questo rilascio. La valutazione su un corpus recente è un filone
separato dalla UX; [il pilot storico](offline-score-sanity-check.md) non
valida un classificatore.

## Prova di rilascio

Conservare la suite esistente e aggiungere verifiche per fonte puntuale,
cambio caso durante una richiesta, filtri multipagina e flusso di tastiera.
Eseguire nel browser una prova completa: EML sintetico → job reale offline →
indizio e fonte → verifica → ZIP. Ripeterla con controllo mancante,
dati storici e contenuto non fidato. Confrontare desktop 1440, portatile 1024
e mobile 390: nessuno scorrimento orizzontale involontario, focus visibile,
nessuna apertura di link o richiesta esterna. Misurare i passaggi per
arrivare dall’indizio alla fonte: obiettivo **una selezione** dal dossier,
senza usare JSON o cambiare scheda.

**Prima consegna:** Fase 1, con due percorsi completi (DKIM e URL).
Impaginazione e navigazione seguono questo piano; non bloccarli su
rifacimento grafico dell’archivio, integrazione AI o migrazione dello score.
