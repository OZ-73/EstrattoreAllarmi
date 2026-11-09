# Estrattore Allarmi Siemens — riassunto delle scoperte (stato al 05/11/2026)

Documento unico che riassume e sostituisce come punto di partenza i file `zap21_scoperte_allarmi.md`, `zap21_scoperte_allarmi_seguito.md` (sez. 11-33) e `zap21_scoperte_allarmi_seguito_34.md` (sez. 34-36). Quei file restano come dettaglio storico; qui c'è quello che serve per riprendere il lavoro.

## 1. Cos'è e come si usa
- App Windows (tkinter + openpyxl) che legge direttamente `.zap20/.zap21` (ma anche `.zap17/.zap19`) del TIA Portal, senza Openness, e risolve i testi dei Program_Alarm in tutte le lingue del progetto. Repository privato `OZ-73/EstrattoreAllarmi`; l'exe lo crea la GitHub Action "Crea exe" a ogni push su `main` (Releases v1.<n>).
- File: `estrattore/zap21_alarms.py` (motore), `regole.py` (regole predefinite + file aziendale/progetto), `report.py` (controlli, Excel), `app.py` (interfaccia).
- Progetti di prova: Ga1900 (galvanica, PLC_Main + 7 CPU carri), SLB2500 (.zap20, Software Unit), Comipont2600, OMB2600 (solo italiano), più G2290/GH2100/Sup2100 per casi particolari.

## 2. Formato del file (verificato)
- `System/PEData.plf` contiene pezzi zlib; `expand()` li decomprime. ID oggetto a 32 bit (`<id32> 00 00 00 00`). Documenti XML > 128 KB spezzati su più record (continuano negli ID N+1, N+2…).
- Testi per lingua: ogni oggetto (tipo e istanza) ha blocchi con strutture per LCID; LCID 0xFFFF = forma neutra. L'override dell'istanza (lucchetto) è un LCID reale nel primo blocco dell'istanza. Lingua base = LCID più frequente nei testi dei tipi. Lingue attive dal record del progetto; testo non tradotto = `null` + avviso solo per le lingue attive.
- Elenchi di testi: intestazione `Range N` che **segue** il testo della voce; voci a valore singolo hanno la precedenza sugli intervalli letti male; elenchi citati con ID vecchio si ritrovano per nome.
- Classe: dal record del tipo (ID tipo = intestazione dell'oggetto) o dell'istanza (ha precedenza).
- CPU: `03 20 01 00 1c 10 10 00 <id>` = software della CPU; stessi nomi di blocco esistono in ogni CPU con codice diverso (copie per CPU: contenitore del blocco = rif. (3, 0x1c)).
- Cartelle e Software Unit: cartelle = record `ProgramBlocksFolder.Subfolder` (nome, padre, figli); Software Unit = record `ProgramUnit` con l'elenco degli ID blocco. Nella colonna "Dove" si mostra `unità/cartelle/blocco`. I blocchi alla radice (es. i `Campo` dei carri Ga1900, che non hanno Software Unit) non hanno percorso: è corretto.
- Proprietario di una rete = ID proprio del documento subito dopo quello del blocco; il riferimento "4a 20 … 01 10 22 00" può citare il blocco precedente.
- Valori iniziali dei DB (cDBM / cDBM_Campo, little-endian) letti dall'immagine di memoria; offset dei membri dalle tabelle ident.

## 3. Motore: come si risolve un testo
- Interprete del flusso dati KOP + SCL: assegnazioni con condizione, varianti correlate, MOVE, TON (Q ≤ IN), SR/RS, accumulatori (Add su se stesso parte da 0), REF/deref, GetSymbolName/GetInstanceName, FOR su istanze indicizzate (`Carro[1..NumCarri]`).
- Segnaposto per valori a runtime secondo il formato del campo (`x`, `x.xx`, `16#x`…); regola `segnaposto_valori` per nomi/elenchi particolari (inverter: `Err_Code`).
- Riferimento allo schema: nome simbolo collegato direttamente; con due sensori RifSym/SumRifSym scrivono nella struct HMI; HMI_opz non collegato = NULL. Se non esiste, campo vuoto (mai "…").
- Allarme "dichiarato ma mai richiamato nel codice del blocco" = non attivabile, mai attribuito ad altri blocchi.
- Allarmi esclusi dal perimetro: oggetti tecnologici (assi MC) e allarmi automatici S7-GRAPH.
- Istanze calcolate al volo (G2290, TIA17): piano B (tutte le voci dell'elenco), non si investe oltre.

## 4. Regole di Oscar (principi)
- Attuatori (PosEV, CtrlK, AccMot, inverter, EVM, tutti i blocchi campo galvanica, carri, trasferitori, RotK): se manca il collegamento fisico l'allarme **non viene generato**. Blocchi di gestione (CicloJB, Servizi) trattati a parte. Gli altri (PA_Singolo, ManutenzionePredittiva, Testa_*) sempre generabili.
- I **dati macchina** non tolgono l'allarme (si tengono solo quelli che servono a comporre i testi: numero vasca, numero istanza). Eccezioni: PosEV/RotK con word `Config` (= presenza sensori) e controlli sui dati impostati sempre tenuti.
- Un FALSE sul segnale (promemoria) o sull'EN della chiamata (blocco bypassato) toglie l'allarme. Simboli/testi con `#` = non più usati.
- Classi: "Ausiliari Disinseriti" = Emergenza; funghi e porte aperte = Anomalie.
- Riserve (istanze non richiamate) non sono incoerenze; incoerenza = richiamo a testo inesistente. Un array di istanze (`Allarmi_BOOL`) può avere copie diverse per CPU: conta il richiamo nella CPU giusta.
- Servizi: contapezzi usato se c'è un set di `.Inc`; cronometri/contaore se c'è `.Start`.

## 5. Tabelle per blocco (`DEFAULT_RULES['blocchi']`, campo `allarmi`)
Chiave = fine del nome istanza dell'allarme; `richiede` (tutti gli ingressi collegati), `uno_di` (almeno uno), `varianti` (per valore di una variabile: quali ingressi). I predefiniti in `regole.py` rispecchiano il motore; `VERSIONE_PREDEFINITI` (ora 11) fa aggiornare in automatico il file aziendale.
- **PosEV**: posizioni dai collegamenti XPos1/XPos2; controllo che la `Config` non discordi dai collegamenti.
- **CtrlK**: AL_V richiede V, AL_KOn/KOff richiedono K, uno dei due almeno; W_Spento sempre attivo (PowerON).
- **Regolatori**: presenza di riscaldamento/ausiliario/raffreddamento dalle uscite; allarmi K solo con il feedback collegato; `W_NoCondRaff` solo con feedback. I testi K usano `LNrAllarmeK` (= 1: "Feedback Mancante …"); l'accorgimento `TON_RitCtrl*` è stato **tolto** il 04/11 (i K funzionano come PosEV: l'allarme esiste solo se l'ingresso è collegato).
- **Pompe**: `AG_Emerg` richiede `EmergenzaOK`, `PO_AL_Flux` richiede `FlussostatoOK`; livello vasca sempre attivo, con controllo di coerenza (vasche > `NumVasche` = segnaposti per i nomi, ignorate).
- **Livelli**: LivelliRabbocco/RabbAna dagli ingressi/uscite collegati, dati macchina ignorati.
- **Dosatrice / Rotobarile**: come CtrlK (V, K); serbatoio vuoto sempre attivo.
- **Coperchi** (nuovo 04/11): due aperture (`XApertura`, `XAperturaB`, come PosEV), una chiusura (`XChiusura`; `XChiusuraB` non esiste); `AL_K` come CtrlK (uno tra V e K; nessuno = elettrovalvola, niente allarme); i tipi di coperchio nei testi vengono da `cDBM_Campo`.
- **Scrubber** (05/11): `AG_Emergenza` richiede `EmergenzaOk`, `AL_LivMin` richiede `LivMin_Serbatoio`, `AL_TMaxRabb` richiede `LivRabb_Serbatoio`, `AL_AvariaDrv` richiede `DriveOK`; `AL_K_Aspir/Pompa/Pompa_Aux` come CtrlK (V/K della rispettiva utenza, variante per `LNrAllarmeK` 0 = V, 1-2 = K). Nota: nel codice `AL_VOff_Pompa` controlla `Simboli.Pres_Vaspir` (non `Pres_Vpompa`); Oscar (05/11) precisa che V aspiratore e V pompa non sono errori di battitura (l'aspiratore porta via i fumi, la pompa immette acqua nel filtro, il funzionamento dell'aspirazione e' subordinato alla pompa). La tabella attuale usa V_Pompa per la variante V della pompa: da confermare se serve anche V_Aspirazione. Negli esempi (Ga1900, SLB) lo Scrubber è bypassato con FALSE sulla chiamata, quindi non genera nulla.
- **Chiller** (05/11): blocco di comunicazione con strutture IN/OUT; `AL_Link`, `AL_Marcia` (comando ≠ stato con link ok), `AL_Avaria` dipendono solo dai dati scambiati: ruolo `generico`, sempre generati (prima `AL_Marcia` risultava a torto non attivabile).
- **Raddrizzatore**: tutti gli allarmi sempre attivi, usa il numero vasca già risolto; nessuna tabella necessaria.
- **Inverter**: numero istanza da `NrElencoIstanze`; nel testo «Errore Codice x (Err_Code)»: il valore numerico è `x` (valore runtime), l'etichetta `Err_Code` sta al posto della voce dell'elenco.
- **Elenchi di testi non risolvibili con dati fissi** (09/11): a differenza dei numeri vasca (dati macchina scritti), il valore è deciso a runtime (codici di errore degli inverter, valori restituiti dalle funzioni dei carri). Per ogni caso nelle regole si sceglie: `segnaposto_valori` (una riga, es. `Err_Code`) oppure `elenca_valori` (una riga/variante per ogni voce dell'elenco, stesso ID; limite 100 valori per intervallo). Predefinito: inverter = segnaposto; carri e trasferitori (`Galv_*_Core_FCErrors`, `Galv_*_Core_OperErrors`) = elenca. La scelta è libera per ogni blocco, anche per gli inverter (`elenca_valori: ['*Error Code']`, prevale sul segnaposto: una riga per codice, es. «Errore Codice 1 (OC-1: …)», 48 righe per allarme in IL1300). Aperto: limitare l'elenco ai soli valori che la funzione FC può davvero restituire (leggendo il suo codice).

## 6. App e controlli
- Schede: Allarmi, Controlli, Traduzioni, Componenti, Domande. Filtro "Tipi di avviso" (traduzioni, riferimenti a schema, ingressi scollegati…), tooltip con il testo completo della cella, spunte "verificato", file regole aziendale (accanto all'exe) e di progetto.
- Colonna "Dove": `[CPU] › unità/cartelle/blocco: istanza › … › blocco chiamato`, senza numero di rete (l'ordine delle reti nel file non coincide sempre con quello di TIA).
- "Dove" per gli allarmi senza rete del Program_Alarm (09/11; `Servizi_PA_<x>[n]`, array richiamato in un ciclo FOR, blocco richiamato senza parametri collegati): il percorso arriva comunque al blocco che contiene l'istanza (`... Gestione.Main_Generale: Servizi_DB › 00_Base/Servizi/Servizi`), senza numero di rete.
- Controlli: ingresso senza riferimento, riferimento incrociato, testo duplicato, ingresso non sorvegliato, nome sensore incrociato, collegamento HMI, ortografia (dizionario aziendale), livello pompa, config PosEV.

## 6b. Alm2200 (05/11) e correzioni generali
- DB con lo stesso nome in più CPU (`Allarmi_BOOL_DB` in PLC_Main, PLC_Carro01, PLC_Scrubber): la chiamata del DB e l'FB (anche con nome qualificato `Carri_Gen.Allarmi_BOOL`) valgono per la CPU dell'allarme; prima valeva l'ultima trovata, quindi i carri usavano l'elenco e i richiami del PLC_Main (testi "non in elenco", vuoti).
- Copia del blocco nella CPU dell'allarme: contano solo le sue reti anche se ne riconosciamo poche (soglia da 3 a 1).
- Campo stringa non collegato nel richiamo del Program_Alarm: testo vuoto (non più `<non collegato>`) + avviso "stringa_vuota" (da verificare).
- Nuovi controlli: `lista_incoerente` (es. `LTipoCoperchio` mostrato con l'elenco `Galv_Tipi_Pompa` nel testo dell'allarme K del Coperchio di Alm2200: errore del progetto, gli allarmi mostrano "Spruzzi/Rabbocco"), `testo_vuoto` (allarme richiamato senza testo).

- **Copie del blocco per CPU/software unit** (05/11): lo stesso blocco puo' avere versioni diverse; il controllo `versioni_blocco` lo segnala negli allarmi interessati (confronto dei Program_Alarm per copia). Le istruzioni di un blocco sono pero' ancora unite per nome del blocco, non separate per copia.
- **Nome istanza ambiguo nelle reti Program_Alarm**: una rete puo' combaciare con piu' tabelle di identificatori (copie con nomi diversi: `AccInvTel1_PA_*`, `Inverter_PA_*`...). Si tiene la lettura scelta e si registrano le alternative, usate solo per nomi che nessuna rete letta normalmente possiede. Risolve gli inverter di Alm2200 (Rulliera 1-3, Scrubber 1-2). Aperto: InvSTZ[4]/[5] hanno `LNrIstanza` assegnata in piu' punti (NrIstanza, PRI.NrIstanza): serve la regola di priorita'.

- **Usi ambigui** (05/11): una variabile del blocco assegnata in piu' punti (es. `LNrIstanza` da `NrIstanza` e da `PRI.NrIstanza`) che finisce nel testo genera l'avviso `uso ambiguo` (categoria nei Controlli) e una riga nella scheda Domande ("Usi ambigui"), dove si sceglie quale assegnazione vale (regola `scelte_assegnazioni`, per progetto o per tutti). Regola generale per blocco: `variabili_pilota: ['PRI.*']` = se tra le alternative una sola corrisponde, vince. `PRI.NrIstanza` non assegnata nel blocco e' scritta altrove nel progetto: il testo mostra il nome completo come segnaposto. Oscar prevede di eliminare `PRI.NrIstanza`; resta un progetto che la usa.

- **Elenchi di testi** (05/11): (1) una voce con intervallo letto male (byte allineati sul valore precedente, es. voce 16 di `SU_Allarmi_BOOL`) veniva scartata: ora si usa il numero dell'intestazione `Range N` subito prima. (2) Elenchi con lo stesso nome esistono in piu' CPU con contenuto diverso (`Allarmi_BOOL`: 20 voci in PLC_Main, 24 nell'altra copia): i testi li citano per ID, quindi vale l'elenco del proprio blocco; `textlist_names` (nome -> ID) tiene pero' un solo ID per nome e serve solo come ripiego per ID vecchi.
- **Versioni diverse del blocco**: il confronto usa i nomi degli allarmi per CPU (non il numero di reti: una CPU puo' avere piu' copie dello stesso blocco in software unit diverse). Restano avvisi da verificare su CtrlK (PLC_Main ha piu' allarmi) e AccInverterTEL1 (le reti di altri blocchi risultano attribuite al blocco nella copia dello Scrubber).
- Aperto in Alm2200: PLC_Scrubber `Allarmi_BOOL` All[1] (allarme 1055): la copia nello Scrubber ha poche chiamate riconosciute, il numero allarme ricade sull'indice dell'istanza (1) che non e' nell'elenco.

- **Colonna Dove** (05/11): l'unita' software si legge dal record ProgramUnit saltando l'autore (`OZ`), che compare nel record prima del nome (es. `c01_Carro01`, `00_Base`); prima l'autore entrava nei percorsi e duplicava le istanze.
- **Controllo `rif_incrociato`** (Stesso riferimento su posizioni diverse): segnala solo Program_Alarm distinti con ingressi diversi che producono lo stesso riferimento. Le varianti On/Off o Mancante/Presente sono dello stesso allarme (un solo Program_Alarm, testo codificato dal blocco); piu' allarmi sullo stesso ingresso sono un errore strutturale del blocco, non segnalato qui. Limite: l'ingresso confrontato e' l'insieme degli ingressi collegati del blocco, non il segnale esatto che attiva l'allarme.
- Allarmi 604-617 di Alm2200 con testi CL/CV uguali: `NrIstanza` non collegato nelle due chiamate MC_Analog (valore 0 -> "Carro: CL"): errore del progetto.

- **Ordine reale dei segmenti** (05/11): nel file le reti di un blocco sono nell'ordine di creazione; un segmento spostato in TIA resta dov'e' stato creato (es. Campo_BacRotSpr di Alm2200: `LNrIstanza := NrCarro+20` creato dopo il richiamo di CtrlK Aspirazione 2, ma in TIA sta prima, segmento 8). L'ordine di visualizzazione e' un elenco di righe da 16 byte `4d 20 02 00 16 10 22 00 <ref> 00 00 00 00` (una per rete, a passo costante); ogni rete cita il proprio `<ref>` (`16 10 22 00 <ref>`) tra la fine dell'XML della rete precedente e l'inizio del suo XML. `net_order(E)` ricava le reti fuori ordine (sottosequenza crescente piu' lunga = reti ferme) e assegna alle altre una posizione subito dopo la rete che le precede (`ZNOORD=1` disattiva). Verificato su 4 segmenti di Alm2200 (2, 7, 8, 9). Effetto su OMB2600 (PLC_Scatolati 532, 533, 546, 547): il testo passa da "ON / OFF" a "ON" perche' il latch stNoRivetto ora e' letto dopo la sua assegnazione: da verificare con Oscar.
- **Voci degli elenchi di testi**: la voce appartiene all'intestazione `Range N` che la precede (distanza < 130 byte); prima si prendeva la successiva, sbagliando quando due elenchi consecutivi hanno lo stesso valore (21 di `SU_Instances_MC_Analog` / `SU_Allarmi_BOOL`, 11 di `Allarmi_BOOL` in Ga1900).

- **Uso ambiguo solo se incalcolabile** (05/11): la domanda "Usi ambigui" compare solo se almeno una alternativa non e' calcolabile (es. `PRI.NrIstanza`). Se tutte danno un valore (PosEV `LTipo_PA` = `LTipo_Pos1` o `LTipo_Pos2` secondo la condizione) sono le varianti del testo ("Sblocco / Blocco") e non c'e' nulla da scegliere.
- **Versioni diverse e reti senza nomi** (05/11): il confronto tra le copie di un blocco ignora le reti senza nomi candidati (`poss` vuoto): sono reti di blocchi senza nome leggibile attribuite per vicinanza (es. `InvTEL1_PA_*` a CtrlK in PLC_Main, `Strumento_PA_*` ad AccInverterTEL1). Le tabelle di identificatori delle copie hanno gli stessi RID/NID e nessun legame esplicito con CPU o blocco: la tabella giusta per una rete resta ambigua (prima candidata o rete vicina non ambigua). Provato senza successo: associare le tabelle alla CPU per posizione nel file (cambiava allarmi corretti). Le copie di CtrlK e AccInverterTEL1 in Alm2200 sono identiche (verificato da Oscar).
- **Controllo `rif_incrociato`**: warning solo se Program_Alarm distinti con ingressi diversi producono lo stesso riferimento; stesso ingresso = errore strutturale del blocco, non segnalato qui.
- **regole.yaml del progetto**: se creato da una scelta di assegnazione conteneva `blocchi: []`; accodare una voce lo rendeva illeggibile. Ora la lista vuota in linea viene riscritta a blocco.
- **Modo di lavorare con Oscar**: la regressione su tutti i progetti la fa lui sul suo computer (piu' veloce); io provo su un solo progetto. Nel dubbio su come procedere si chiede prima di iniziare.

- **RegTemp: varianti di LNrAllarmeK legate ai pin** (05/11): regola di Oscar: nelle regole aziendali si indicano gli ingressi che attivano l'allarme (nel codice anche `Pres_K*` lo disattiva, ma non si segue tutta la logica). Le cinque voci `AL_K*` del RegTemp hanno `varianti: {3: {0: [V_x], 1: [K_x], 2: [K_x]}}` (SD_3 = LNrAllarmeK; 0 Salvamotore = V, 1/2 Feedback = K). SLB: 686 e 695 solo "Intervento Salvamotore Riscaldamento Ausiliario" (K non collegato); 662 (Reg[1], nessuno dei due) resta escluso.
- **Migrazione dei predefiniti v12**: `aggiorna_aziendale` saltava i nomi gia' presenti in un'altra voce; il `regole_aziendali.yaml` di Oscar (gia' v11) aveva RegTemp*/Inverter*/Scrubber*/Coperchi*/CtrlK* solo nell'elenco generico, senza tabelle ne' `segnaposto_valori`. Ora le voci con campi propri (`allarmi`, `segnaposto_valori`, ...) vengono inserite prima della voce generica anche se il nome e' gia' presente (vale la prima per ogni campo). Il controllo "compare in piu' voci" ora segnala solo voci con gli stessi campi.
- Chi ha un `regole.yaml` di progetto con una voce `RegTemp*` propria deve aggiungere a mano le `varianti` (le voci esistenti non si sovrascrivono).

## 7. Risultati di riferimento
Ga1900 ~1620 allarmi richiamati; SLB2500 247; Comipont 52; OMB2600 111 (tutti risolti, 0 fuori elenco). Il 04/11 il confronto prima/dopo di Dove+Coperchi non ha cambiato altri campi su nessun progetto.

## 8. Aperto
- Verifica dello Scrubber su un progetto dove sia richiamato (negli esempi è bypassato).
- Reg[1]/StazioneCS (avviso "chiamata Reg[1] attribuita a StazioneCS").
- Alarm 1055 Scrubber All[1] (vedi sopra); Confronto SLB: gli allarmi 686/695 comparivano come "aggiunti" rispetto a un'estrazione di una versione precedente; ora hanno solo la variante Salvamotore.
- Da fare da Oscar: regressione sugli altri progetti dopo PR 45-47 (in particolare CtrlK, che riprende le tabelle `AL_V/AL_KOff/AL_KOn` nel suo regole_aziendali.yaml migrato).
- Hack residuo `statiche_false_nomi` per `Simboli.Pres_*`, `MSG.AL_K*`, `MSG.AL_V*`, `MSG.AL_ErroreSondaAux` (TON_RitCtrl già tolto).
- Numero di rete mostrato = ordine di visualizzazione (oggi non mostrato; l'ordine reale e' ora usato solo nel flusso dati).
- OMB: dopo l'ordine reale dei segmenti gli allarmi 532/533/546/547 hanno testi ON e OFF invertiti: corretto (sono allarmi opposti, verificato da Oscar).
- Attribuzione sbagliata (innocua) di reti di blocchi senza nome a blocchi vicini; tabella dei nomi ambigua tra copie.
- Allarmi senza percorso: restano solo blocchi senza cartella/unità (da confermare con Oscar su un esempio, es. `Campo_Scrubber` Ga1900, `Campo_Trasferitori` SLB).
