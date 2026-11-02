# Estrattore Allarmi TIA Portal

Legge un archivio di progetto TIA Portal (`.zap15` … `.zap21`) senza aprire TIA Portal e produce l'elenco
degli allarmi di programma (Program_Alarm) con tutti i testi dinamici risolti, nelle lingue del progetto.

## Uso
1. Avvia `EstrattoreAllarmi.exe` (non serve installare nulla).
2. **Apri progetto** e scegli l'archivio `.zap`. La lettura richiede da qualche secondo a qualche minuto.
3. Controlla le schede:
   - **Allarmi**: l'elenco per la documentazione (solo allarmi richiamati e generabili, una riga per messaggio).
   - **Controlli**: possibili errori nel progetto, per gravità. Selezionali e premi *Segna verificato*.
   - **Traduzioni mancanti**: testi non tradotti nelle lingue spuntate in alto.
   - **Componenti**: indice per riferimento dello schema (SQ4305 → allarmi che lo citano).
   - **Non generati**: allarmi o varianti esclusi perché il codice non li può far scattare (collegamenti mancanti).
   - **Riserve**: istanze dichiarate ma non richiamate.
   - **Confronto**: differenze rispetto all'estrazione precedente dello stesso progetto.
4. **Esporta Excel** salva tutto in un file `.xlsx`.

Accanto all'archivio viene creata la cartella `<progetto>_estrattore` (il nome del progetto senza la data):
- `regole.yaml`: eccezioni di questo progetto (valgono prima delle regole aziendali);
- `verificati.json`: gli avvisi segnati come verificati;
- `estrazioni/`: lo storico usato per il confronto.

Con **Regole… → Scegli altra…** si può usare un'altra cartella per il progetto (la scelta viene ricordata).

## Regole
Accanto all'exe c'è `regole_aziendali.yaml` (creato al primo avvio): dice per ogni tipo di blocco se è
**attuatore**, **gestione** o **generico**. Si modifica con il Blocco note; la spiegazione dei campi è in testa al file.
- attuatore / gestione: se manca un collegamento fisico (sensore, feedback, ingresso) l'allarme o la variante non
  viene generato; i dati dei DB invece non lo tolgono (salvo `dati_config_escludono: true`, es. PosEV);
- generico: allarme sempre generabile;
- blocchi con word di configurazione (PosEV, RotK): `dati_config_escludono: true`, contano i bit di `Config` e non i collegamenti;
- sempre: un FALSE sul segnale (promemoria) o sull'EN della chiamata (blocco bypassato) toglie l'allarme.

Controllo ortografico: una parola rara molto simile a una frequente negli stessi testi (es. *Temperarure* /
*Temperature*) viene segnalata tra i Controlli. Con **Parola corretta** la si aggiunge a `parole_aziendali.txt`
(accanto all'exe, una parola per riga) e non viene più segnalata; `parole.txt` nella cartella del progetto vale solo lì.

I blocchi che nessuna regola copre e per cui il ruolo cambierebbe il risultato finiscono nella scheda **Domande**:
la risposta viene scritta nel file aziendale o in quello del progetto.

La colonna **Dove** indica il percorso per trovare l'istanza in TIA: blocco chiamante, numero di rete,
istanza richiamata, fino alla rete del Program_Alarm. La ricerca della scheda Allarmi cerca anche lì.

Ordinamento: clic sul titolo di una colonna; sulla colonna Classe i clic successivi passano tra A→Z, Z→A,
priorità alta prima, priorità bassa prima.

## Struttura
- `estrattore/zap21_alarms.py`: motore di lettura (si può usare anche da riga di comando:
  `python estrattore/zap21_alarms.py progetto.zap21 -o allarmi.json`).
- `estrattore/report.py`: controlli, confronto, esportazione Excel.
- `estrattore/regole.py`: file delle regole (aziendale e di progetto).
- `estrattore/app.py`: finestra.
- `.github/workflows/build.yml`: crea l'exe su GitHub a ogni modifica.
