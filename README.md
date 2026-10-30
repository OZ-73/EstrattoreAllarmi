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
   - **Non generati**: allarmi o varianti esclusi perché il codice non li può far scattare (collegamenti mancanti).
   - **Riserve**: istanze dichiarate ma non richiamate.
   - **Confronto**: differenze rispetto all'estrazione precedente dello stesso progetto.
4. **Esporta Excel** salva tutto in un file `.xlsx`.

Accanto all'archivio vengono creati:
- `<progetto>_verificati.json`: gli avvisi segnati come verificati (validi anche per le estrazioni successive);
- la cartella `<progetto>_estrazioni`: lo storico usato per il confronto.

## Struttura
- `estrattore/zap21_alarms.py`: motore di lettura (si può usare anche da riga di comando:
  `python estrattore/zap21_alarms.py progetto.zap21 -o allarmi.json`).
- `estrattore/report.py`: controlli, confronto, esportazione Excel.
- `estrattore/app.py`: finestra.
- `.github/workflows/build.yml`: crea l'exe su GitHub a ogni modifica.
