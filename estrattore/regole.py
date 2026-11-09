"""Regole dei blocchi: file aziendale (accanto all'exe) e file del progetto (cartella <progetto>_estrattore).

Il file sceglie a quali blocchi applicare i meccanismi del motore; i meccanismi stanno nel codice."""
import datetime
import fnmatch
import getpass
import json
import os
import re
import shutil
import sys

import yaml

NOME_AZIENDALE = 'regole_aziendali.yaml'
RUOLI = ('attuatore', 'gestione', 'generico')
CAMPI_BLOCCO = {'nome', 'ruolo', 'dati_config_escludono', 'richiede_uno_di', 'statiche_iniziali_false', 'statiche_false_nomi', 'allarmi',
                'default_ingressi', 'segnaposto_valori', 'elenca_valori', 'variabili_pilota', 'assegnazioni_sequenziali', 'nota', 'chi', 'data', 'origine'}
GENERALI = {
    'false_su_segnale': ('promemoria', 'ignora'),
    'false_su_EN': ('blocco_bypassato', 'ignora'),
    'blocchi_sconosciuti': ('chiedi', 'generico'),
}

INTESTAZIONE = """\
# Regole dell'Estrattore Allarmi
#
# Ogni voce di "blocchi" dice come trattare i blocchi (FB) che contengono allarmi:
#   nome:  nome del blocco, anche piu' di uno, con * come jolly (es. "PosEV*" vale anche per PosEVb)
#   ruolo: attuatore  -> se manca un collegamento fisico (sensore, feedback, ingresso) l'allarme o la
#                        variante non viene generato; i dati dei DB invece non lo tolgono
#          gestione   -> come attuatore (es. CicloJB, Servizi)
#          generico   -> allarme sempre generabile
#   dati_config_escludono: true -> i dati di configurazione del DB tolgono l'allarme
#                        (PosEV: i bit di Config dicono se il sensore c'e')
#   richiede_uno_di: [V, K] -> se nessuno di questi ingressi e' collegato il blocco e' un segnaposto:
#                        nessun allarme (es. CtrlK)
#   statiche_iniziali_false: true -> le variabili statiche Bool non a ritenzione partono da FALSE
#                        anche quando la prima lettura precede la scrittura nel blocco (RotK)
#   statiche_false_nomi: elenco di nomi (con *) delle sole statiche Bool che partono da FALSE
#                        (RegTemperatura: Simboli.Pres_*, MSG.AL_K*, MSG.AL_V*, MSG.AL_ErroreSondaAux)
#   allarmi: tabella per allarme, chiave = parte finale del nome dell'allarme (es. AL_KRiscald):
#                        richiede: [pin] -> l'allarme esiste solo se TUTTI i pin sono collegati
#                        uno_di:   [pin] -> esiste solo se ALMENO UNO e' collegato
#                        varianti: {n: {valore: [pin]}} -> il valore di SD_n (discriminante del
#                                  testo) resta solo se almeno uno dei pin e' collegato
#                        (senza voce l'allarme e' deciso dal motore leggendo il codice del blocco)
#   default_ingressi: {Pin: true} -> valore degli ingressi non collegati, se diverso da FALSE (valore
#                        iniziale dell'interfaccia del blocco)
#   segnaposto_valori: {Nome: Etichetta} -> il nome e' di una variabile del blocco non collegata oppure di un
#                        elenco di testi (con * come jolly): il valore scelto a runtime (es. codice errore
#                        dell'inverter) compare nel testo come Etichetta
#   elenca_valori: [Nome] -> elenchi di testi (o variabili) il cui valore e' deciso a runtime e non si ricava da dati fissi
#                        (es. codici di errore restituiti dalle funzioni dei carri): invece del segnaposto si elencano
#                        tutte le voci dell'elenco, una riga (variante) per voce, stesso ID. Si sceglie per ogni caso:
#                        segnaposto_valori (una sola riga con Err_Code o simile) oppure elenca_valori (tutte le voci)
#                        Se un elenco compare in entrambi vale elenca_valori. Esempio per avere tutti i codici degli inverter:
#                          - nome: [Inverter*]
#                            elenca_valori: ['*Error Code']
#   nota, chi, data: liberi, servono a ricordare perche' esiste la regola
#
# Esempio (CtrlK): AL_V esiste solo se V e' collegato; AL_KOff solo se K e' collegato; ogni altro
# allarme del blocco resta deciso dal motore:
#   - nome: [CtrlK*]
#     ruolo: attuatore
#     allarmi:
#       AL_V: {richiede: [V]}
#       AL_KOff: {richiede: [K]}
# La chiave di "allarmi" e' la fine del nome dell'istanza dell'allarme (CtrlK_PA_AL_KOff -> AL_KOff);
# i pin sono i nomi dei parametri del blocco. Un pin che non esiste nel blocco genera un avviso
# sull'allarme. Dopo ogni modifica premi "Rileggi il progetto".
#
# Per ogni campo vale la prima voce che corrisponde al blocco e lo definisce; il file del progetto
# viene letto prima di questo. Le voci nuove dei predefiniti vengono aggiunte da sole a questo file
# quando cambiano (salvo copia di sicurezza .bak); le tue modifiche non vengono sovrascritte.
# "generali":
#   false_su_segnale: promemoria (segnale collegato a FALSE -> allarme non generato) | ignora
#   false_su_EN:      blocco_bypassato (FALSE sull'abilitazione della chiamata) | ignora
#   blocchi_sconosciuti: chiedi (domanda nella scheda Domande, intanto generico) | generico
# "variabili_pilota" (campo di un blocco): lista di nomi (con * ?) di variabili che, quando una variabile del blocco
# e' assegnata in piu' punti, vincono sulle altre. Esempio: variabili_pilota: ['PRI.*'] -> se una delle assegnazioni
# e' PRI.NrIstanza, vale quella. Se piu' alternative corrispondono, l'ambiguita' resta (avviso "uso ambiguo").
# "assegnazioni_sequenziali" (campo di un blocco): lista di nomi (con * ?) di variabili che il blocco riassegna in tempi
# diversi per scopi diversi (es. PosEV: LTipo_PA prima per XPos1, poi per XPos2). Non e' un uso ambiguo: le alternative
# restano come varianti del testo e non viene posta nessuna domanda.
# "scelte_assegnazioni": per le variabili di un blocco assegnate in piu' punti (il testo dipende da quale vale):
#   - {blocco: Inverter*, variabile: LNrIstanza, sorgente: NrIstanza}
# Si crea dalla scheda Domande ("Usi ambigui"). Senza scelta il testo resta un segnaposto con un avviso.
"""

PREDEFINITE = dict(
    generali=dict(false_su_segnale='promemoria', false_su_EN='blocco_bypassato', blocchi_sconosciuti='chiedi'),
    blocchi=[
        dict(nome=['PosEV*'], ruolo='attuatore',
             allarmi={'AL_Contemp': dict(richiede=['XPos1', 'XPos2']),
                      'AL_CtrlMov': dict(uno_di=['XPos1', 'XPos2'])},
             assegnazioni_sequenziali=['LTipo_PA'],
             nota='sensori di posizione: contano i pin XPos1/XPos2 collegati (non i bit di Config); LTipo_PA e\' riassegnata in sequenza (Pos1 e Pos2): non e\' un uso ambiguo'),
        dict(nome=['CtrlK*'], ruolo='attuatore', richiede_uno_di=['V', 'K'],
             allarmi={'AL_V': dict(richiede=['V']), 'AL_KOff': dict(richiede=['K']), 'AL_KOn': dict(richiede=['K'])},
             nota='V = controllo del salvamotore, K = controllo del teleruttore: AL_V e AL_KOff/AL_KOn solo se collegati; W_Spento dipende da PowerON e condizioni di marcia, quindi resta sempre attivo'),
        dict(nome=['AccMot*', 'AccInverter*', 'EVM*', 'MC_*'], ruolo='attuatore'),
        dict(nome=['LivelliRabbocco*', 'LivelliRabbAna*'], ruolo='attuatore',
             allarmi={'W_RabbBloc': dict(richiede=['QRabbocco']), 'W_SvuotBloc': dict(richiede=['QSvuotamento'])},
             nota="tempo massimo di rabbocco/svuotamento solo se l'uscita corrispondente e' collegata"),
        dict(nome=['Rotobarile*'], ruolo='attuatore',
             allarmi={'AL_V': dict(richiede=['V']), 'AL_KVOff': dict(richiede=['K']), 'AL_KVOn': dict(richiede=['K'])},
             nota='rotobarile: salvamotore (V) e teleruttore (K) come CtrlK; ogni allarme solo se il suo ingresso e\' collegato'),
        dict(nome=['Dosatrice*'], ruolo='attuatore',
             allarmi={'AL_K': dict(uno_di=['V', 'K'], varianti={4: {0: ['V'], 1: ['K'], 2: ['K']}})},
             nota='dosatrici: salvamotore (V) e feedback (K) solo se collegati; serbatoio vuoto sempre attivo (dipende anche dal livello nei dati macchina)'),
        dict(nome=['Pompa', 'Pompa_*'], ruolo='attuatore',
             allarmi={'AL_K': dict(uno_di=['V', 'K'], varianti={4: {0: ['V'], 1: ['K'], 2: ['K']}}),
                      'AL_KVent': dict(uno_di=['V_Vent', 'K_Vent'], varianti={4: {0: ['V_Vent'], 1: ['K_Vent'], 2: ['K_Vent']}}),
                      'PO_AL_Flux': dict(richiede=['FlussostatoOK']),
                      'AG_Emerg': dict(richiede=['EmergenzaOK'])},
             nota='pompe: salvamotore (V), feedback (K), ventilazione, flussostato ed emergenza solo se collegati'),
        dict(nome=['RegTemp*'], ruolo='attuatore',
             allarmi={'AL_ErroreSonda': dict(richiede=['SondaTemp']),
                      'AL_ErroreSondaAux': dict(richiede=['SondaTempAux']),
                      'AL_LimDiffSonde': dict(richiede=['SondaTemp', 'SondaTempAux']),
                      'W_CtrlDiffSonde': dict(richiede=['SondaTemp', 'SondaTempAux']),
                      'AL_KRiscald': dict(uno_di=['V_Riscaldamento', 'K_Riscaldamento'], varianti={3: {0: ['V_Riscaldamento'], 1: ['K_Riscaldamento'], 2: ['K_Riscaldamento']}}),
                      'AL_KRiscaldAux': dict(uno_di=['V_RiscaldamentoAux', 'K_RiscaldamentoAux'], varianti={3: {0: ['V_RiscaldamentoAux'], 1: ['K_RiscaldamentoAux'], 2: ['K_RiscaldamentoAux']}}),
                      'AL_KRaffred': dict(uno_di=['V_Raffreddamento', 'K_Raffreddamento'], varianti={3: {0: ['V_Raffreddamento'], 1: ['K_Raffreddamento'], 2: ['K_Raffreddamento']}}),
                      'AL_KVent1': dict(uno_di=['V_Ventilazione1', 'K_Ventilazione1'], varianti={3: {0: ['V_Ventilazione1'], 1: ['K_Ventilazione1'], 2: ['K_Ventilazione1']}}),
                      'AL_KVent2': dict(uno_di=['V_Ventilazione2', 'K_Ventilazione2'], varianti={3: {0: ['V_Ventilazione2'], 1: ['K_Ventilazione2'], 2: ['K_Ventilazione2']}})},
             statiche_false_nomi=['Simboli.Pres_*', 'MSG.AL_K*', 'MSG.AL_V*', 'MSG.AL_ErroreSondaAux'],
             nota='regolatori di temperatura: i Pres_* (simboli collegati) partono da FALSE'),
        dict(nome=['Inverter*'], ruolo='attuatore', segnaposto_valori={'LErrorCode': 'Err_Code', '*Error Code': 'Err_Code'},
             nota='inverter: il codice errore (elenco di testi) e\' un valore runtime, nel testo compare come Err_Code'),
        dict(nome=['Carro*', 'Trasf*'], ruolo='attuatore', elenca_valori=['Galv_*_Core_FCErrors', 'Galv_*_Core_OperErrors'],
             nota='carri e trasferitori: il codice di errore restituito dalle funzioni (elenchi Galv_*_Core_*Errors) e\' deciso a runtime: una riga per ogni voce dell\'elenco (in alternativa segnaposto_valori)'),
        dict(nome=['Coperchi*'], ruolo='attuatore',
             allarmi={'AL_Aperto': dict(uno_di=['XApertura', 'XAperturaB']),
                      'AL_Chiuso': dict(richiede=['XChiusura']),
                      'AL_DiscrAp': dict(richiede=['XApertura', 'XAperturaB']),
                      'AL_K': dict(uno_di=['V', 'K'], varianti={5: {0: ['V'], 1: ['K'], 2: ['K']}})},
             nota='coperchi vasca: due sensori di apertura (XApertura, XAperturaB, come PosEV); V/K come CtrlK (se nessuno dei due e\' collegato il coperchio e\' una elettrovalvola); W_CondAp/W_CondCh sempre attivi'),
        dict(nome=['Scrubber*'], ruolo='attuatore',
             allarmi={'AG_Emergenza': dict(richiede=['EmergenzaOk']),
                      'AL_LivMin': dict(richiede=['LivMin_Serbatoio']),
                      'AL_TMaxRabb': dict(richiede=['LivRabb_Serbatoio']),
                      'AL_AvariaDrv': dict(richiede=['DriveOK']),
                      'AL_K_Aspir': dict(uno_di=['V_Aspirazione', 'K_Aspirazione'], varianti={2: {0: ['V_Aspirazione'], 1: ['K_Aspirazione'], 2: ['K_Aspirazione']}}),
                      'AL_K_Pompa': dict(uno_di=['V_Pompa', 'K_Pompa'], varianti={2: {0: ['V_Pompa'], 1: ['K_Pompa'], 2: ['K_Pompa']}}),
                      'AL_K_Pompa_Aux': dict(uno_di=['V_Pompa_Aux', 'K_Pompa_Aux'], varianti={2: {0: ['V_Pompa_Aux'], 1: ['K_Pompa_Aux'], 2: ['K_Pompa_Aux']}})},
             nota='scrubber: emergenza, livello minimo, rabbocco, drive e salvamotore (V)/teleruttore (K) delle tre utenze solo se il relativo ingresso e\' collegato'),
        dict(nome=['Chiller*'], ruolo='generico',
             nota='chiller: blocco di comunicazione (strutture IN/OUT con la macchina): allarmi di collegamento, mancata esecuzione comandi e avaria dipendono solo dai dati scambiati, quindi sempre generati'),
        dict(nome=['Raddr*', 'Dosatric*', 'Coperchi*', 'Moviment*', 'MovT_*', 'GalvMov*', 'Ultrasuon*',
                   'Livell*', 'Pomp*', 'Carro*', 'Trasf*', 'ModuloTrasf*', 'Rotobar*', 'Scrubber*', 'Chiller*',
                   'Analog*', 'Strument*', 'Inverter*', 'Pesatura*'], ruolo='attuatore',
             nota='blocchi campo della galvanica, carri e trasferitori'),
        dict(nome=['RotK*'], ruolo='attuatore', statiche_iniziali_false=True,
             default_ingressi=dict(ManStop=True, V=True, ConInd=True, AbiAll=True),
             nota='nastri: Config = presenza di EDM, sensore di arresto, controllo V (non conta il collegamento)'),
        dict(nome=['CicloJB*', 'Servizi*', 'GestioneCiclo*'], ruolo='gestione', nota='blocchi di gestione'),
        dict(nome=['ManutenzionePredittiva*', 'PA_Singolo*'], ruolo='generico',
             nota='controlli su valori impostati / allarmi generici: sempre generabili (salvo FALSE)'),
    ])


# ---------------------------------------------------------------------------------------------- percorsi
def cartella_app():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def percorso_aziendale():
    return os.path.join(cartella_app(), NOME_AZIENDALE)


def nome_progetto(zap_path):
    base = os.path.splitext(os.path.basename(zap_path))[0]
    return re.sub(r'_\d{8}_\d{4}$', '', base)          # Comipont2600_20261030_1535 -> Comipont2600


def _impostazioni_path():
    d = os.environ.get('APPDATA') or os.path.expanduser('~')
    return os.path.join(d, 'EstrattoreAllarmi', 'impostazioni.json')


def _impostazioni():
    try:
        with open(_impostazioni_path(), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _salva_impostazioni(d):
    p = _impostazioni_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8') as f:
        json.dump(d, f, ensure_ascii=False, indent=1)


def cartella_progetto(zap_path):
    """cartella scelta a mano per questo progetto, altrimenti <progetto>_estrattore accanto all'archivio"""
    nome = nome_progetto(zap_path)
    scelta = _impostazioni().get('cartelle', {}).get(nome)
    if scelta and os.path.isdir(scelta):
        return scelta
    return os.path.join(os.path.dirname(os.path.abspath(zap_path)), nome + '_estrattore')


def scegli_cartella_progetto(zap_path, cartella):
    d = _impostazioni()
    d.setdefault('cartelle', {})[nome_progetto(zap_path)] = cartella
    _salva_impostazioni(d)


def prepara_cartella(zap_path):
    """crea la cartella del progetto e vi sposta i file della versione precedente dell'app"""
    c = cartella_progetto(zap_path)
    os.makedirs(c, exist_ok=True)
    base = os.path.join(os.path.dirname(os.path.abspath(zap_path)), nome_progetto(zap_path))
    for vecchio, nuovo in ((base + '_verificati.json', 'verificati.json'), (base + '_estrazioni', 'estrazioni')):
        dst = os.path.join(c, nuovo)
        if os.path.exists(vecchio) and not os.path.exists(dst):
            try:
                shutil.move(vecchio, dst)
            except OSError:
                pass
    return c


def percorso_progetto(zap_path):
    return os.path.join(cartella_progetto(zap_path), 'regole.yaml')


# ---------------------------------------------------------------------------------------------- lettura
def _scrivi_nuovo(path, dati, intestazione=INTESTAZIONE, versione=False):
    with open(path, 'w', encoding='utf-8') as f:
        f.write(intestazione + '\n')
        if versione:
            yaml.safe_dump(dict(versione_predefiniti=VERSIONE_PREDEFINITI), f)
            f.write('\n')
        yaml.safe_dump(dict(generali=dati.get('generali', {})), f, allow_unicode=True, sort_keys=False)
        f.write('\n')
        yaml.safe_dump(dict(blocchi=dati.get('blocchi', [])), f, allow_unicode=True, sort_keys=False,
                       default_flow_style=None, width=110)


VERSIONE_PREDEFINITI = 13        # da aumentare quando cambiano i predefiniti (tabelle degli allarmi, nuovi blocchi)


def _nomi(b):
    n = b.get('nome') or []
    return {str(x).lower() for x in ([n] if isinstance(n, str) else n)}


def aggiorna_aziendale(path):
    """porta il file aziendale creato da una versione precedente allo stato dei predefiniti, senza toccare quello che
    l'utente ha scritto: aggiunge le voci mancanti (prima della prima voce che le comprende) e i campi mancanti alle
    voci con gli stessi nomi (es. le tabelle 'allarmi'). Una sola volta per versione (campo versione_predefiniti);
    prima di scrivere salva una copia .bak. Ritorna True se il file e' stato modificato."""
    try:
        with open(path, encoding='utf-8') as f:
            testo = f.read()
        d = yaml.safe_load(testo) or {}
        if not isinstance(d, dict) or int(d.get('versione_predefiniti') or 0) >= VERSIONE_PREDEFINITI:
            return False
        voci = [dict(b) for b in (d.get('blocchi') or []) if isinstance(b, dict)]
        for dflt in PREDEFINITE['blocchi']:
            uguali = [b for b in voci if _nomi(b) == _nomi(dflt)]
            if uguali:
                for k, v in dflt.items():
                    uguali[0].setdefault(k, v)
                continue
            # le voci con tabelle/regole proprie (allarmi, ...) si aggiungono anche se il nome compare gia' in una voce
            # generica (es. RegTemp* nell'elenco dei blocchi campo): vale la prima voce che definisce il campo
            sost = set(dflt) - {'nome', 'ruolo', 'nota', 'chi', 'data'}
            cons = [b for b in voci if not sost or sost & set(b)]
            gia = set().union(*[_nomi(b) for b in cons]) if cons else set()
            nuovi = [n for n in dflt['nome'] if n.lower() not in gia]      # (un nome gia' presente non va ripetuto)
            if not nuovi:
                continue
            voce = dict(dflt, nome=nuovi)
            pos = next((i for i, b in enumerate(voci)
                        if any(fnmatch.fnmatchcase(n.lower(), p_) for n in nuovi for p_ in _nomi(b))), len(voci))
            voci.insert(pos, voce)
        d['blocchi'] = voci
        d['versione_predefiniti'] = VERSIONE_PREDEFINITI
        shutil.copyfile(path, path + '.bak')
        intest = INTESTAZIONE.rstrip() + '\n'      # (la guida in testa al file si aggiorna con i predefiniti)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(intest + '\n')
            yaml.safe_dump(dict(versione_predefiniti=VERSIONE_PREDEFINITI), f)
            f.write('\n')
            yaml.safe_dump(dict(generali=d.get('generali') or {}), f, allow_unicode=True, sort_keys=False)
            f.write('\n')
            yaml.safe_dump(dict(blocchi=voci), f, allow_unicode=True, sort_keys=False, default_flow_style=None, width=110)
        return True
    except (OSError, ValueError, yaml.YAMLError):
        return False


def crea_aziendale_se_manca():
    p = percorso_aziendale()
    if not os.path.exists(p):
        try:
            _scrivi_nuovo(p, PREDEFINITE, versione=True)
        except OSError:
            return None
    else:
        aggiorna_aziendale(p)
    return p


def carica(path):
    """(regole, errori). File assente -> regole vuote, nessun errore."""
    if not path or not os.path.exists(path):
        return dict(blocchi=[], generali={}), []
    try:
        with open(path, encoding='utf-8') as f:
            d = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        return dict(blocchi=[], generali={}), ['%s: file non leggibile (%s)' % (os.path.basename(path), e)]
    errori = []
    nome_f = os.path.basename(path)
    if not isinstance(d, dict):
        return dict(blocchi=[], generali={}), ['%s: il file deve contenere "generali" e "blocchi"' % nome_f]
    blocchi = []
    for i, b in enumerate(d.get('blocchi') or [], 1):
        if not isinstance(b, dict) or not b.get('nome'):
            errori.append('%s: voce %d di "blocchi" senza nome' % (nome_f, i))
            continue
        extra = set(b) - CAMPI_BLOCCO
        if extra:
            errori.append('%s: voce %d (%s): campi sconosciuti %s' % (nome_f, i, b['nome'], ', '.join(sorted(extra))))
        if b.get('ruolo') not in RUOLI:
            errori.append('%s: voce %d (%s): ruolo "%s" non valido (attuatore, gestione, generico)'
                          % (nome_f, i, b['nome'], b.get('ruolo')))
            continue
        b = dict(b)
        if isinstance(b['nome'], str):
            b['nome'] = [b['nome']]
        b['nome'] = [str(x) for x in b['nome']]
        b['_file'] = nome_f
        blocchi.append(b)
    generali = {}
    for k, v in (d.get('generali') or {}).items():
        if k not in GENERALI:
            errori.append('%s: impostazione generale sconosciuta "%s"' % (nome_f, k))
        elif v not in GENERALI[k]:
            errori.append('%s: %s = "%s" non valido (%s)' % (nome_f, k, v, ' | '.join(GENERALI[k])))
        else:
            generali[k] = v
    # stesso nome in due voci dello stesso file
    # (e' un errore solo se le voci definiscono gli stessi campi: una voce con le tabelle e una generica col solo ruolo
    #  convivono, per ogni campo vale la prima)
    visti = {}
    for b in blocchi:
        sost = set(b) - {'nome', 'ruolo', 'nota', 'chi', 'data', '_file'}
        for n in b['nome']:
            for s_ in visti.get(n.lower(), []):
                if (sost & s_) or (not sost and not s_):
                    errori.append('%s: "%s" compare in piu\' voci con gli stessi campi (vale la prima)' % (nome_f, n))
                    break
            visti.setdefault(n.lower(), []).append(sost)
    scelte = []
    for i, c in enumerate(d.get('scelte_assegnazioni') or [], 1):
        if isinstance(c, dict) and c.get('blocco') and c.get('variabile') and c.get('sorgente'):
            scelte.append(dict(blocco=str(c['blocco']), variabile=str(c['variabile']), sorgente=str(c['sorgente'])))
        else:
            errori.append('%s: voce %d di "scelte_assegnazioni" incompleta (servono blocco, variabile, sorgente)' % (nome_f, i))
    return dict(blocchi=blocchi, generali=generali, scelte=scelte), errori


def unisci(progetto, azienda):
    g = dict(azienda.get('generali') or {})
    g.update(progetto.get('generali') or {})
    return dict(blocchi=list(progetto.get('blocchi') or []) + list(azienda.get('blocchi') or []), generali=g,
                scelte=list(progetto.get('scelte') or []) + list(azienda.get('scelte') or []))


def regola_per(regole, blocco):
    for r in regole.get('blocchi') or []:
        if any(fnmatch.fnmatchcase(blocco.lower(), p.lower()) for p in r['nome']):
            return r
    return None


# ---------------------------------------------------------------------------------------------- scrittura
def aggiungi(path, nome, ruolo, nota='', origine='risposta a una domanda'):
    """aggiunge una voce in fondo a "blocchi" senza toccare il resto del file (commenti compresi)"""
    voce = dict(nome=[nome], ruolo=ruolo)
    if nota:
        voce['nota'] = nota
    voce.update(chi=getpass.getuser(), data=datetime.date.today().isoformat(), origine=origine)
    if not os.path.exists(path):
        intest = ('# Regole di questo progetto: valgono prima di quelle aziendali (%s).\n'
                  '# Stesso formato del file aziendale.\n' % NOME_AZIENDALE)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        _scrivi_nuovo(path, dict(generali={}, blocchi=[voce]), intest)
        return
    with open(path, encoding='utf-8') as f:
        testo = f.read()
    d = yaml.safe_load(testo) or {}
    if re.search(r'(?m)^blocchi:\s*\[\s*\]\s*(#.*)?$', testo):
        testo = re.sub(r'(?m)^blocchi:\s*\[\s*\]\s*(#.*)?$', 'blocchi:', testo)     # lista vuota in linea -> a blocco
        with open(path, 'w', encoding='utf-8') as f:
            f.write(testo)
    chiavi = [m.group(1) for m in re.finditer(r'(?m)^([A-Za-z_]+):', testo)]
    # si accoda solo se "blocchi:" e' scritta a blocco (non "blocchi: []"): dopo una lista vuota in linea una voce
    # accodata renderebbe il file illeggibile
    if (chiavi and chiavi[-1] == 'blocchi' and isinstance(d.get('blocchi'), list)
            and re.search(r'(?m)^blocchi:\s*(#.*)?$', testo)):
        pezzo = yaml.safe_dump([voce], allow_unicode=True, sort_keys=False, default_flow_style=None, width=110)
        with open(path, 'a', encoding='utf-8') as f:
            if not testo.endswith('\n'):
                f.write('\n')
            f.write(pezzo)
    else:
        d.setdefault('blocchi', []).append(voce)
        with open(path, 'w', encoding='utf-8') as f:
            yaml.safe_dump(d, f, allow_unicode=True, sort_keys=False, default_flow_style=None, width=110)


def aggiungi_scelta(path, blocco, variabile, sorgente):
    """registra quale assegnazione vale per una variabile assegnata in piu' punti (voce di "scelte_assegnazioni")"""
    voce = dict(blocco=blocco, variabile=variabile, sorgente=sorgente,
                chi=getpass.getuser(), data=datetime.date.today().isoformat())
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('# Regole di questo progetto: valgono prima di quelle aziendali (%s).\n'
                    '# Stesso formato del file aziendale.\n\n' % NOME_AZIENDALE)
            yaml.safe_dump(dict(generali={}, blocchi=[]), f, allow_unicode=True, sort_keys=False)
            f.write('\n')
            yaml.safe_dump(dict(scelte_assegnazioni=[voce]), f, allow_unicode=True, sort_keys=False,
                           default_flow_style=None, width=110)
        return
    with open(path, encoding='utf-8') as f:
        testo = f.read()
    d = yaml.safe_load(testo) or {}
    esist = d.get('scelte_assegnazioni') if isinstance(d.get('scelte_assegnazioni'), list) else []
    esist = [c for c in esist if not (isinstance(c, dict) and c.get('blocco') == blocco and c.get('variabile') == variabile)]
    chiavi = [m.group(1) for m in re.finditer(r'(?m)^([A-Za-z_]+):', testo)]
    if 'scelte_assegnazioni' not in chiavi:
        with open(path, 'a', encoding='utf-8') as f:
            if not testo.endswith('\n'):
                f.write('\n')
            f.write('\n')
            yaml.safe_dump(dict(scelte_assegnazioni=[voce]), f, allow_unicode=True, sort_keys=False,
                           default_flow_style=None, width=110)
    else:
        d['scelte_assegnazioni'] = esist + [voce]
        with open(path, 'w', encoding='utf-8') as f:
            yaml.safe_dump(d, f, allow_unicode=True, sort_keys=False, default_flow_style=None, width=110)


# ---------------------------------------------------------------------------------------------- dizionario
NOME_PAROLE = 'parole_aziendali.txt'


def percorso_parole_aziendali():
    return os.path.join(cartella_app(), NOME_PAROLE)


def percorso_parole_progetto(zap_path):
    return os.path.join(cartella_progetto(zap_path), 'parole.txt')


def carica_parole(*paths):
    """parole accettate dal controllo ortografico (una per riga, # = commento)"""
    out = set()
    for p in paths:
        try:
            with open(p, encoding='utf-8') as f:
                for r in f:
                    r = r.split('#')[0].strip()
                    if r:
                        out.add(r.lower())
        except OSError:
            pass
    return out


def aggiungi_parola(path, parola):
    nuovo = not os.path.exists(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'a', encoding='utf-8') as f:
        if nuovo:
            f.write('# Parole accettate dal controllo ortografico dei testi (una per riga)\n')
        f.write(parola.strip() + '\n')


def descrizione(path):
    if not path:
        return '-'
    if not os.path.exists(path):
        return '%s (non presente)' % path
    t = datetime.datetime.fromtimestamp(os.path.getmtime(path)).strftime('%d/%m/%Y %H:%M')
    return '%s (modificato %s)' % (path, t)
