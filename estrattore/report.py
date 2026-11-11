"""Elaborazione dei risultati del motore: classificazione degli avvisi, spunte "verificato",
confronto con l'estrazione precedente ed esportazione in Excel."""
import datetime
import json
import os
import re
import shutil

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

try:
    from . import regole
except ImportError:
    import regole

# ---------------------------------------------------------------------------------------------- avvisi
# Gravita': 1 = errore probabile nel progetto, 2 = da verificare, 3 = informativo
CATEGORIES = [
    # (codice, descrizione, gravita', funzione che riconosce l'avviso)
    ('testo_assente', 'Richiamo a un testo assente nell\'elenco', 1, None),
    ('testo_vuoto', 'Allarme richiamato con testo vuoto', 1, None),
    ('testo_dismesso', 'Testo segnato con # (non più usato) ma l\'allarme può scattare', 1, None),
    ('ingresso_senza_rif', 'Ingresso senza riferimento allo schema nel nome del simbolo', 1, None),
    ('livello_pompa', 'Pompa associata a una vasca senza nessuna fonte di livello', 2, None),
    ('config_posev', 'PosEV: sensori di posizione previsti dalla configurazione diversi dai collegamenti', 2, None),
    ('feedback_uscite', 'Ingressi di feedback collegati su un\'uscita non collegata', 2, None),
    ('rif_incrociato', 'Stesso riferimento su posizioni diverse dello stesso blocco', 1, None),
    ('ingresso_non_sorvegliato', 'Sensore collegato ma nessun allarme generato lo sorveglia', 1, None),
    ('testo_duplicato', 'Stesso testo in allarmi di blocchi diversi', 2, None),
    ('traduzioni', 'Testi non tradotti in una lingua del progetto (scheda Traduzioni mancanti)', 2, None),
    ('ortografia', 'Possibile errore di battitura nel testo', 2, None),
    ('collegamento_hmi', 'Nome scritto in una struttura HMI che il blocco non usa', 1,
     lambda w: w.startswith('collegamento HMI')),
    ('sensore_incrociato', 'Nome del sensore incrociato tra le posizioni', 1,
     lambda w: w.startswith('nome sensore incrociato')),
    ('ingresso_logica', 'Ingresso del simbolo collegato tramite logica senza blocco simbolo', 1,
     lambda w: w.startswith('ingresso ') and 'logica' in w),
    ('lista_incoerente', 'Elenco di testi incoerente col dato mostrato (probabile errore nel testo dell\'allarme)', 1,
     lambda w: w.startswith('elenco di testi incoerente')),
    ('stringa_vuota', 'Campo stringa non collegato: resta vuoto nel testo', 2,
     lambda w: w.startswith('campo stringa SD_')),
    ('uso_ambiguo', "Variabile assegnata in piu' punti: il testo dipende da quale vale (scheda Domande)", 1,
     lambda w: w.startswith('uso ambiguo')),
    ('versioni_blocco', 'Versioni diverse dello stesso blocco in CPU o software unit diverse', 2,
     lambda w: w.startswith('versioni diverse del blocco')),
    ('non_collegato', 'Parametro non collegato o valore non determinato', 1, None),
    ('nomi', 'Nome del sensore e posizione non concordano', 2, lambda w: w.startswith('nomi')),
    ('named_assente', 'Named value con valore assente nell\'elenco di testi associato', 1, None),
    ('named_alias', 'Named value diversi con lo stesso valore (alias: segnare verificato se voluto)', 2, None),
    ('named_testo', 'Nome del named value e testo dell\'elenco non concordano', 2, None),
    ('rete_non_trovata', 'Rete dell\'allarme non trovata: testo da verificare in TIA', 2,
     lambda w: w.startswith('rete Program_Alarm') and 'non trovata' in w),
]
NAMED_KEY = 'None|None|@named'      # chiave dei controlli di progetto (named value), compatibile con verificati.json
CAT_BY_CODE = {c[0]: c for c in CATEGORIES}
GRAVITA = {1: 'Errore probabile', 2: 'Da verificare', 3: 'Informativo'}


def dove(a):
    """percorso per trovare l'istanza nel programma: CPU, software unit/cartelle/blocco, istanza chiamata (dal livello piu' alto)"""
    out = []
    for el in a.get('location') or []:
        b = el.get('blocco') or ''
        pth = [x for x in ([el.get('unita')] + list(el.get('cartelle') or [])) if x]
        if pth:
            b = '/'.join(pth + [b])
        if el.get('tipo') == 'Program_Alarm':
            out.append(b)
        else:
            out.append('%s: %s' % (b, el.get('istanza') or ''))
    if a.get('cpu') and out:
        out.insert(0, '[%s]' % a['cpu'])
    return '  \u203a  '.join(out)


MOTIVI = ('non attivabile', 'senza sensore', 'non generabili', 'bypassato', 'segnaposto')


def motivo_esclusione(a):
    return '; '.join(w for w in a.get('warnings') or [] if any(m in w for m in MOTIVI))


REF_TESTO = re.compile(r'\(([A-Z]{1,4}\d[\w/.\-]*(?:\s*,\s*[A-Z]{1,4}\d[\w/.\-]*)*)\)')


def riferimenti(testo):
    out = []
    for m in REF_TESTO.finditer(testo or ''):
        out += [r for r in re.split(r'\s*,\s*', m.group(1)) if r]
    return out


def descrizione_senza_rif(testo):
    t = REF_TESTO.sub('', testo or '')
    t = re.sub(r'\b(ON|OFF)\b', '', t)
    return re.sub(r'\s+', ' ', t.split(':')[-1]).strip()


def istanza_blocco(a):
    """istanza del blocco che contiene il Program_Alarm (percorso senza l'ultimo elemento)"""
    parts = (a.get('instance') or '').split('\\')
    return '\\'.join(parts[:-1]) or (a.get('db') or '')


def _firma_ingressi(a):
    """insieme dei simboli degli ingressi del blocco collegati per questo allarme"""
    return frozenset((i.get('ingresso'), i.get('simbolo')) for i in (a.get('ingressi') or []))


def _chiave_rif(r):
    m = re.match(r'([A-Za-z]+)(\d+)(.*)', r)
    return (m.group(1), int(m.group(2)), m.group(3)) if m else (r, 0, '')


_DIZ = {}


def _dizionario(lingua):
    """dizionario generico (solo per escludere parole comuni); assente -> vuoto"""
    if lingua not in _DIZ:
        try:
            from spellchecker import SpellChecker
            _DIZ[lingua] = SpellChecker(language=lingua)
        except Exception:
            _DIZ[lingua] = None
    return _DIZ[lingua]


def _lev(a, b, maxd=2):
    if abs(len(a) - len(b)) > maxd:
        return maxd + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > maxd:
            return maxd + 1
        prev = cur
    return prev[-1]


_PAROLA = re.compile(r'[A-Za-zÀ-ÿ]{5,}')


def controllo_ortografico(allarmi, accettate=()):
    """[(allarme, testo dell'avviso)]: una segnalazione per parola sospetta e lingua, ripetuta per ogni allarme che la contiene.
    Una parola e' sospetta se non e' nei dizionari e somiglia (1-2 lettere, stessa iniziale, non solo la desinenza) a
    una parola piu' frequente negli stessi testi: almeno 1,5 volte se quella e' nel dizionario (Poseriore /
    Posteriore), almeno 3 volte se e' anch'essa un termine tecnico (Temperarure / Temperature)."""
    conta, primo, dove = {}, {}, {}
    for a in allarmi:
        vs = a.get('variants') or [dict(texts_by_language=a.get('texts_by_language') or {}, text=a.get('text'))]
        for v in vs:
            tl = v.get('texts_by_language') or {}
            if not tl and v.get('text'):
                tl = {a.get('base_language') or 'it-IT': v['text']}
            for lang, t in tl.items():
                t = re.sub(r'<[^>]*>|\[[^\]]*\]', ' ', t or '')
                for w in _PAROLA.findall(t):
                    if w.isupper():
                        continue
                    k = (lang[:2].lower(), w.lower())
                    conta[k] = conta.get(k, 0) + 1
                    primo.setdefault(k, (a, lang, w))
                    if all(x is not a for x in dove.setdefault(k, [])):
                        dove[k].append(a)
    per_lingua = {}
    for (l, w), n in conta.items():
        per_lingua.setdefault(l, {})[w] = n
    out = []
    for l, cnt in per_lingua.items():
        diz = [d for d in (_dizionario(l), _dizionario('en') if l != 'en' else None) if d is not None]
        for w, n in sorted(cnt.items()):
            if w in accettate or any(w in d for d in diz):
                continue
            best = None
            for v, m in cnt.items():
                if v == w or v[0] != w[0] or m <= n or abs(len(v) - len(w)) > 2:
                    continue
                # la parola frequente e' nel dizionario (parola vera): basta che compaia piu' spesso (1,5 volte),
                # altrimenti (due termini tecnici) serve una netta prevalenza (3 volte)
                if m < max((1.5 if any(v in d for d in diz) else 3) * n, 2):
                    continue
                cp = len(os.path.commonprefix([v, w]))
                if cp >= min(len(v), len(w)) - 2:
                    continue        # stessa radice, cambia solo la desinenza: plurale, femminile, intervento/intervenuta
                if _lev(w, v) <= (1 if len(w) < 7 else 2) and (best is None or m > best[1]):
                    best = (v, m)
            if best:
                a, lang, orig = primo[(l, w)]
                msg = 'Parola «%s» (%s, %d volte): forse «%s» (%d volte)?' % (orig, lang, n, best[0], best[1])
                out.extend((x, msg) for x in dove[(l, w)])
    return out


def alarm_key(a):
    return '%s|%s|%s' % (a.get('cpu'), a.get('db'), a.get('instance'))


def all_texts(a):
    vs = a.get('variants') or []
    return [v['text'] for v in vs] if vs else [a.get('text') or '']


def diff_testi(vecchi, nuovi):
    """Sintesi leggibile della differenza tra due elenchi di testi (varianti): solo cio' che e' cambiato.
    Con piu' varianti: elenca quelle tolte (-) e aggiunte (+) togliendo il prefisso/suffisso comune a tutte;
    con un solo testo per parte: evidenzia le parole cambiate [prima -> dopo]."""
    import difflib
    vecchi, nuovi = list(vecchi), list(nuovi)
    if len(vecchi) == 1 and len(nuovi) == 1:
        a, b = vecchi[0].split(), nuovi[0].split()
        out = []
        for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
            if op == 'equal':
                out.append('...' if i2 - i1 > 6 else ' '.join(a[i1:i2]))
            else:
                out.append('[%s \u2192 %s]' % (' '.join(a[i1:i2]) or '\u2205', ' '.join(b[j1:j2]) or '\u2205'))
        return ' '.join(out)
    so, sn = set(vecchi), set(nuovi)
    tolti = [t for t in vecchi if t not in sn]
    aggiunti = [t for t in nuovi if t not in so]
    uguali = len([t for t in vecchi if t in sn])
    tutti = [t.split() for t in vecchi + nuovi if t]
    pre = suf = 0
    if len(tutti) > 1:
        m = min(len(t) for t in tutti)
        while pre < m and all(t[pre] == tutti[0][pre] for t in tutti):
            pre += 1
        while suf < m - pre and all(t[-1 - suf] == tutti[0][-1 - suf] for t in tutti):
            suf += 1

    def core(t):
        w = t.split()
        return ' '.join(w[pre:len(w) - suf if suf else len(w)]) or t
    righe = ['\u2212 ' + core(t) for t in tolti] + ['+ ' + core(t) for t in aggiunti]
    if (pre or suf) and righe:
        righe.append('(parte comune: %s%s)' % (' '.join(tutti[0][:pre]) + ' \u2026 ' if pre else '',
                                             ' '.join(tutti[0][len(tutti[0]) - suf:]) if suf else ''))
    if uguali:
        righe.append('(%d varianti invariate)' % uguali)
    return '\n'.join(righe)


# uscite del blocco e relativi ingressi di feedback (salvamotore V, teleruttore K): blocco -> [(uscita, [feedback])]
USCITE_FEEDBACK = {
    'RegTemp': [('QRiscaldamento', ['V_Riscaldamento', 'K_Riscaldamento']),
                ('QRiscaldamentoAux', ['V_RiscaldamentoAux', 'K_RiscaldamentoAux']),
                ('QRaffreddamento', ['V_Raffreddamento', 'K_Raffreddamento']),
                ('QVentilazione1', ['V_Ventilazione1', 'K_Ventilazione1']),
                ('QVentilazione2', ['V_Ventilazione2', 'K_Ventilazione2'])],
    'Pompa': [('Q', ['V', 'K']), ('Q_Vent', ['V_Vent', 'K_Vent'])],
}


def ik_p(a):
    return (a.get('cpu'), istanza_blocco(a))


def conta(allarmi):
    """(ID distinti, allarmi reali): da un ID possono nascere piu' allarmi (varianti ON/OFF, posizioni...)"""
    ids, n = set(), 0
    for a in allarmi:
        ids.add((a.get('cpu'), a.get('number')) if a.get('number') is not None else (a.get('cpu'), a.get('instance')))
        n += len(all_texts(a))
    return len(ids), n


def checks_of(a):
    """[(codice, gravita', testo dell'avviso)] per un allarme richiamato e generabile"""
    out = []
    texts = all_texts(a)
    if not any((t or '').strip() for t in texts):
        out.append(('testo_vuoto', 1, 'Allarme senza testo nel progetto (testo vuoto)'))
    for t in texts:
        if re.match(r'\s*#', t or ''):
            out.append(('testo_dismesso', 1, 'Testo segnato con # (non più usato) ma l\'allarme può scattare: '
                                             'togliere il richiamo oppure il #'))
        for m in re.finditer(r'\[valore (\d+) non in elenco ([^\]]+)\]', t or ''):
            out.append(('testo_assente', 1, 'Valore %s assente nell\'elenco di testi %s' % (m.group(1), m.group(2))))
        for m in re.finditer(r'<([^>]+)>', t or ''):
            out.append(('non_collegato', 1, 'Campo non risolto: %s' % m.group(1)))
    for w in a.get('warnings') or []:
        for code, _d, grav, fn in CATEGORIES:
            if fn and fn(w):
                out.append((code, grav, w))
                break
    seen, res = set(), []
    for c in out:
        if c[2] not in seen:
            seen.add(c[2])
            res.append(c)
    return res


def missing_translations(a):
    for w in a.get('warnings') or []:
        if w.startswith('testo non tradotto in:'):
            return [x.strip() for x in w.split(':', 1)[1].split(',') if x.strip()]
    return []


class Risultato(object):
    """Risultato di un'estrazione con le viste che servono all'app."""

    def __init__(self, data, zap_path=None, parole=None):
        self.data = data
        self.zap_path = zap_path
        self.parole = {p.lower() for p in (parole or ())}
        self.alarms = data.get('alarms', [])
        self.languages = data.get('languages', [])

    @property
    def documentati(self):
        """allarmi per la documentazione: richiamati e generabili"""
        return [a for a in self.alarms if a.get('called') and a.get('activatable', True)]

    @property
    def riserve(self):
        return [a for a in self.alarms if not a.get('called')]

    @property
    def non_generati(self):
        """allarmi interi o varianti che il codice non puo' far scattare"""
        return [a for a in self.alarms if a.get('called') and (not a.get('activatable', True) or a.get('variants_excluded'))]

    def controlli(self, verificati=None):
        """[dict(gravita, categoria, cpu, numero, istanza, avviso, verificato, nota)] ordinati per gravita'"""
        verificati = verificati or {}
        out = []
        glob = self._globali()
        doc = {id(a) for a in self.documentati}
        for a in self.alarms:
            if id(a) not in doc and id(a) not in glob:
                continue
            for code, grav, testo in (checks_of(a) if id(a) in doc else []) + glob.get(id(a), []):
                v = verificati.get(alarm_key(a), {}).get(testo)
                out.append(dict(gravita=grav, categoria=CAT_BY_CODE[code][1], codice=code, cpu=a.get('cpu'),
                                numero=a.get('number'), istanza=a.get('instance'), db=a.get('db'),
                                avviso=testo, verificato=bool(v), nota=(v or {}).get('nota') or '',
                                chiave=alarm_key(a), dove=dove(a),
                                parola=testo.split('«')[1].split('»')[0] if code == 'ortografia' else None))
        # coerenza tra tipi named value e elenchi di testi (non legata a un allarme: chiave di progetto)
        for n in self.data.get('named_check') or []:
            code = 'named_' + n['esito']
            v = verificati.get(NAMED_KEY, {}).get(n['avviso'])
            out.append(dict(gravita=CAT_BY_CODE[code][2], categoria=CAT_BY_CODE[code][1], codice=code, cpu=None,
                            numero=n.get('valore') if n['esito'] != 'alias' else None, istanza=n['nome'], db=None,
                            avviso=n['avviso'], verificato=bool(v), nota=(v or {}).get('nota') or '',
                            chiave=NAMED_KEY, dove='Named value %s' % n['tipo'] +
                            (' / elenco %s' % n['elenco'] if n.get('elenco') else ''), parola=None))
        out.sort(key=lambda c: (c['verificato'], c['gravita'], c['cpu'] or '', c['numero'] or 0))
        return out

    def _globali(self):
        """controlli che confrontano allarmi diversi: {id(allarme): [(codice, gravita', testo)]}"""
        if getattr(self, '_glob', None) is not None:
            return self._glob
        res = {}
        doc = self.documentati
        # ingressi senza riferimento allo schema (una sola segnalazione per blocco chiamato e ingresso)
        visti = set()
        for a in doc:
            ik = (a.get('cpu'), istanza_blocco(a))
            for x in a.get('ingressi') or []:
                if not x.get('riferimento') and (ik, x['ingresso'], x['simbolo']) not in visti:
                    visti.add((ik, x['ingresso'], x['simbolo']))
                    res.setdefault(id(a), []).append(('ingresso_senza_rif', 1, 'Ingresso %s = "%s": manca il riferimento '
                                                      'allo schema tra parentesi alla fine del nome' % (x['ingresso'], x['simbolo'])))
        # pompe associate a una vasca che non ha nessuna fonte di livello: ne' ingressi livello esterni collegati
        # ne' un controllo livelli (LivelliRabbocco/LivelliRabbAna richiamato) sulla vasca
        coperte = {(a.get('cpu'), v) for a in self.alarms if a.get('called') for v in (a.get('vasche_livello') or [])}
        visti_p = set()
        for a in doc:
            if a.get('fb_alarm') != 'Pompa' or not (a.get('instance') or '').endswith('Pompa_PA_W_NoLiv'):
                continue
            m = re.match(r'NrVasca = (\d+)', (a.get('values') or {}).get('2') or '')
            nmax = (self.data.get('costanti') or {}).get('NumVasche')
            if not m or int(m.group(1)) < 1 or ik_p(a) in visti_p:
                continue
            if nmax and int(m.group(1)) > nmax:
                continue        # numero oltre #NumVasche: segnaposto speciale per assegnare i nomi alle pompe
            visti_p.add(ik_p(a))
            if {'LivExtStart', 'LivExtStop'} & set(a.get('collegati') or []) or (a.get('cpu'), int(m.group(1))) in coperte:
                continue
            res.setdefault(id(a), []).append(('livello_pompa', 2, 'Pompa associata alla vasca %s: la pompa non ha ingressi '
                                              'livello collegati e la vasca non ha nessun controllo livelli associato '
                                              '(LivelliRabbocco/LivelliRabbAna)' % m.group(1)))
        # feedback collegati su uscite non collegate (dimenticanza). Un'uscita senza feedback e' normale: puo' essere una EV
        visti_u = set()
        for a in doc:
            tab = next((v for k, v in USCITE_FEEDBACK.items() if (a.get('fb_alarm') or '').startswith(k)), None)
            if not tab or ik_p(a) in visti_u or a.get('collegati') is None:
                continue
            visti_u.add(ik_p(a))
            col = set(a.get('collegati') or [])
            for q, fbk in tab:
                fc = [x for x in fbk if x in col]
                if q not in col and fc:
                    res.setdefault(id(a), []).append(('feedback_uscite', 2, 'Ingresso/i di feedback %s collegato/i ma '
                                                      'l\'uscita %s non e\' collegata' % (', '.join(fc), q)))
        # PosEV: la parola di configurazione prevede XPos1/XPos2 diversamente dai pin collegati
        visti_c = set()
        for a in self.alarms:
            cfg = a.get('config_posizioni')
            if not a.get('called') or not cfg or ik_p(a) in visti_c or a.get('collegati') is None:
                continue
            visti_c.add(ik_p(a))
            col = set(a.get('collegati') or [])
            for k in ('1', '2'):
                if cfg.get(k) is True and 'XPos' + k not in col:
                    res.setdefault(id(a), []).append(('config_posev', 2, 'Configurazione: sensore di posizione %s previsto '
                                                      'ma l\'ingresso XPos%s non e\' collegato' % (k, k)))
                elif cfg.get(k) is False and 'XPos' + k in col:
                    res.setdefault(id(a), []).append(('config_posev', 2, 'Ingresso XPos%s collegato ma la configurazione '
                                                      'non prevede il sensore di posizione %s' % (k, k)))
        # sensori collegati che nessun allarme generato sorveglia: il riferimento compare solo in allarmi o varianti
        # esclusi (es. sensore cablato ma bit di presenza a 0 nella configurazione del PosEV). Un ingresso il cui
        # riferimento non compare in nessun testo (es. K del CtrlK, testi senza riferimento) non si giudica.
        per_istanza = {}
        for a in self.alarms:
            if a.get('called'):
                per_istanza.setdefault((a.get('cpu'), a.get('db'), istanza_blocco(a)), []).append(a)
        for lst in per_istanza.values():
            gen = [t for a in lst if a.get('activatable', True) for t in all_texts(a)]
            esc = [(a, t) for a in lst for t in ((a.get('variants_excluded') or [])
                                                 if a.get('activatable', True) or a.get('variants_excluded')
                                                 else all_texts(a))]
            visti = set()
            for a in lst:
                for x in a.get('ingressi') or []:
                    r = x.get('riferimento')
                    if not r or (x['ingresso'], r) in visti:
                        continue
                    visti.add((x['ingresso'], r))
                    rr = set(riferimenti('(%s)' % r)) or {r}
                    if any(rr <= set(riferimenti(t)) for t in gen):
                        continue
                    dove_esc = [b for b, t in esc if rr <= set(riferimenti(t))]
                    if dove_esc:
                        b = dove_esc[0]
                        res.setdefault(id(b), []).append(('ingresso_non_sorvegliato', 1,
                            'Ingresso %s = "%s" collegato, ma i suoi allarmi sono esclusi (non generabili): '
                            'verificare la configurazione (es. bit di presenza del sensore) o il collegamento'
                            % (x['ingresso'], x['simbolo'])))
        # stesso testo in blocchi diversi (copia-incolla senza cambiare nome o riferimento)
        per_testo = {}
        for a in doc:
            for t in set(all_texts(a)):
                per_testo.setdefault((a.get('cpu'), t), []).append(a)
        for (cpu, t), lst in per_testo.items():
            if len({istanza_blocco(a) for a in lst}) > 1:
                for a in lst:
                    altri = sorted({str(b.get('number')) for b in lst if istanza_blocco(b) != istanza_blocco(a)})
                    res.setdefault(id(a), []).append(('testo_duplicato', 2, 'Testo "%s" uguale a quello degli allarmi N° %s'
                                                      % (t, ', '.join(altri))))
        # stesso riferimento su posizioni diverse dello stesso blocco (es. Avanti e Indietro con lo stesso SQ)
        per_blocco = {}
        for a in doc:
            per_blocco.setdefault((a.get('cpu'), istanza_blocco(a)), []).append(a)
        for lst in per_blocco.values():
            uso = {}
            for a in lst:
                for t in all_texts(a):
                    for r in riferimenti(t):
                        uso.setdefault(r, {}).setdefault(descrizione_senza_rif(t), []).append(a)
            for r, descr in uso.items():
                ds = list(descr)
                # contano solo coppie di descrizioni di Program_Alarm distinti collegati a ingressi diversi:
                # le varianti On/Off dello stesso allarme non contano, e due allarmi sullo stesso ingresso
                # (es. soglie Max/Min dello stesso livello) sono un altro problema (struttura del blocco)
                coppie = [(x, y) for i, x in enumerate(ds) for y in ds[i + 1:]
                          if len(set(x.split()) ^ set(y.split())) == 2
                          and any(ax is not ay and _firma_ingressi(ax) != _firma_ingressi(ay)
                                  for ax in descr[x] for ay in descr[y])]
                for x, y in coppie[:1]:
                    a = descr[x][0]
                    res.setdefault(id(a), []).append(('rif_incrociato', 1, 'Riferimento %s usato sia per "%s" sia per "%s"'
                                                      % (r, x, y)))
        # errori di battitura: parola rara molto simile a una frequente nello stesso progetto e lingua
        for a, testo in controllo_ortografico(doc, self.parole):
            res.setdefault(id(a), []).append(('ortografia', 2, testo))
        self._glob = res
        return res

    def componenti(self):
        """{riferimento: [(allarme, testo)]} per l'indice per componente"""
        res = {}
        for a in self.documentati:
            for t in all_texts(a):
                for r in riferimenti(t):
                    res.setdefault(r, []).append((a, t))
        return res

    def traduzioni(self):
        """{lingua: [allarmi senza traduzione]}"""
        res = {}
        for a in self.documentati:
            for l in missing_translations(a):
                res.setdefault(l, []).append(a)
        return res


# ---------------------------------------------------------------------------------------------- verificati
def percorso_verificati(zap_path):
    return os.path.join(regole.cartella_progetto(zap_path), 'verificati.json')


def carica_verificati(path):
    """{chiave allarme: {testo avviso: dict(nota, chi, data)}}"""
    res = {}
    if path and os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            for e in json.load(f):
                k = '%s|%s|%s' % (e.get('cpu'), e.get('db'), e.get('istanza'))
                res.setdefault(k, {})[e.get('avviso')] = dict(nota=e.get('nota'), chi=e.get('chi'), data=e.get('data'))
    return res


def salva_verificati(path, verificati):
    lst = []
    for k, d in sorted(verificati.items()):
        cpu, db, ist = k.split('|', 2)
        for avv, info in sorted(d.items()):
            lst.append(dict(cpu=cpu, db=db, istanza=ist, avviso=avv, nota=info.get('nota'),
                            chi=info.get('chi'), data=info.get('data')))
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(lst, f, ensure_ascii=False, indent=1)


# ---------------------------------------------------------------------------------------------- confronto
def percorso_storico(zap_path):
    return os.path.join(regole.cartella_progetto(zap_path), 'estrazioni')


def salva_estrazione(zap_path, data):
    d = percorso_storico(zap_path)
    os.makedirs(d, exist_ok=True)
    nome = datetime.datetime.now().strftime('%Y%m%d_%H%M%S') + '_' + os.path.basename(zap_path) + '.json'
    p = os.path.join(d, nome)
    with open(p, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False)
    return p


def estrazione_precedente(zap_path, attuale=None):
    d = percorso_storico(zap_path)
    if not os.path.isdir(d):
        return None
    files = sorted(f for f in os.listdir(d) if f.endswith('.json'))
    if attuale:
        files = [f for f in files if os.path.join(d, f) != attuale]
    return os.path.join(d, files[-1]) if files else None


def _data_da_nome(nome):
    """'20261105_165500_xxx.zap17.json' -> '05/11/2026 16:55'"""
    m = re.match(r'(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})', nome)
    return '%s/%s/%s %s:%s' % (m.group(3), m.group(2), m.group(1), m.group(4), m.group(5)) if m else nome


def elenco_estrazioni(zap_path):
    """Estrazioni automatiche salvate, dalla piu' recente: [dict(percorso, data, dimensione)]"""
    d = percorso_storico(zap_path)
    if not os.path.isdir(d):
        return []
    res = []
    for f in sorted((f for f in os.listdir(d) if f.endswith('.json')), reverse=True):
        p = os.path.join(d, f)
        res.append(dict(percorso=p, data=_data_da_nome(f), dimensione=os.path.getsize(p)))
    return res


# riferimenti: copie con nome delle estrazioni, tenute finche' non si eliminano (cartella 'riferimenti' del progetto)
def percorso_riferimenti(zap_path):
    return os.path.join(regole.cartella_progetto(zap_path), 'riferimenti')


def _indice_rif(zap_path):
    p = os.path.join(percorso_riferimenti(zap_path), 'indice.json')
    if os.path.exists(p):
        try:
            with open(p, encoding='utf-8') as f:
                return json.load(f)
        except (OSError, ValueError):
            pass
    return []


def _salva_indice_rif(zap_path, lst):
    d = percorso_riferimenti(zap_path)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, 'indice.json'), 'w', encoding='utf-8') as f:
        json.dump(lst, f, ensure_ascii=False, indent=1)


def elenco_riferimenti(zap_path):
    """[dict(percorso, nome, nota, data, dimensione)] dal piu' recente; ignora voci il cui file non esiste piu'"""
    d = percorso_riferimenti(zap_path)
    res = []
    for e in _indice_rif(zap_path):
        p = os.path.join(d, e.get('file', ''))
        if os.path.isfile(p):
            res.append(dict(percorso=p, nome=e.get('nome') or '', nota=e.get('nota') or '', data=e.get('data') or '',
                            dimensione=os.path.getsize(p)))
    return sorted(res, key=lambda r: os.path.basename(r['percorso']), reverse=True)


def salva_riferimento(zap_path, sorgente, nome, nota=''):
    """Copia l'estrazione `sorgente` tra i riferimenti con un nome. Restituisce il percorso della copia."""
    nome = (nome or '').strip() or 'Riferimento'
    d = percorso_riferimenti(zap_path)
    os.makedirs(d, exist_ok=True)
    sicuro = re.sub(r'[^\w\-. ]+', '_', nome).strip(' .')[:40] or 'rif'
    file = datetime.datetime.now().strftime('%Y%m%d_%H%M%S') + '_' + sicuro + '.json'
    dest = os.path.join(d, file)
    shutil.copyfile(sorgente, dest)
    lst = _indice_rif(zap_path)
    lst.append(dict(file=file, nome=nome, nota=(nota or '').strip(),
                    data=datetime.datetime.now().strftime('%d/%m/%Y %H:%M'),
                    origine=_data_da_nome(os.path.basename(sorgente))))
    _salva_indice_rif(zap_path, lst)
    return dest


def elimina_versioni(zap_path, percorsi):
    """Elimina estrazioni e/o riferimenti (file + voce d'indice). Restituisce quanti file sono stati eliminati."""
    n = 0
    dr = os.path.abspath(percorso_riferimenti(zap_path))
    togli = set()
    for p in percorsi:
        try:
            os.remove(p)
            n += 1
            if os.path.abspath(os.path.dirname(p)) == dr:
                togli.add(os.path.basename(p))
        except OSError:
            pass
    if togli:
        _salva_indice_rif(zap_path, [e for e in _indice_rif(zap_path) if e.get('file') not in togli])
    return n


def confronta(vecchio, nuovo):
    """differenze tra due estrazioni (solo allarmi documentati): nuovi, tolti, testi cambiati"""
    def idx(r):
        return {(a.get('cpu'), a.get('db'), a.get('instance')): a for a in r.documentati}
    o, n = idx(vecchio), idx(nuovo)
    nuovi = [n[k] for k in n if k not in o]
    tolti = [o[k] for k in o if k not in n]
    cambiati = []
    for k in n:
        if k in o:
            to, tn = all_texts(o[k]), all_texts(n[k])
            if to != tn or o[k].get('number') != n[k].get('number') or o[k].get('class_name') != n[k].get('class_name'):
                cambiati.append((o[k], n[k]))
    key = lambda a: (a.get('cpu') or '', a.get('number') or 0)
    return dict(nuovi=sorted(nuovi, key=key), tolti=sorted(tolti, key=key),
                cambiati=sorted(cambiati, key=lambda p: key(p[1])), base='')


# ---------------------------------------------------------------------------------------------- Excel
F = 'Arial'
HDR = PatternFill('solid', fgColor='1F3864')
GRAV_FILL = {1: PatternFill('solid', fgColor='F8CBAD'), 2: PatternFill('solid', fgColor='FFE699'),
             3: PatternFill('solid', fgColor='DDEBF7')}
OK_FILL = PatternFill('solid', fgColor='E2EFDA')
thin = Side(style='thin', color='BFBFBF')
BRD = Border(left=thin, right=thin, top=thin, bottom=thin)


def _sheet(wb, title, headers, widths, rows, fills=None, nota=None):
    ws = wb.create_sheet(title)
    r0 = 1
    if nota:
        ws.cell(row=1, column=1, value=nota).font = Font(name=F, italic=True, size=9)
        r0 = 3
    for i, (h, w) in enumerate(zip(headers, widths), 1):
        c = ws.cell(row=r0, column=i, value=h)
        c.font = Font(name=F, bold=True, color='FFFFFF')
        c.fill = HDR
        c.alignment = Alignment(wrap_text=True, vertical='center')
        c.border = BRD
        ws.column_dimensions[get_column_letter(i)].width = w
    for j, row in enumerate(rows):
        for i, v in enumerate(row, 1):
            c = ws.cell(row=r0 + 1 + j, column=i, value=v)
            c.font = Font(name=F, size=9)
            c.alignment = Alignment(wrap_text=True, vertical='top')
            c.border = BRD
            if fills and fills[j]:
                c.fill = fills[j]
    ws.freeze_panes = ws.cell(row=r0 + 1, column=1)
    if rows:
        ws.auto_filter.ref = 'A%d:%s%d' % (r0, get_column_letter(len(headers)), r0 + len(rows))
    return ws


def esporta_excel(path, ris, lingue, verificati=None, confronto=None, progetto='', file_regole=(), ordine=None):
    """Elenco per la documentazione + controlli + traduzioni + non generati + riserve (+ confronto)"""
    wb = Workbook()
    info = wb.active
    info.title = 'Informazioni'
    righe = [
        ('Estrazione allarmi di programma', True),
        ('Progetto: %s' % progetto, False),
        ('Data: %s' % datetime.datetime.now().strftime('%d/%m/%Y %H:%M'), False),
        ('Lingue: %s' % ', '.join(lingue), False),
    ] + [('Regole: %s' % regole.descrizione(f), False) for f in file_regole] + [
        ('CPU: %s' % ', '.join(ris.data.get('cpus', [])), False),
        ('', False),
        ('Allarmi documentati (richiamati e generabili): %d ID, %d allarmi reali' % conta(ris.documentati), False),
        ('Allarmi o varianti non generabili (collegamenti mancanti): %d' % len(ris.non_generati), False),
        ('Riserve (istanze non richiamate dal programma): %d' % len(ris.riserve), False),
        ('', False),
        ('Perimetro: %s' % ris.data.get('perimetro', ''), False),
        ('Allarmi esclusi: oggetti tecnologici %s, S7-GRAPH automatici %s' % (
            ris.data.get('excluded_technology_object_alarms', 0), ris.data.get('excluded_graph_alarms', 0)), False),
        ('Valori a runtime: x / x.xx = valore numerico, [NomeElenco] = voce di elenco scelta a runtime.', False),
    ]
    for i, (t, b) in enumerate(righe, 1):
        info.cell(row=i, column=1, value=t).font = Font(name=F, bold=b, size=13 if i == 1 else 10)
    info.column_dimensions['A'].width = 110

    # elenco per la documentazione: una riga per variante
    key = lambda a: (a.get('cpu') or '', a.get('number') or 0)
    rows, vista, extra = [], [], []
    for a in sorted(ris.documentati, key=key):
        vs = a.get('variants') or [dict(text=a.get('text'), texts_by_language=a.get('texts_by_language') or {})]
        for v in vs:
            tl = v.get('texts_by_language') or {}
            rows.append([a.get('cpu'), a.get('number'), a.get('class_name'),
                         'sì' if a.get('ack') else ('no' if a.get('ack') is not None else '')]
                        + [tl.get(l) if tl.get(l) is not None else ('' if l in tl else (v.get('text') if l == a.get('base_language') else ''))
                           for l in lingue] + [a.get('instance'), dove(a)])
            vista.append((a.get('cpu'), a.get('number'), a.get('class_name'), v.get('text'), a.get('instance'), dove(a)))
            extra.append(dict(prio=a.get('priority') or 0))
    if ordine:
        # stesso ordinamento scelto nella scheda Allarmi dell'app
        rows = [rows[i] for i in ordine(vista, extra)]
    _sheet(wb, 'Allarmi', ['CPU', 'N°', 'Classe', 'Conferma'] + ['Testo %s' % l for l in lingue]
           + ['Istanza (riferimento)', 'Dove (CPU, unit/cartelle/blocco, istanza)'],
           [12, 7, 18, 9] + [70] * len(lingue) + [40, 70], rows,
           nota='Una riga per ogni messaggio (le varianti ON/OFF di uno stesso allarme hanno lo stesso numero).')

    ctr = ris.controlli(verificati)
    _sheet(wb, 'Controlli', ['Gravità', 'Categoria', 'CPU', 'N°', 'Istanza', 'Avviso', 'Verificato', 'Nota', 'Dove'],
           [16, 34, 12, 7, 40, 90, 10, 40, 70],
           [[GRAVITA[c['gravita']], c['categoria'], c['cpu'], c['numero'], c['istanza'], c['avviso'],
             'sì' if c['verificato'] else '', c['nota'], c['dove']] for c in ctr],
           fills=[OK_FILL if c['verificato'] else GRAV_FILL[c['gravita']] for c in ctr])

    tr = ris.traduzioni()
    rows = []
    for l in sorted(tr):
        if l not in lingue:
            continue
        for a in sorted(tr[l], key=key):
            rows.append([l, a.get('cpu'), a.get('number'), a.get('instance'), all_texts(a)[0]])
    _sheet(wb, 'Traduzioni mancanti', ['Lingua', 'CPU', 'N°', 'Istanza', 'Testo (lingua base)'], [10, 12, 7, 40, 90], rows)

    comp = ris.componenti()
    rows = []
    for r in sorted(comp, key=_chiave_rif):
        for a, t in sorted(comp[r], key=lambda x: key(x[0])):
            rows.append([r, a.get('cpu'), a.get('number'), t, a.get('instance'), dove(a)])
    _sheet(wb, 'Componenti', ['Riferimento', 'CPU', 'N°', 'Testo', 'Istanza', 'Dove'], [14, 12, 7, 80, 40, 70], rows,
           nota='Indice per componente dello schema: per ogni riferimento, gli allarmi che lo citano.')

    rows = []
    for a in sorted(ris.non_generati, key=key):
        tutto = not a.get('activatable', True)
        for t in a.get('variants_excluded') or all_texts(a):
            rows.append([a.get('cpu'), a.get('number'), a.get('instance'), t,
                         'allarme intero' if tutto else 'solo questa variante', motivo_esclusione(a), dove(a)])
    _sheet(wb, 'Non generati', ['CPU', 'N°', 'Istanza', 'Testo', 'Esclusione', 'Motivo', 'Dove'],
           [12, 7, 40, 80, 18, 60, 70], rows,
           nota='Allarmi o varianti che il codice non può far scattare (sensore, feedback o ingresso non collegato): esclusi dall\'elenco.')

    _sheet(wb, 'Riserve', ['CPU', 'N°', 'Istanza', 'Testo'], [12, 7, 50, 90],
           [[a.get('cpu'), a.get('number'), a.get('instance'), all_texts(a)[0]] for a in sorted(ris.riserve, key=key)],
           nota='Istanze dichiarate ma non richiamate dal programma (riserve): non compaiono nell\'elenco.')

    if confronto:
        rows = []
        for a in confronto['nuovi']:
            rows.append(['nuovo', a.get('cpu'), a.get('number'), a.get('instance'), '', '\n'.join(all_texts(a)), ''])
        for a in confronto['tolti']:
            rows.append(['tolto', a.get('cpu'), a.get('number'), a.get('instance'), '\n'.join(all_texts(a)), '', ''])
        for o, n in confronto['cambiati']:
            rows.append(['cambiato', n.get('cpu'), n.get('number'), n.get('instance'), '\n'.join(all_texts(o)), '\n'.join(all_texts(n)),
                         diff_testi(all_texts(o), all_texts(n))])
        _sheet(wb, 'Confronto', ['Modifica', 'CPU', 'N°', 'Istanza', 'Prima', 'Dopo', 'Differenza'], [10, 12, 7, 40, 60, 60, 60], rows,
               nota='Differenze rispetto a: %s' % (confronto.get('base') or 'estrazione precedente dello stesso progetto'))
    wb.save(path)
    return path
